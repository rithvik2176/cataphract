# Cataphract production images.
# - Two targets: `api` (web nodes; the default) and `worker` (adds headless Chromium for browser-based
#   testing and, optionally, a pinned Nuclei binary).
#     docker build --target api    -t cataphract:api .
#     docker build --target worker -t cataphract:worker .
#     docker build --target worker --build-arg NUCLEI_VERSION=3.x.y --build-arg NUCLEI_SHA256=<sha256 of the linux_amd64 zip> ...
# - Both run as an unprivileged user; the root filesystem can be mounted read-only (state lives in /data).
# - Production mode is the default: the app refuses to start with dev-only flags or without a master key.
# - Repository tests are NOT executed inside these containers (no Docker socket is mounted);
#   remediation still runs static checks, re-tracing and Semgrep review.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Application dependencies, from the hashed lock: every package and version is fixed, and pip refuses any download
# whose SHA-256 is not in the lock (requirements.txt lists the direct dependencies; requirements.lock is generated).
COPY requirements.lock /tmp/requirements.lock
RUN python -m venv /opt/venv && /opt/venv/bin/pip install --require-hashes --no-deps -r /tmp/requirements.lock

# Analysis tools in an isolated venv (Semgrep pins OpenTelemetry versions that conflict with FastAPI), also hash-locked
COPY requirements-tools.lock /tmp/requirements-tools.lock
RUN python -m venv /opt/tools && /opt/tools/bin/pip install --require-hashes --no-deps -r /tmp/requirements-tools.lock

RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin cataphract \
 && mkdir -p /data && chown cataphract:cataphract /data

WORKDIR /app
COPY --chown=root:root backend /app/backend
# The shared analysis engine; backend/app/__init__.py puts it on sys.path (no install step).
COPY --chown=root:root packages/engine/src /app/packages/engine/src
COPY --chown=root:root frontend /app/frontend

ENV PATH="/opt/venv/bin:$PATH" \
    HOME=/tmp \
    CATAPHRACT_ENV=production \
    CATAPHRACT_DATA_DIR=/data \
    CATAPHRACT_TRUST_PROXY=1 \
    CATAPHRACT_TEST_SANDBOX=none \
    CATAPHRACT_SEMGREP_BIN=/opt/tools/bin/semgrep \
    CATAPHRACT_RUFF_BIN=/opt/tools/bin/ruff \
    CATAPHRACT_MYPY_BIN=/opt/tools/bin/mypy \
    SEMGREP_SEND_METRICS=off
VOLUME ["/data"]
WORKDIR /app/backend


# ---------------------------------------------------------------- worker: scans, agents, browser testing
FROM base AS worker
# Chromium and its system libraries, owned by root and readable by the app user. Playwright launches it
# headless with Chromium's own sandbox off (its default), so the container is the isolation boundary:
# non-root, read-only root filesystem, all capabilities dropped, no-new-privileges (see docker-compose.yml).
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
# libatomic1: Playwright's bundled Node.js driver needs it before it can install anything (absent from -slim).
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
 && /opt/venv/bin/python -m playwright install --with-deps chromium \
 && rm -rf /var/lib/apt/lists/* \
 && chmod -R a+rX /opt/ms-playwright

# Optional Nuclei: installed only when both a version and the release zip's SHA-256 are given, so the
# binary is pinned and verified. Templates are fetched at build time; the running container never updates them.
ARG NUCLEI_VERSION=""
ARG NUCLEI_SHA256=""
RUN if [ -n "$NUCLEI_VERSION" ]; then \
      set -eu; \
      [ -n "$NUCLEI_SHA256" ] || { echo "NUCLEI_SHA256 is required with NUCLEI_VERSION" >&2; exit 1; }; \
      apt-get update && apt-get install -y --no-install-recommends curl unzip; \
      curl -fsSL -o /tmp/nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
      echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c -; \
      unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin; chmod 0755 /usr/local/bin/nuclei; rm /tmp/nuclei.zip; \
      HOME=/tmp nuclei -update-templates -ud /opt/nuclei-templates -silent; chmod -R a+rX /opt/nuclei-templates; \
      apt-get purge -y curl unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* /tmp/.config /tmp/.cache; \
      printf 'CATAPHRACT_NUCLEI_BIN=/usr/local/bin/nuclei\nCATAPHRACT_NUCLEI_TEMPLATES=/opt/nuclei-templates\n' > /etc/cataphract-nuclei.env; \
    fi

USER cataphract
ENV CATAPHRACT_ROLE=worker
# Nuclei paths are exported only when the binary was built in.
CMD ["sh", "-c", "[ -f /etc/cataphract-nuclei.env ] && set -a && . /etc/cataphract-nuclei.env && set +a; exec python -m app.worker"]


# ---------------------------------------------------------------- api: web nodes (default target)
FROM base AS api
USER cataphract
ENV CATAPHRACT_ROLE=api
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"
# Proxy headers are trusted only because the app port is reachable solely from the reverse proxy network.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
