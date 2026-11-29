# Cataphract production image.
# - Runs as an unprivileged user; root filesystem can be mounted read-only (state lives in /data).
# - Production mode is the default: the app refuses to start with dev-only flags or without a master key.
# - Repository tests are NOT executed inside this container (no Docker socket is mounted);
#   remediation still runs static checks, re-tracing and Semgrep review.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Application dependencies
COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/venv && /opt/venv/bin/pip install -r /tmp/requirements.txt

# Analysis tools in an isolated venv (Semgrep pins OpenTelemetry versions that conflict with FastAPI)
RUN python -m venv /opt/tools && /opt/tools/bin/pip install semgrep ruff "mypy==1.13.0"

RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin cataphract \
 && mkdir -p /data && chown cataphract:cataphract /data

WORKDIR /app
COPY --chown=root:root backend /app/backend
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

USER cataphract
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"

WORKDIR /app/backend
# Proxy headers are trusted only because the app port is reachable solely from the reverse proxy network.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
