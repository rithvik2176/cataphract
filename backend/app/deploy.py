"""Production safety checks, health probes and tenant rate limiting."""
from __future__ import annotations

import time
from typing import List, Optional

from fastapi import Request

from . import config, db
from .security import Throttle

# Development conveniences that must never be enabled on a shared/production instance.
_DANGEROUS = [
    ("CATAPHRACT_ALLOW_PRIVATE", lambda: config.ALLOW_PRIVATE, "lets tenants scan private networks / localhost (SSRF into your infrastructure)"),
    ("CATAPHRACT_ALLOW_LOCAL_REPOS", lambda: config.ALLOW_LOCAL_REPOS, "lets tenants read git repositories from the server filesystem"),
    ("CATAPHRACT_ALLOW_UNSANDBOXED_TESTS", lambda: config.ALLOW_UNSANDBOXED_TESTS, "executes customer repository code directly on the server"),
    ("CATAPHRACT_OPEN_SIGNUP", lambda: False, ""),  # allowed; listed for completeness
]


def _fernet_key_ok(key: str) -> bool:
    from cryptography.fernet import Fernet
    try:
        Fernet(key.encode())
        return True
    except (ValueError, TypeError):
        return False


def config_problems() -> List[str]:
    """Mistakes that make the configuration unusable in any environment. Startup refuses to continue on any of them.
    Messages name the variable and never echo a secret."""
    out = list(dict.fromkeys(config.CONFIG_ERRORS))
    if config.ENV not in ("development", "production"):
        out.append(f"CATAPHRACT_ENV must be development or production (got {config.ENV[:40]!r})")
    if config.ROLE not in ("all", "api", "worker"):
        out.append(f"CATAPHRACT_ROLE must be all, api or worker (got {config.ROLE[:40]!r})")
    if config.DATABASE_URL and not config.DATABASE_URL.startswith(("postgres://", "postgresql://")):
        out.append("CATAPHRACT_DATABASE_URL must be a postgresql:// URL (leave it empty for SQLite)")
    if config.MASTER_KEY and not _fernet_key_ok(config.MASTER_KEY):
        out.append("CATAPHRACT_MASTER_KEY is not a valid key (32 url-safe base64-encoded bytes; see .env.example)")
    for i, k in enumerate(config.MASTER_KEYS_PREVIOUS, 1):
        if not _fernet_key_ok(k):
            out.append(f"CATAPHRACT_MASTER_KEY_PREVIOUS entry {i} is not a valid key")
    if config.MASTER_KEYS_PREVIOUS and not config.MASTER_KEY:
        out.append("CATAPHRACT_MASTER_KEY_PREVIOUS is set without CATAPHRACT_MASTER_KEY")
    if not config.PUBLIC_URL.startswith(("http://", "https://")):
        out.append("CATAPHRACT_PUBLIC_URL must start with http:// or https://")
    for name, v, lo in (("CATAPHRACT_SESSION_HOURS", config.SESSION_HOURS, 1), ("CATAPHRACT_SESSION_IDLE_MINUTES", config.SESSION_IDLE_MINUTES, 0),
                        ("CATAPHRACT_WORKER_CONCURRENCY", config.WORKER_CONCURRENCY, 1), ("CATAPHRACT_DRAIN_SECONDS", config.DRAIN_SECONDS, 0),
                        ("CATAPHRACT_MAX_SCAN_MINUTES", config.MAX_SCAN_MINUTES, 1), ("CATAPHRACT_DB_POOL_SIZE", config.DB_POOL_SIZE, 1),
                        ("CATAPHRACT_RATE_LIMIT_PER_MIN", config.RATE_LIMIT_PER_MIN, 1), ("CATAPHRACT_SMTP_PORT", config.SMTP_PORT, 1)):
        if v < lo:
            out.append(f"{name} must be at least {lo}")
    if config.SANDBOX_URL and not config.SANDBOX_URL.startswith(("http://", "https://")):
        out.append("CATAPHRACT_SANDBOX_URL must start with http:// or https://")
    if config.SANDBOX_URL and len(config.SANDBOX_TOKEN) < 32:
        out.append("CATAPHRACT_SANDBOX_URL is set: CATAPHRACT_SANDBOX_TOKEN must be at least 32 characters (the runner refuses shorter tokens)")
    if config.LLM_PROVIDER not in ("anthropic", "openai"):
        out.append("CATAPHRACT_LLM_PROVIDER must be anthropic or openai")
    elif config.LLM_PROVIDER == "openai":
        if not config.LLM_BASE_URL.startswith(("http://", "https://")):
            out.append("CATAPHRACT_LLM_BASE_URL must start with http:// or https:// (CATAPHRACT_LLM_PROVIDER=openai)")
        if not config.LLM_MODEL:
            out.append("CATAPHRACT_LLM_MODEL is required with CATAPHRACT_LLM_PROVIDER=openai")
    elif config.LLM_BASE_URL or config.LLM_API_KEY:
        out.append("CATAPHRACT_LLM_BASE_URL and CATAPHRACT_LLM_API_KEY only apply with CATAPHRACT_LLM_PROVIDER=openai")
    if config.SMTP_TLS not in ("starttls", "ssl", "none"):
        out.append("CATAPHRACT_SMTP_TLS must be starttls, ssl or none")
    if config.LOG_FORMAT not in ("text", "json"):
        out.append("CATAPHRACT_LOG_FORMAT must be text or json")
    for name, days in config.RETENTION_DAYS.items():
        if days < 0:
            out.append(f"{name} must be 0 (keep forever) or a number of days")
    return out


def _internal_host(url: str) -> bool:
    """A private or loopback address, or a name that only resolves internally (a compose service, *.internal)."""
    import ipaddress
    from urllib.parse import urlsplit
    host = urlsplit(url).hostname or ""
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return bool(host) and ("." not in host or host.endswith((".internal", ".local", ".localhost")))


def production_problems() -> List[str]:
    if not config.PRODUCTION:
        return []
    out = [f"{name} is enabled: {why}" for name, on, why in _DANGEROUS if why and on()]
    if config.ROLE in ("api", "worker") and not config.DATABASE_URL:
        out.append(f"CATAPHRACT_ROLE={config.ROLE} needs CATAPHRACT_DATABASE_URL: web nodes and workers share state through PostgreSQL")
    if config.BILLING and config.STRIPE_SECRET_KEY and not config.STRIPE_WEBHOOK_SECRET:
        out.append("CATAPHRACT_STRIPE_WEBHOOK_SECRET is required when Stripe is configured (plans change only on verified webhooks)")
    if config.EMAIL_VERIFICATION and not config.SMTP_HOST:
        out.append("E-mail verification is on (CATAPHRACT_EMAIL_VERIFICATION, or open sign-up/billing) but CATAPHRACT_SMTP_HOST is "
                   "not set, so nobody could verify an address")
    if config.SENTRY_DSN and not config.SENTRY_DSN.startswith("https://"):
        out.append("CATAPHRACT_SENTRY_DSN must be an https:// URL")
    if not config.MASTER_KEY:
        out.append("CATAPHRACT_MASTER_KEY is not set (a generated key file next to the database is not acceptable in production; "
                   "store the key in your secret manager)")
    if not config.PUBLIC_URL.startswith("https://"):
        out.append("CATAPHRACT_PUBLIC_URL must be an https:// URL")
    if config.SMTP_HOST and config.SMTP_TLS not in ("starttls", "ssl"):
        out.append("CATAPHRACT_SMTP_TLS must be starttls or ssl (alert e-mails would otherwise travel in clear text)")
    if config.LLM_PROVIDER == "openai" and config.LLM_BASE_URL.startswith("http://") and not _internal_host(config.LLM_BASE_URL):
        out.append("CATAPHRACT_LLM_BASE_URL must be an https:// URL unless the server is on your own network (it receives customers' code)")
    if not config.STRIPE_API.startswith("https://"):
        out.append("CATAPHRACT_STRIPE_API must be an https:// URL")
    for name, url in (("CATAPHRACT_RAZORPAY_API", config.RAZORPAY_API), ("CATAPHRACT_NVD_API", config.NVD_API)):
        if not url.startswith("https://"):
            out.append(f"{name} must be an https:// URL")
    if config.BILLING and config.RAZORPAY_KEY_ID and not config.RAZORPAY_WEBHOOK_SECRET:
        out.append("CATAPHRACT_RAZORPAY_WEBHOOK_SECRET is required when Razorpay is configured (plans change only on verified webhooks)")
    for name, url in (("CATAPHRACT_KEV_URL", config.KEV_URL), ("CATAPHRACT_EPSS_API", config.EPSS_API), ("CATAPHRACT_OSV_API", config.OSV_API),
                      ("CATAPHRACT_DEPSDEV_API", config.DEPSDEV_API)):
        if not url.startswith("https://"):
            out.append(f"{name} must be an https:// URL (threat feeds drive prioritization and alerts)")
    return out


def enforce_production_safety():
    import logging
    for w in config_warnings():
        logging.getLogger("cataphract").warning(w)
    problems = config_problems()
    if problems:
        raise SystemExit("Refusing to start: the configuration is invalid:\n  - " + "\n  - ".join(problems))
    problems = production_problems()
    if problems:
        raise SystemExit("Refusing to start in production mode:\n  - " + "\n  - ".join(problems))


def misplaced_secrets() -> List[str]:
    """Credentials this role never uses. Workers handle content from customers' targets and repositories, and web nodes
    face the internet, so each should hold only what it needs (docker-compose.yml blanks the rest)."""
    import os
    unused = {
        "worker": [("CATAPHRACT_STRIPE_SECRET_KEY", config.STRIPE_SECRET_KEY), ("CATAPHRACT_STRIPE_WEBHOOK_SECRET", config.STRIPE_WEBHOOK_SECRET),
                   ("CATAPHRACT_RAZORPAY_KEY_SECRET", config.RAZORPAY_KEY_SECRET),
                   ("CATAPHRACT_RAZORPAY_WEBHOOK_SECRET", config.RAZORPAY_WEBHOOK_SECRET),
                   ("CATAPHRACT_GITHUB_CLIENT_SECRET", config.GITHUB_CLIENT_SECRET), ("CATAPHRACT_METRICS_TOKEN", config.METRICS_TOKEN)],
        "api": [("ANTHROPIC_API_KEY", os.getenv("ANTHROPIC_API_KEY")), ("ANTHROPIC_AUTH_TOKEN", os.getenv("ANTHROPIC_AUTH_TOKEN")),
                ("CATAPHRACT_LLM_API_KEY", config.LLM_API_KEY),
                ("CATAPHRACT_SANDBOX_TOKEN", config.SANDBOX_TOKEN)],
    }
    return [name for name, value in unused.get(config.ROLE, []) if value]


def config_warnings() -> List[str]:
    """Not fatal, but worth an operator's attention before a deployment."""
    out = []
    if config.PRODUCTION and not config.REQUIRE_VERIFIED_TARGETS:
        out.append("CATAPHRACT_REQUIRE_VERIFIED_TARGETS=0: any member can aim attack traffic at a website nobody has verified. "
                   "Only for an instance where every user is trusted")
    misplaced = misplaced_secrets()
    if config.PRODUCTION and misplaced:
        out.append(f"This {config.ROLE} node never uses {', '.join(misplaced)}: leave them unset here")
    if config.PRODUCTION and not config.PLATFORM_ADMINS:
        out.append("CATAPHRACT_PLATFORM_ADMINS is empty: nobody can open the admin dashboard")
    if config.PRODUCTION and not config.SMTP_HOST:
        out.append("CATAPHRACT_SMTP_HOST is not set: no password-reset e-mails, verification e-mails or e-mail alerts")
    if config.PRODUCTION and not config.SENTRY_DSN:
        out.append("CATAPHRACT_SENTRY_DSN is not set: unhandled errors are only logged")
    if config.PRODUCTION and not config.METRICS_TOKEN and config.ROLE != "worker":
        out.append("CATAPHRACT_METRICS_TOKEN is not set: /metrics answers only on the internal network (Caddy blocks it)")
    if config.MASTER_KEYS_PREVIOUS:
        out.append("CATAPHRACT_MASTER_KEY_PREVIOUS is set: run `python -m app.rotate_keys` and remove it once nothing remains")
    if config.LEGACY_ENV_USED:
        out.append("Deprecated SENTINEL_* settings in use (rename them to CATAPHRACT_*): " + ", ".join(config.LEGACY_ENV_USED))
    return out


# ------------------------------------------------------------------ health
_started = time.time()


def health() -> dict:
    return {"status": "ok", "uptime_s": int(time.time() - _started)}


def readiness() -> tuple:
    checks = {}
    try:
        db.database().ping()
        checks["database"] = "ok"
    except Exception as e:  # pragma: no cover
        checks["database"] = f"error: {type(e).__name__}"
    try:
        from . import migrations
        missing, newer = migrations.pending(), migrations.newer_than_release()
        checks["schema"] = (f"database schema {newer} is newer than this release" if newer
                            else f"pending migrations {missing}" if missing else "ok")
    except Exception as e:  # pragma: no cover
        checks["schema"] = f"error: {type(e).__name__}"
    if config.ROLE == "api":
        checks["scheduler"] = "ok"  # web nodes don't schedule; workers hold the scheduler lease
    else:
        try:
            from .monitoring.scheduler import get_scheduler
            t = get_scheduler().task
            checks["scheduler"] = "ok" if t is not None and not t.done() else "stopped"
        except Exception:
            checks["scheduler"] = "error"
    try:
        from .security import fernet
        fernet()
        checks["secrets"] = "ok"
    except Exception:
        checks["secrets"] = "error"
    ok = all(v == "ok" for v in checks.values())
    return ok, {"status": "ready" if ok else "not_ready", "checks": checks}


# ------------------------------------------------------------------ rate limiting
_api = Throttle(limit=config.RATE_LIMIT_PER_MIN, window=60, name="api")
_anon = Throttle(limit=120, window=60, name="anon")
_starts = Throttle(limit=config.SCAN_STARTS_PER_HOUR, window=3600, name="starts")
EXPENSIVE = ("/api/scans", "/api/remediation/jobs", "/api/asm/domains/", "/api/monitoring/monitors", "/api/repos/", "/api/intel/refresh",
             "/api/agent-runs", "/api/cloud/accounts/")


def client_ip(request: Request) -> str:
    """The client's address. Behind CATAPHRACT_PROXY_HOPS trusted reverse proxies (CATAPHRACT_TRUST_PROXY=1) it is the
    entry that many places from the RIGHT of X-Forwarded-For: each trusted proxy appends the address it saw, so the
    left-hand entries are whatever the client sent and must never be trusted (they are trivially spoofed)."""
    peer = request.client.host if request.client else ""
    if config.TRUST_PROXY:
        hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if len(hops) >= config.PROXY_HOPS:
            return hops[-config.PROXY_HOPS]
    return peer


def rate_limited(request: Request, principal) -> Optional[str]:
    """Return a reason string when the request must be rejected with 429."""
    path = request.url.path
    if principal is None:
        return None if _anon.check("ip:" + client_ip(request)) else "Too many requests"
    if not _api.check("org:" + principal.org_id):
        return "Organization API rate limit exceeded"
    if request.method == "POST" and path.startswith(EXPENSIVE) and (path in ("/api/scans", "/api/remediation/jobs", "/api/intel/refresh", "/api/agent-runs") or path.endswith(("/discover", "/run", "/dependencies", "/pentest", "/assess", "/retest", "/analyze"))):
        if not _starts.check("starts:" + principal.org_id):
            return f"Limit of {config.SCAN_STARTS_PER_HOUR} scans/jobs per hour reached for this organization"
    return None
