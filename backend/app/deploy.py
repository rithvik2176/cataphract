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


def production_problems() -> List[str]:
    if not config.PRODUCTION:
        return []
    out = [f"{name} is enabled: {why}" for name, on, why in _DANGEROUS if why and on()]
    if not config.MASTER_KEY:
        out.append("CATAPHRACT_MASTER_KEY is not set (a generated key file next to the database is not acceptable in production; "
                   "store the key in your secret manager)")
    if not config.PUBLIC_URL.startswith("https://"):
        out.append("CATAPHRACT_PUBLIC_URL must be an https:// URL")
    if config.SMTP_HOST and config.SMTP_TLS not in ("starttls", "ssl"):
        out.append("CATAPHRACT_SMTP_TLS must be starttls or ssl (alert e-mails would otherwise travel in clear text)")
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
    if config.LEGACY_ENV_USED:
        import logging
        logging.getLogger("cataphract").warning(
            "Deprecated SENTINEL_* settings in use (rename them to CATAPHRACT_*): %s", ", ".join(config.LEGACY_ENV_USED))
    problems = production_problems()
    if problems:
        raise SystemExit("Refusing to start in production mode:\n  - " + "\n  - ".join(problems))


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
