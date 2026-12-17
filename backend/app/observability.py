"""Structured logging, request IDs, Prometheus metrics and optional error reporting.

* Logs: CATAPHRACT_LOG_FORMAT=json (production default) writes one JSON object per line with the request ID of the
  request being served, so a log pipeline can follow one request across modules. text is for development.
* Request IDs: every response carries X-Request-ID. A well-formed incoming one (from the proxy or a client) is kept,
  otherwise one is generated. Errors shown to users can quote it.
* Access log: one line per request (`cataphract.access`) with method, route template (never the raw path or query,
  which can carry tokens), status, duration and organization ID. Client IPs stay in the audit log, not here.
* Metrics: GET /metrics in Prometheus text format, per process. Request counts and latency by route template, requests
  in flight, unhandled errors, and database-derived gauges (queue by status, running scans, schema version).
* Error reporting: CATAPHRACT_SENTRY_DSN sends unhandled exceptions to Sentry (or a compatible service such as
  GlitchTip) with cookies, authorization headers, request bodies and user details removed.
"""
from __future__ import annotations

import contextvars
import hmac
import json
import logging
import re
import secrets
import sys
import threading
import time
from typing import Dict, Optional, Tuple

from fastapi import Request
from fastapi.responses import PlainTextResponse

from . import config

request_id: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="")
_RID_OK = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
access_log = logging.getLogger("cataphract.access")
_configured = False


# ------------------------------------------------------------------ logging
class _RequestIdFilter(logging.Filter):
    def filter(self, record):
        record.request_id = request_id.get()
        return True


class JsonFormatter(logging.Formatter):
    _SKIP = set(vars(logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "request_id", "color_message"}

    def format(self, record):
        out = {"ts": round(record.created, 3), "level": record.levelname, "logger": record.name, "msg": record.getMessage()}
        rid = getattr(record, "request_id", "")
        if rid:
            out["request_id"] = rid
        for k, v in vars(record).items():  # structured fields passed with extra={...}
            if k not in self._SKIP and not k.startswith("_"):
                out[k] = v if isinstance(v, (str, int, float, bool, type(None))) else str(v)
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, ensure_ascii=False)


def setup():
    """Configure logging and error reporting once per process (API node or worker)."""
    global _configured
    if _configured:
        return
    _configured = True
    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(_RequestIdFilter())
    if config.LOG_FORMAT == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(getattr(logging, config.LOG_LEVEL, logging.INFO))
    # uvicorn's own handlers would bypass the format; route its messages through ours. Its access log is replaced by
    # cataphract.access, which records the route template and request ID instead of the raw path.
    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.handlers[:] = []
        lg.propagate = True
    logging.getLogger("uvicorn.access").disabled = True
    _setup_error_reporting()


_SENSITIVE_HEADERS = {"cookie", "authorization", "x-cataphract-csrf", "x-api-key", "x-hub-signature-256", "x-razorpay-signature",
                      "stripe-signature", "proxy-authorization"}


def scrub_event(event: Dict, hint=None) -> Dict:
    """Remove anything secret or personal before an error leaves the process."""
    req = event.get("request") or {}
    headers = req.get("headers") or {}
    if isinstance(headers, dict):
        req["headers"] = {k: ("[removed]" if k.lower() in _SENSITIVE_HEADERS else v) for k, v in headers.items()}
    for k in ("cookies", "data", "query_string", "env"):
        if k in req:
            req[k] = "[removed]"
    event.pop("user", None)
    rid = request_id.get()
    if rid:
        event.setdefault("tags", {})["request_id"] = rid
    return event


def _setup_error_reporting():
    if not config.SENTRY_DSN:
        return
    log = logging.getLogger("cataphract")
    try:
        import sentry_sdk
    except ImportError:
        log.warning("CATAPHRACT_SENTRY_DSN is set but sentry-sdk is not installed; errors are only logged")
        return
    sentry_sdk.init(dsn=config.SENTRY_DSN, environment=config.SENTRY_ENVIRONMENT, send_default_pii=False,
                    traces_sample_rate=0.0, max_request_body_size="never", before_send=scrub_event)
    log.info("error reporting enabled (%s)", config.SENTRY_ENVIRONMENT)


# ------------------------------------------------------------------ metrics
_BUCKETS = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: Dict[Tuple[str, str, str], int] = {}
        self.hist: Dict[str, list] = {}         # route -> bucket counts + [sum, count]
        self.in_flight = 0
        self.errors = 0

    def observe(self, method: str, route: str, status: int, seconds: float):
        with self.lock:
            k = (method, route, str(status))
            self.requests[k] = self.requests.get(k, 0) + 1
            h = self.hist.setdefault(route, [0] * len(_BUCKETS) + [0.0, 0])
            for i, b in enumerate(_BUCKETS):
                if seconds <= b:
                    h[i] += 1
            h[-2] += seconds
            h[-1] += 1

    def render(self) -> str:
        lines = []

        def esc(v):
            return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
        with self.lock:
            lines += ["# HELP cataphract_http_requests_total HTTP requests by method, route template and status.",
                      "# TYPE cataphract_http_requests_total counter"]
            for (m, r, s), n in sorted(self.requests.items()):
                lines.append(f'cataphract_http_requests_total{{method="{esc(m)}",route="{esc(r)}",status="{s}"}} {n}')
            lines += ["# HELP cataphract_http_request_duration_seconds Request latency by route template.",
                      "# TYPE cataphract_http_request_duration_seconds histogram"]
            for r, h in sorted(self.hist.items()):
                for i, b in enumerate(_BUCKETS):
                    lines.append(f'cataphract_http_request_duration_seconds_bucket{{route="{esc(r)}",le="{b}"}} {h[i]}')
                lines.append(f'cataphract_http_request_duration_seconds_bucket{{route="{esc(r)}",le="+Inf"}} {h[-1]}')
                lines.append(f'cataphract_http_request_duration_seconds_sum{{route="{esc(r)}"}} {h[-2]:.6f}')
                lines.append(f'cataphract_http_request_duration_seconds_count{{route="{esc(r)}"}} {h[-1]}')
            lines += ["# HELP cataphract_http_requests_in_flight Requests being served by this process.",
                      "# TYPE cataphract_http_requests_in_flight gauge", f"cataphract_http_requests_in_flight {self.in_flight}",
                      "# HELP cataphract_unhandled_errors_total Requests that raised an unhandled exception.",
                      "# TYPE cataphract_unhandled_errors_total counter", f"cataphract_unhandled_errors_total {self.errors}"]
        lines += _db_gauges()
        return "\n".join(lines) + "\n"


METRICS = Metrics()


def _db_gauges():
    out = []
    try:
        from . import db, migrations
        d = db.database()
        out += ["# HELP cataphract_tasks Queue tasks by status.", "# TYPE cataphract_tasks gauge"]
        for r in d.query("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status"):
            out.append(f'cataphract_tasks{{status="{r["status"]}"}} {r["n"]}')
        n = d.query("SELECT COUNT(*) AS n FROM scans WHERE status IN ('queued','running')")[0]["n"]
        out += ["# HELP cataphract_scans_active Scans queued or running.", "# TYPE cataphract_scans_active gauge",
                f"cataphract_scans_active {n}"]
        v = max(migrations.applied(d) or [0])
        out += ["# HELP cataphract_schema_version Highest applied schema migration.", "# TYPE cataphract_schema_version gauge",
                f"cataphract_schema_version {v}", "# HELP cataphract_schema_head Schema version this release expects.",
                "# TYPE cataphract_schema_head gauge", f"cataphract_schema_head {migrations.HEAD}"]
        out += _ops_gauges(d)
        out += ["# HELP cataphract_database_up 1 when the database answered this scrape.", "# TYPE cataphract_database_up gauge",
                "cataphract_database_up 1"]
    except Exception:
        out += ["# TYPE cataphract_database_up gauge", "cataphract_database_up 0"]
    return out


def _ops_gauges(d) -> list:
    """What the alert rules in deploy/alerts/ watch: workers, queue age, stuck tasks, backups and disk."""
    import shutil
    import time as _t
    from . import taskqueue
    now = _t.time()
    oldest = d.query("SELECT MIN(created) AS t FROM tasks WHERE status='queued'")[0]["t"]
    stuck = d.query("SELECT COUNT(*) AS n FROM tasks WHERE status='running' AND (heartbeat < ? OR started < ?)",
                    (now - 5 * taskqueue.STALE_S, now - (config.MAX_SCAN_MINUTES + 30) * 60))[0]["n"]
    out = ["# HELP cataphract_workers_live Workers that announced themselves in the last 45 seconds.",
           "# TYPE cataphract_workers_live gauge", f"cataphract_workers_live {taskqueue.live_workers()}",
           "# HELP cataphract_task_oldest_queued_seconds Age of the oldest task waiting for a worker (0 when none).",
           "# TYPE cataphract_task_oldest_queued_seconds gauge", f"cataphract_task_oldest_queued_seconds {max(0.0, now - oldest) if oldest else 0:.0f}",
           "# HELP cataphract_tasks_stuck Running tasks with no heartbeat for 5 minutes, or past the scan time limit.",
           "# TYPE cataphract_tasks_stuck gauge", f"cataphract_tasks_stuck {stuck}"]
    try:
        seen = {r["name"]: r["ts"] for r in d.query("SELECT name, ts FROM ops_events WHERE name IN ('backup', 'offsite')")}
    except Exception:   # before migration 18
        seen = {}
    for name, what in (("backup", "the backup service last wrote a dump it could read"),
                       ("offsite", "the offsite service last copied the backups off the host and read a sample back")):
        if name in seen:
            out += [f"# HELP cataphract_{name}_last_success_timestamp When {what}.",
                    f"# TYPE cataphract_{name}_last_success_timestamp gauge", f"cataphract_{name}_last_success_timestamp {seen[name]:.0f}"]
    try:
        u = shutil.disk_usage(config.DATA_DIR)
        out += ["# HELP cataphract_data_disk_free_ratio Free space on the data volume (repository clones, uploads).",
                "# TYPE cataphract_data_disk_free_ratio gauge", f"cataphract_data_disk_free_ratio {u.free / u.total:.4f}"]
    except OSError:
        pass
    return out


def metrics_allowed(request: Request) -> bool:
    if config.METRICS_TOKEN:
        auth = request.headers.get("authorization", "")
        return auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].encode(), config.METRICS_TOKEN.encode())
    # No token: only scrapers on the internal network. Anything that came through the reverse proxy carries
    # X-Forwarded-For (Caddy also answers /metrics with 404 itself).
    return "x-forwarded-for" not in request.headers


def metrics_response(request: Request):
    if not metrics_allowed(request):
        return PlainTextResponse("Not found", status_code=404)
    return PlainTextResponse(METRICS.render(), media_type="text/plain; version=0.0.4", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ middleware
def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    if path:
        return path
    p = request.url.path
    if p.startswith("/api/") or p in ("/healthz", "/readyz", "/metrics"):
        # Answered before routing (401, 403, 429 from the guard): find the template it would have matched.
        from starlette.routing import Match
        for r in getattr(request.app, "routes", []):
            try:
                if r.matches(request.scope)[0] == Match.FULL and getattr(r, "path", None):
                    return r.path
            except Exception:
                continue
        return "/api/(unmatched)" if p.startswith("/api/") else p
    return "(static)"


def install(app):
    @app.middleware("http")
    async def observe(request: Request, call_next):
        incoming = request.headers.get("x-request-id", "")
        rid = incoming if _RID_OK.match(incoming) else secrets.token_hex(8)
        token = request_id.set(rid)
        start = time.perf_counter()
        with METRICS.lock:
            METRICS.in_flight += 1
        status = 500
        try:
            resp = await call_next(request)
            status = resp.status_code
            resp.headers["X-Request-ID"] = rid
            return resp
        except Exception:
            with METRICS.lock:
                METRICS.errors += 1
            logging.getLogger("cataphract.http").exception("unhandled error on %s %s", request.method, _route_template(request))
            raise
        finally:
            took = time.perf_counter() - start
            with METRICS.lock:
                METRICS.in_flight -= 1
            route = _route_template(request)
            if route != "/metrics":
                METRICS.observe(request.method, route, status, took)
            # Every API call; pages and assets only when they fail (they would otherwise drown the API lines).
            if route not in ("/healthz", "/readyz", "/metrics") and (request.url.path.startswith("/api/") or status >= 400):
                p = getattr(request.state, "principal", None)
                access_log.info("%s %s %d %.0fms", request.method, route, status, took * 1000,
                                extra={"method": request.method, "route": route, "status": status,
                                       "duration_ms": round(took * 1000, 1), "org_id": getattr(p, "org_id", None) or ""})
            request_id.reset(token)


def current_request_id() -> Optional[str]:
    return request_id.get() or None
