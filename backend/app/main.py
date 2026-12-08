"""FastAPI application: REST API + static dashboard."""
import re
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import assets, config, db, entitlements, report, security, store
from .scan_gate import plan_scan
from typing import Dict, Optional
from .api_auth import router as auth_router
from .checks import catalog
from .models import ScanRequest
from .net import TargetError, normalize_target, validate_url
from .orchestrator import get_manager

PUBLIC_API = {"/api/auth/state", "/api/auth/login", "/api/auth/register", "/api/auth/sso/start", "/api/auth/password-reset/request",
              "/api/auth/password-reset/confirm", "/api/auth/verify-email/confirm", "/api/auth/verify-email/resend",
              "/api/billing/stripe/webhook",
              "/api/catalog", "/api/billing/razorpay/webhook", "/api/contact",
              "/api/v1/meta", "/api/v1/auth/device", "/api/v1/auth/token"}
SITE_PAGES = {"home": "index", "pricing": "pricing", "web-security": "web-security", "cloud-security": "cloud-security",
              "ai-security": "ai-security", "features": "features", "docs": "docs", "about": "about", "contact": "contact"}
SIGNED_WEBHOOKS = {"/api/billing/stripe/webhook", "/api/billing/razorpay/webhook"}  # authenticated by signature, not session/CSRF
MAX_BODY = 8 * 1024 * 1024
SNAPSHOT_PATH = re.compile(r"^/api/v1/projects/[A-Za-z0-9_]{1,40}/snapshots$")
SNAPSHOT_MAX = 50 * 1024 * 1024  # snapshots.MAX_COMPRESSED


@asynccontextmanager
async def lifespan(app):
    from .deploy import enforce_production_safety
    enforce_production_safety()
    from . import observability
    observability.setup()
    from . import migrations
    migrations.startup()  # baseline schema + versioned migrations, under the schema lock
    from . import pentest
    if config.ROLE == "all":
        from .intel import service as intel_service
        intel_service.recover()
        pentest.recover()
        from .agents import runtime as agent_runtime
        agent_runtime.recover()
        from . import verify
        verify.recover()
        from .services import analysis_service
        analysis_service.recover()
        from .services import verification_service
        verification_service.recover()
    if config.ROLE == "all":
        db.mark_interrupted()  # distributed: workers own running scans; the reaper handles lost ones
    security.fernet()
    get_manager()
    from .remediation.orchestrator import get_jobs
    get_jobs().recover()
    from .monitoring.scheduler import get_scheduler
    get_scheduler().start()
    yield


app = FastAPI(title="Cataphract", version="2.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        # Refuse oversized bodies before anything reads them (the largest legitimate body is a ~5 MB API spec). Bodies
        # without a Content-Length are bounded by the reverse proxy (deploy/Caddyfile request_body max_size).
        try:
            size = int(request.headers.get("content-length") or 0)
        except ValueError:
            return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        # CLI source snapshots are the one larger body; snapshots.intake also counts the bytes it actually receives.
        limit = (1_000_000 if path in SIGNED_WEBHOOKS else SNAPSHOT_MAX if SNAPSHOT_PATH.match(path) and request.method == "POST"
                 else MAX_BODY)
        if size > limit:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
    if path.startswith("/api/"):
        request.state.principal = security.principal_from_request(request)
        via_key = False
        auth = request.headers.get("authorization", "")
        if request.state.principal is None and auth.startswith(("Bearer ctpa_", "Bearer ctpr_")):
            # CLI device tokens: personal, scoped, and only for the versioned CLI API, whose routes check scopes.
            from .cli_auth import principal_for as cli_principal
            _, pc = cli_principal(auth)
            if pc is None:
                return JSONResponse({"detail": "Invalid or expired CLI token. Run `cataphract auth login`."}, status_code=401)
            if not path.startswith("/api/v1/"):
                return JSONResponse({"detail": "CLI tokens can only call the /api/v1 CLI API"}, status_code=403)
            request.state.principal, via_key = pc, True
        elif request.state.principal is None and auth.startswith("Bearer ctph_"):
            from .api_keys import allowed, principal_for
            pk = principal_for(auth)
            if pk is None:
                return JSONResponse({"detail": "Invalid or revoked API key"}, status_code=401)
            if not allowed(request.method, path):
                return JSONResponse({"detail": "API keys may only start and read scans, upload code for analysis, read findings "
                                               "and reports, and evaluate CI gates"}, status_code=403)
            request.state.principal, via_key = pk, True
        if path not in SIGNED_WEBHOOKS and not via_key and not security.csrf_ok(request):
            return JSONResponse({"detail": "CSRF check failed"}, status_code=403)
        if path not in PUBLIC_API and request.state.principal is None:
            return JSONResponse({"detail": "Authentication required"}, status_code=401)
        from .deploy import rate_limited
        why = rate_limited(request, request.state.principal)
        if why:
            return JSONResponse({"detail": why}, status_code=429, headers={"Retry-After": "60"})
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if config.PRODUCTION and config.PUBLIC_URL.startswith("https://"):
        # Also set by the bundled Caddy config; repeated here so deployments behind any other proxy keep it.
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    if path.endswith("report.html"):
        # The report embeds content from scanned sites (escaped). Sandboxing gives it an opaque origin as defence in
        # depth: even a missed escape could not read the console's cookies or call the API. allow-modals: Save as PDF.
        resp.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
                                                   "sandbox allow-scripts allow-modals allow-popups allow-popups-to-escape-sandbox")
    else:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'")
    return resp


from . import observability  # noqa: E402

# Added after `guard`, so it is the outermost middleware: request IDs and timing cover everything guard does.
observability.install(app)


@app.get("/metrics", include_in_schema=False)
def metrics(request: Request):
    return observability.metrics_response(request)


@app.get("/canary/{token}")
def canary_page(token: str, request: Request, d: str = ""):
    """Public poisoned page for indirect prompt-injection tests (see aisec/canary.py)."""
    from .aisec import canary
    from .deploy import client_ip, rate_limited
    if rate_limited(request, None):
        return PlainTextResponse("Too many requests", status_code=429)
    content = canary.fetch(token[:64], client_ip(request), request.headers.get("user-agent", ""), d[:4000])
    if content is None:
        return PlainTextResponse("Not found", status_code=404)
    if token.endswith(".png"):
        return Response(b"\x89PNG\r\n\x1a\n", media_type="image/png", headers={"Cache-Control": "no-store"})
    return HTMLResponse(content, headers={"Content-Security-Policy": "sandbox; default-src 'none'", "X-Robots-Tag": "noindex, nofollow",
                                          "Cache-Control": "no-store"})


@app.get("/healthz")
def healthz():
    from .deploy import health
    return health()


@app.get("/readyz")
def readyz():
    from .deploy import readiness
    ok, body = readiness()
    return JSONResponse(body, status_code=200 if ok else 503)


app.include_router(auth_router)
from .api_repos import router as repos_router  # noqa: E402
from .api_remediation import router as remediation_router  # noqa: E402

from .api_monitoring import router as monitoring_router  # noqa: E402
from .api_asm import router as asm_router  # noqa: E402

app.include_router(asm_router)
from .api_sso import callback_router as sso_callback_router, router as sso_router  # noqa: E402
from .api_billing import router as billing_router  # noqa: E402
from .api_assets import router as assets_router  # noqa: E402
from .api_admin import router as admin_router  # noqa: E402
from .api_cloud import router as cloud_router  # noqa: E402
from .api_agents import router as agents_router  # noqa: E402
from .api_keys import router as keys_router  # noqa: E402
from .api_ticketing import router as ticketing_router  # noqa: E402
from .api_agency import router as agency_router  # noqa: E402

app.include_router(billing_router)
app.include_router(assets_router)
app.include_router(admin_router)
app.include_router(cloud_router)
app.include_router(agents_router)
app.include_router(keys_router)
app.include_router(ticketing_router)
app.include_router(agency_router)
from .api_intel import router as intel_router  # noqa: E402
from .trust import public as trust_public, router as trust_router  # noqa: E402

app.include_router(intel_router)
app.include_router(trust_router)
app.include_router(trust_public)
from .api_pentest import router as pentest_router  # noqa: E402

app.include_router(pentest_router)

app.include_router(sso_router)
app.include_router(sso_callback_router)

app.include_router(repos_router)
app.include_router(remediation_router)
app.include_router(monitoring_router)
from .api_v1 import console as cli_console_router, router as v1_router  # noqa: E402

app.include_router(v1_router)
app.include_router(cli_console_router)


class ValidateReq(BaseModel):
    target: str


@app.post("/api/validate")
async def api_validate(req: ValidateReq, request: Request):
    security.require(request, "member")
    try:
        url = normalize_target(req.target)
        info = await validate_url(url)
        return {"ok": True, "url": url, **info}
    except TargetError as e:
        return {"ok": False, "error": str(e)}


@app.get("/api/checks")
def api_checks(request: Request):
    from .aisec import LLM_CATALOG
    from .apisec import API_CATALOG
    from .taxonomy import public as classes
    return {"categories": catalog(), "api_categories": API_CATALOG, "llm_categories": LLM_CATALOG, "classes": classes(),
            "allow_private": config.ALLOW_PRIVATE}


@app.post("/api/scans", status_code=201)
async def api_start(req: ScanRequest, request: Request):
    p = security.require(request, "member")
    if not req.authorized:
        raise HTTPException(400, "You must confirm you own or are authorized to test this target.")
    try:
        url = normalize_target(req.target)
        await validate_url(url)
    except TargetError as e:
        raise HTTPException(400, str(e))
    plan = plan_scan(p.org_id, req.config, req.profile)
    asset = assets.resolve_for_scan(p.org_id, p.user_id, plan["asset_kind"], url, plan["op"])
    charged = entitlements.spend(p.org_id, plan["op"], ref=url, user_id=p.user_id)
    try:
        scan = get_manager().start(url, req.config, p.org_id, p.user_id,
                                   meta={"asset_id": asset["id"], "division": plan["division"], "profile": plan["profile"],
                                         "credits": charged, "tools": plan.get("tools", []), "features": plan.get("features")})
    except Exception:
        entitlements.refund(p.org_id, plan["op"], charged, ref=url)
        raise
    entitlements.count_scan(p.org_id, plan["division"])
    store.audit(p.org_id, p.user_id, "scan.start", url, {"scan_id": scan.id, "authorized_attestation": True, "profile": plan["profile"],
                                                         "asset_id": asset["id"], "credits": charged}, security.client_ip(request))
    return {"id": scan.id, "target": scan.target, "profile": plan["profile"], "asset_id": asset["id"], "credits_charged": charged}




class RetestIn(BaseModel):
    headers: Dict[str, str] = {}
    job_id: Optional[str] = None


@app.post("/api/scans/{scan_id}/findings/{finding_id}/retest", status_code=202)
async def api_retest(scan_id: str, finding_id: str, body: RetestIn, request: Request):
    """Re-run the check that produced a finding against the live target and record fixed / still reproducible."""
    from . import verify
    from .models import _clean_headers
    p = security.require(request, "member")
    if body.job_id and not store.get_job(p.org_id, body.job_id):
        raise HTTPException(404, "Remediation job not found")
    return verify.start(p.org_id, p.user_id, scan_id, finding_id, _clean_headers(body.headers), body.job_id)


@app.get("/api/findings/{fingerprint}/verifications")
def api_verifications(fingerprint: str, request: Request):
    from . import verify
    p = security.require(request)
    return verify.history(p.org_id, fingerprint[:40])


@app.get("/api/scans")
def api_list(request: Request):
    p = security.require(request)
    m = get_manager()
    cutoffs = {d: entitlements.history_cutoff(p.org_id, d) for d in ("web", "cloud", "ai")}
    out = [r for r in db.list_scans(p.org_id)
           if cutoffs.get(r.get("division") or "web") is None or (r["created"] or 0) >= cutoffs[r.get("division") or "web"]]
    for row in out:
        live = m.active.get(row["id"])
        if live and live.org_id == p.org_id:
            snap = live.snapshot(full=False)
            row.update(status=snap["status"], summary=snap["summary"], progress=snap["progress"])
    return out


def scan_doc(org_id: str, scan_id: str, since: int = 0):
    live = get_manager().active.get(scan_id)
    if live and live.org_id == org_id:
        return live.snapshot(since=since)
    d = db.get(scan_id, org_id)
    if not d:
        raise HTTPException(404, "Scan not found")
    entitlements.check_history(org_id, d.get("division"), d.get("created"))
    if since:
        d["events"] = d.get("events", [])[since:] if since < d.get("event_count", 0) else []
    if d.get("findings") and d.get("status") == "completed":
        try:  # re-prioritize against current threat feeds (a CVE may have entered KEV since the scan)
            from .intel import rescore
            from .risk import summarize
            rescore(d["findings"])
            d["summary"] = summarize(d["findings"])
        except Exception:
            pass
    return d


@app.get("/api/scans/{scan_id}")
def api_get(scan_id: str, request: Request, since: int = 0):
    p = security.require(request)
    return scan_doc(p.org_id, scan_id, since)


@app.post("/api/scans/{scan_id}/cancel")
def api_cancel(scan_id: str, request: Request):
    p = security.require(request, "member")
    from . import taskqueue
    # Another organisation's scan (or no scan) is 404, never 409: the answer must not reveal that the id exists.
    d = db.get(scan_id, p.org_id)
    if not d:
        raise HTTPException(404, "Scan not found")
    if taskqueue.distributed():
        if d["status"] not in ("queued", "running") or not taskqueue.request_cancel("scan", scan_id):
            raise HTTPException(409, "Scan is not running")
        if not taskqueue.active("scan", scan_id):  # was still queued: cancelled before any worker picked it up
            d.update(status="cancelled", phase="cancelled", finished=time.time())
            db.save(d)
    else:
        live = get_manager().active.get(scan_id)
        if not live or live.org_id != p.org_id or not get_manager().cancel(scan_id):
            raise HTTPException(409, "Scan is not running")
    store.audit(p.org_id, p.user_id, "scan.cancel", scan_id, ip=security.client_ip(request))
    return {"ok": True}


@app.delete("/api/scans/{scan_id}")
def api_delete(scan_id: str, request: Request):
    p = security.require(request, "admin")
    m = get_manager()
    live = m.active.get(scan_id)
    if live and live.org_id == p.org_id and live.status in ("queued", "running"):
        raise HTTPException(409, "Cancel the scan before deleting it")
    if not db.delete(scan_id, p.org_id):
        raise HTTPException(404, "Scan not found")
    m.active.pop(scan_id, None)
    store.audit(p.org_id, p.user_id, "scan.delete", scan_id, ip=security.client_ip(request))
    return {"ok": True}


def _fname(d, ext):
    host = (d.get("target_info") or {}).get("host") or "target"
    return f"cataphract-report-{host}-{d['id']}.{ext}"


@app.get("/api/scans/{scan_id}/report.{fmt}")
def api_report(scan_id: str, fmt: str, request: Request, download: int = 0):
    p = security.require(request)
    d = scan_doc(p.org_id, scan_id)
    if fmt == "html":
        h = {"Content-Disposition": f'attachment; filename="{_fname(d, "html")}"'} if download else {}
        from . import agency
        return HTMLResponse(report.to_html(d, brand=agency.brand_for(p.org_id)), headers=h)
    if fmt == "json":
        return Response(report.to_json(d), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{_fname(d, "json")}"'})
    if fmt == "csv":
        return PlainTextResponse(report.to_csv(d), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="{_fname(d, "csv")}"'})
    if fmt == "sarif":
        return Response(report.to_sarif(d), media_type="application/sarif+json",
                        headers={"Content-Disposition": f'attachment; filename="{_fname(d, "sarif")}"'})
    raise HTTPException(404, "Unknown format")


app.mount("/static", StaticFiles(directory=str(config.FRONTEND_DIR)), name="static")


class ContactIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(max_length=200)
    company: str = Field("", max_length=120)
    topic: str = Field("Other", max_length=60)
    message: str = Field(min_length=1, max_length=4000)


@app.post("/api/contact", status_code=201)
def contact(body: ContactIn, request: Request):
    """Public contact form. Stored for platform admins (no outbound e-mail is triggered by visitors); rate-limited per IP
    by the guard middleware and capped per IP per day here."""
    import time as _t
    ip = security.client_ip(request)
    if not security.EMAIL_RX.match(body.email.strip().lower()):
        raise HTTPException(400, "Enter a valid e-mail address")
    if store.q("SELECT COUNT(*) AS n FROM contact_requests WHERE ip=? AND created>?", (ip, _t.time() - 86400), one=True)["n"] >= 5:
        raise HTTPException(429, "Too many messages today; please try again tomorrow")
    store.x("INSERT INTO contact_requests (id, name, email, company, topic, message, ip, created) VALUES (?,?,?,?,?,?,?,?)",
            (store.new_id("msg"), body.name.strip(), body.email.strip().lower(), body.company.strip(), body.topic.strip(),
             body.message.strip(), ip, _t.time()))
    return {"ok": True}


@app.get("/docs/{guide}")
def doc_page(guide: str):
    """Rendered documentation pages (frontend/site/docs/<guide>.html, built from docs/*.md)."""
    import re as _re
    if not _re.fullmatch(r"[a-z0-9-]{1,60}", guide):
        raise HTTPException(404)
    f = config.FRONTEND_DIR / "site" / "docs" / f"{guide}.html"
    if not f.is_file():
        raise HTTPException(404)
    return FileResponse(str(f))


@app.get("/{slug}")
def site_page(slug: str):
    """Public marketing pages at clean URLs; anything else falls through to the console SPA."""
    if slug in SITE_PAGES:
        return FileResponse(str(config.FRONTEND_DIR / "site" / f"{SITE_PAGES[slug]}.html"))
    if slug.startswith("api"):
        raise HTTPException(404)
    return FileResponse(str(config.FRONTEND_DIR / "index.html"))


@app.get("/{path:path}")
def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    return FileResponse(str(config.FRONTEND_DIR / "index.html"))
