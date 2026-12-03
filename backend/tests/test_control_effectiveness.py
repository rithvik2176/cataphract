"""Security control effectiveness tests (JWT verification, rate-limit bypass, 401/403 bypass, CSRF enforcement,
input-filter bypass, time-based blind SQLi), run through the real ScanContext against an in-process vulnerable
app and a hardened control app. The hardened app must produce no bypass finding and a 'tested' control state."""
import asyncio
import base64
import hashlib
import hmac
import json
import sqlite3
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.checks.a01_access_control import A01  # noqa: E402
from app.checks.a05_injection import A05  # noqa: E402
from app.checks.a06_insecure_design import A06  # noqa: E402
from app.checks.a07_auth import A07  # noqa: E402
from app.checks.base import InjectionPoint, ScanContext  # noqa: E402
from app.crawler import Form  # noqa: E402
from app.net import Resp  # noqa: E402

T = "http://lab.test"
STRONG = "k3y-" + "9" * 40


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def make_jwt(claims, key=STRONG, alg="HS256"):
    h = b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    p = b64(json.dumps(claims).encode())
    sig = b64(hmac.new(key.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def build_app(vulnerable: bool) -> FastAPI:
    app = FastAPI()
    hits = {}
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.create_function("SLEEP", 1, lambda s: time.sleep(min(float(s), 5)) or 0)
    db.executescript("CREATE TABLE p(id INTEGER, name TEXT); INSERT INTO p VALUES (1,'Widget');")

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        orig = request.headers.get("x-original-url")
        if vulnerable and orig == "/manage":  # IIS/rewrite-style: the 'proxy' rule only saw '/'
            return "<h1>Management console</h1><table><tr><td>alice</td><td>admin</td></tr></table>"
        return "<h1>Home</h1><a href='/lookup?id=1'>x</a>"

    @app.get("/manage")
    def manage():
        return PlainTextResponse("Forbidden", status_code=403)

    @app.get("/lookup", response_class=HTMLResponse)
    def lookup(id: str = "1"):
        try:
            if vulnerable:
                # string context, so the engine's direct "' AND SLEEP(n)-- -" payload runs SLEEP once per matching row.
                # (Numeric context would rely on the "(SELECT 1 FROM (SELECT SLEEP(n))x)" payload, and newer SQLite
                # builds prune that unused subquery column without calling SLEEP, so the lab would not be vulnerable.)
                db.execute(f"SELECT name FROM p WHERE id = '{id}'").fetchall()
            else:
                db.execute("SELECT name FROM p WHERE id = ?", (id,)).fetchall()
        except Exception:
            pass
        return "<p>Lookup complete</p>"

    @app.get("/login", response_class=HTMLResponse)
    def login(request: Request):
        key = (request.headers.get("x-forwarded-for") if vulnerable else None) or request.client.host
        hits[key] = hits.get(key, 0) + 1
        if hits[key] > 5:
            return HTMLResponse("Too many requests", status_code=429)
        return "<form method=post action=/login><input name=user><input type=password name=pw></form>"

    @app.get("/profile", response_class=HTMLResponse)
    def profile():
        return "<form method=post action='/profile'><input type=hidden name=csrf_token value='tok123abc'><input name=bio></form>"

    @app.post("/profile", response_class=HTMLResponse)
    async def save(request: Request):
        form = dict(parse_qsl((await request.body()).decode()))
        if not vulnerable and form.get("csrf_token") != "tok123abc":
            return HTMLResponse("CSRF token invalid", status_code=403)
        return "<p>Profile saved</p>"

    @app.get("/filtered", response_class=HTMLResponse)
    def filtered(request: Request):
        vals = [v for k, v in parse_qsl(urlsplit(str(request.url)).query, keep_blank_values=True) if k == "q"]
        if vals and "<" in vals[0]:  # the 'WAF' inspects the first value
            return HTMLResponse("Blocked by WAF", status_code=403)
        v = vals[-1] if vulnerable else vals[0] if vals else ""  # the app reads the last value when vulnerable
        if not vulnerable:
            import html
            v = html.escape(v)
        return f"<p>Results for {v}</p>"

    @app.get("/api/me")
    def me(request: Request):
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return JSONResponse({"error": "unauthenticated"}, status_code=401)
        tok = auth[7:]
        try:
            h, p, s = tok.split(".")
            hdr, claims = json.loads(unb64(h)), json.loads(unb64(p))
        except Exception:
            return JSONResponse({"error": "bad token"}, status_code=401)
        if not vulnerable:
            if hdr.get("alg") != "HS256":
                return JSONResponse({"error": "alg"}, status_code=401)
            want = b64(hmac.new(STRONG.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(want, s) or claims.get("exp", 0) < time.time():
                return JSONResponse({"error": "invalid"}, status_code=401)
        return {"user": claims.get("sub"), "email": "alice@example.com", "orders": [1, 2, 3]}

    return app


class FakeClient:
    def __init__(self, app, cfg):
        from fastapi.testclient import TestClient
        self.tc = TestClient(app, base_url=T, raise_server_exceptions=False)
        self.cfg = cfg
        self.cookies, self.cookie_log, self.count, self.max = {}, [], 0, 100000

    async def request(self, method, url, *, headers=None, content=None, follow_redirects=True, max_body=2_000_000,
                      send_cookies=True, **kw):
        self.count += 1
        h = dict(self.cfg.custom_headers)
        h.update(headers or {})
        h = {k: v for k, v in h.items() if v is not None}
        t0 = time.monotonic()
        r = self.tc.request(method, url, content=content, headers=h, follow_redirects=follow_redirects)
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers), body=r.content,
                    elapsed=time.monotonic() - t0, req_headers=h, req_body=content if isinstance(content, str) else None)


class FakeScan:
    def __init__(self, features=None):
        self.findings, self.meta = [], ({"features": features} if features is not None else {})

    def on_finding(self, f):
        self.findings.append(f)

    def log(self, *a, **k):
        pass


def context(vulnerable, headers=None, forms=(), pages=("/",), features=None):
    cfg = SimpleNamespace(custom_headers=headers or {}, submit_forms=True, max_injection_points=40, timeout_s=5,
                          max_requests=100000)
    scan = FakeScan(features)
    client = FakeClient(build_app(vulnerable), cfg)
    ctx = ScanContext(scan, client, cfg, T + "/")
    ctx.site = SimpleNamespace(pages={T + p: None for p in pages}, js_endpoints=set(), forms=list(forms), param_urls=[])
    return ctx, scan


def ids(scan):
    return {f.check_id for f in scan.findings}


def run(coro):
    return asyncio.get_event_loop().run_until_complete(coro) if False else asyncio.run(coro)


# ------------------------------------------------------------------ JWT verification
def test_jwt_signature_not_verified_is_found_and_hardened_server_holds():
    tok = make_jwt({"sub": "alice", "exp": int(time.time()) + 3600})
    ctx, scan = context(True, {"Authorization": f"Bearer {tok}"}, pages=("/", "/api/me"))
    run(A07().jwt_session(ctx))
    assert {"A07-JWT-SIG-NOT-VERIFIED", "A07-JWT-ALG-NONE-ACCEPTED"} <= ids(scan)
    assert ctx.shared["controls"]["jwt"]["state"] == "bypassed"
    f = next(f for f in scan.findings if f.check_id == "A07-JWT-SIG-NOT-VERIFIED")
    assert f.status == "confirmed" and f.evidence["unauthenticated_status"] == 401
    assert tok not in json.dumps(f.evidence)  # the session token is never stored

    ctx, scan = context(False, {"Authorization": f"Bearer {tok}"}, pages=("/", "/api/me"))
    run(A07().jwt_session(ctx))
    assert not any(i.startswith("A07-JWT-") and i != "A07-JWT-VALIDATION-OK" for i in ids(scan))
    assert ctx.shared["controls"]["jwt"]["state"] == "tested"


def test_jwt_not_testable_without_token_dependent_endpoint():
    tok = make_jwt({"sub": "alice"})
    ctx, scan = context(True, {"Authorization": f"Bearer {tok}"}, pages=("/",))
    run(A07().jwt_session(ctx))
    assert "A07-JWT-NOT-TESTABLE" in ids(scan)
    assert ctx.shared["controls"]["jwt"]["state"] == "not_testable"


def test_control_tests_respect_plan_features():
    tok = make_jwt({"sub": "alice"})
    ctx, scan = context(True, {"Authorization": f"Bearer {tok}"}, pages=("/", "/api/me"), features=[])
    run(A07().jwt_session(ctx))
    assert "jwt" not in ctx.shared.get("controls", {})


# ------------------------------------------------------------------ rate limiting
def test_rate_limit_bypass_via_forwarded_header():
    forms = [Form(page_url=T + "/login", action=T + "/login", method="POST", enctype="application/x-www-form-urlencoded",
                  inputs=[{"name": "user", "type": "text"}, {"name": "pw", "type": "password"}], html="<form>")]
    ctx, scan = context(True, forms=forms)
    run(A06().rate_limit(ctx))
    assert "A06-RATE-LIMIT-BYPASS" in ids(scan)
    assert ctx.shared["controls"]["rate_limit"]["state"] == "bypassed"

    ctx, scan = context(False, forms=forms)
    run(A06().rate_limit(ctx))
    assert "A06-RATE-LIMIT-BYPASS" not in ids(scan) and "A06-RATE-LIMIT-OK" in ids(scan)
    assert ctx.shared["controls"]["rate_limit"]["state"] == "tested"


# ------------------------------------------------------------------ 401/403 bypass
def test_protected_path_bypass_with_x_original_url():
    ctx, scan = context(True)
    ctx.baseline = run(ctx.get(T + "/"))
    run(A01().admin_paths(ctx))
    assert "/manage" in ctx.shared["protected_paths"]
    run(A01().authz_bypass(ctx))
    f = next(f for f in scan.findings if f.check_id == "A01-AUTHZ-BYPASS")
    assert f.evidence["variant"] == "X-Original-URL header"

    ctx, scan = context(False)
    ctx.baseline = run(ctx.get(T + "/"))
    run(A01().admin_paths(ctx))
    run(A01().authz_bypass(ctx))
    assert "A01-AUTHZ-BYPASS" not in ids(scan)
    assert ctx.shared["controls"]["access_control"]["state"] == "tested"


# ------------------------------------------------------------------ CSRF
def test_csrf_token_presence_vs_enforcement():
    form = Form(page_url=T + "/profile", action=T + "/profile", method="POST", enctype="application/x-www-form-urlencoded",
                inputs=[{"name": "csrf_token", "type": "hidden", "value": "tok123abc"}, {"name": "bio", "type": "text"}], html="<form>")
    ctx, scan = context(True, forms=[form])
    run(A01().csrf_enforcement(ctx))
    assert "A01-CSRF-TOKEN-NOT-VALIDATED" in ids(scan)

    ctx, scan = context(False, forms=[form])
    run(A01().csrf_enforcement(ctx))
    assert "A01-CSRF-TOKEN-NOT-VALIDATED" not in ids(scan)
    assert ctx.shared["controls"]["csrf"]["state"] == "tested"


# ------------------------------------------------------------------ input filter bypass / time-based SQLi
def test_xss_filter_bypass_through_parameter_pollution():
    pt = InjectionPoint("GET", T + "/filtered", {"q": "hello"}, "q", "query")
    ctx, scan = context(True)
    base = run(ctx.send(pt, "hello"))
    run(A05().xss(ctx, pt, base))
    f = next(f for f in scan.findings if f.check_id == "A05-XSS-FILTER-BYPASS")
    assert "parameter pollution" in f.title and f.evidence["blocked_status"] == 403

    ctx, scan = context(False)
    base = run(ctx.send(pt, "hello"))
    run(A05().xss(ctx, pt, base))
    assert not ids(scan) & {"A05-XSS-FILTER-BYPASS", "A05-XSS-REFLECTED"}
    assert ctx.shared["controls"]["input_filter"]["state"] == "tested"


def test_time_based_blind_sqli_with_control_and_repeat():
    pt = InjectionPoint("GET", T + "/lookup", {"id": "1"}, "id", "query")
    ctx, scan = context(True)
    run(A05().sqli_time_phase(ctx, [pt]))
    f = next(f for f in scan.findings if f.check_id == "A05-SQLI-TIME")
    t = f.evidence["timings"]
    assert t["delay"] >= 1.6 and t["repeat"] >= 1.6 and t["control"] < 1.0

    ctx, scan = context(False)
    run(A05().sqli_time_phase(ctx, [pt]))
    assert "A05-SQLI-TIME" not in ids(scan)
