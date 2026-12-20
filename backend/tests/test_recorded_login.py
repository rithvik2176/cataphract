"""Recorded sign-in for authenticated scans (app/login.py) against testlab/login_lab.py, whose sessions run out."""
import asyncio
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "testlab"))

from login_lab import EMAIL, PASSWORD, build_app  # noqa: E402


def _port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def lab(monkeypatch, request):
    """(base url, lab state). Parametrize with expire_after via indirect=True, default 1000."""
    import uvicorn
    from app import config
    monkeypatch.setattr(config, "ALLOW_PRIVATE", True)
    app = build_app(expire_after=getattr(request, "param", 1000))
    port = _port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", app.state.lab
    srv.should_exit = True


def _recipe(base, **kw):
    from app.models import LoginRecipe
    d = {"url": base + "/login", "username": EMAIL, "password": PASSWORD, "check_text": "Sign out",
         "check_url": base + "/dashboard", **kw}
    return LoginRecipe.model_validate(d)


def _client(base):
    from app.net import SafeClient
    cfg = SimpleNamespace(concurrency=3, max_requests=500, timeout_s=5, delay_ms=0, custom_headers={})
    return SafeClient(base + "/", cfg, asyncio.Event())


def _session(base, recipe):
    from app.login import Session
    c = _client(base)
    s = Session(c, recipe, base + "/")
    c.session = s
    return c, s


# ------------------------------------------------------------------ the sign-in itself
@pytest.mark.parametrize("lab", [5], indirect=True)
def test_form_sign_in_keeps_csrf_and_signs_in_again_when_the_session_runs_out(lab):
    base, state = lab

    async def main():
        c, s = _session(base, _recipe(base))
        try:
            await s.sign_in()
            pages = [await c.request("GET", f"{base}/orders/{n}") for n in range(1, 9)]
            pages += [await c.request("GET", f"{base}/account", follow_redirects=False) for _ in range(4)]
            return s, pages
        finally:
            await c.close()
    s, pages = asyncio.run(main())
    assert all(p.status == 200 and "/login" not in p.url for p in pages)   # never scanned signed out
    assert all("Order" in p.text for p in pages[:8]) and all("Account" in p.text for p in pages[8:])
    assert s.sign_ins >= 3 and len(s.lost) == s.sign_ins - 1 and s.gave_up is None
    assert s.lost[0]["why"] == "redirected to the sign-in page"
    assert state["sign_ins"] == s.sign_ins


def test_json_token_sign_in_and_a_check_that_drops_the_token_is_left_alone(lab):
    base, state = lab

    async def main():
        c, s = _session(base, _recipe(base, mode="json", url=base + "/api/login", username_field="email",
                                      token_path="data.token", check_url=base + "/api/me", check_text=EMAIL))
        try:
            await s.sign_in()
            me = await c.request("GET", base + "/api/me")
            stripped = await c.request("GET", base + "/api/me", headers={"Authorization": None})   # "without credentials"
            tampered = await c.request("GET", base + "/api/me", headers={"Authorization": "Bearer forged"})
            return s, me, stripped, tampered
        finally:
            await c.close()
    s, me, stripped, tampered = asyncio.run(main())
    assert me.status == 200 and me.req_headers["Authorization"].startswith("Bearer ")
    assert stripped.status == 401 and tampered.status == 401
    assert s.sign_ins == 1 and s.lost == []          # deliberate credential changes never trigger a sign-in


@pytest.mark.parametrize("lab", [2], indirect=True)
def test_when_signing_in_again_fails_the_scan_says_so(lab):
    base, state = lab

    async def main():
        c, s = _session(base, _recipe(base))
        try:
            await s.sign_in()
            state["disabled"] = True
            last = None
            for n in range(1, 6):
                last = await c.request("GET", f"{base}/orders/{n}")
            return s, last
        finally:
            await c.close()
    s, last = asyncio.run(main())
    assert s.gave_up and "signing in again failed" in s.gave_up
    assert last.url.endswith("/login")                # served signed out, and recorded as such
    assert s.sign_ins == 2                            # gave up once, not on every later request


@pytest.mark.parametrize("lab", [0], indirect=True)
def test_a_site_that_ends_every_session_is_reported_not_looped(lab):
    from app.login import LoginFailed
    base, _ = lab

    async def main():
        c, s = _session(base, _recipe(base))
        try:
            await s.sign_in()
        finally:
            await c.close()
    with pytest.raises(LoginFailed, match="sent the scanner back to the sign-in page"):
        asyncio.run(main())


def test_wrong_password_and_off_site_sign_in_are_refused_with_a_reason(lab):
    from app.login import LoginFailed
    base, _ = lab

    async def attempt(recipe):
        c, s = _session(base, recipe)
        try:
            await s.sign_in()
        finally:
            await c.close()
    with pytest.raises(LoginFailed, match="does not show 'Sign out'|sign-in page"):
        asyncio.run(attempt(_recipe(base, password="wrong")))
    with pytest.raises(LoginFailed, match="single sign-on"):
        asyncio.run(attempt(_recipe(base, url="https://idp.example.com/login")))


def test_a_request_without_cookies_carries_none_even_to_an_ip_address(lab):
    """httpx's own cookie jar used to resend the session to IP-addressed targets after send_cookies=False."""
    base, state = lab

    async def main():
        c, s = _session(base, _recipe(base))
        try:
            await s.sign_in()
            return await c.request("GET", base + "/admin", follow_redirects=False, send_cookies=False)
        finally:
            await c.close()
    r = asyncio.run(main())
    assert r.status == 302 and state["admin_anonymous"] == 1


def test_the_password_never_leaves_the_encrypted_payload():
    from app.models import ScanConfig
    cfg = ScanConfig.model_validate({"login": {"url": "https://a.test/login", "username": "u", "password": "s3cret",
                                               "check_text": "Sign out", "extra_fields": {"pin": "1234"}}})
    shown = cfg.redacted()
    assert shown["login"]["password"] == "[redacted]" and shown["login"]["extra_fields"] == {"pin": "[redacted]"}
    assert "s3cret" not in str(shown) and "1234" not in str(shown)
    assert cfg.has_session


def test_a_retest_never_replays_the_redacted_password():
    from app.verify import retest_config
    doc = {"config": {"login": {"url": "https://a.test/login", "username": "u", "password": "[redacted]", "check_text": "x"}}}
    assert retest_config(doc, {"check_id": "A05-X", "owasp": "A05"}).login is None


def test_the_profile_counts_a_recorded_sign_in_as_authenticated():
    from app.assets import web_profile
    from app.models import ScanConfig
    cfg = ScanConfig.model_validate({"login": {"url": "https://a.test/login", "username": "u", "password": "p", "check_text": "x"}})
    assert web_profile(cfg, None, "org") == "authenticated"
    assert web_profile(cfg, "basic", "org") == "authenticated"


# ------------------------------------------------------------------ a whole scan
@pytest.mark.parametrize("lab", [12], indirect=True)
def test_a_scan_stays_signed_in_and_reports_anonymous_access_truthfully(lab):
    from app.models import ScanConfig
    from app.orchestrator import Scan
    base, state = lab
    cfg = ScanConfig(modules=["A01", "A05"], max_pages=20, max_requests=1500, concurrency=3, delay_ms=0,
                     login=_recipe(base).model_dump())
    scan = Scan(base + "/dashboard", cfg)
    asyncio.run(scan.run())
    doc = scan.snapshot(full=True)
    assert doc["status"] == "completed", doc.get("error")
    login = doc["extra"]["login"]
    assert login["sign_ins"] >= 2 and login["sessions_lost"] >= 1 and login["gave_up"] is None
    assert state["authed_requests"] > 30                        # the scan really worked signed in
    assert "/orders/" in str(doc.get("site"))                    # signed-in pages were crawled
    # /admin is open to the signed-in test user but not to anonymous visitors: no "without authentication" finding.
    assert not [f for f in doc["findings"] if f["check_id"] in ("A01-ADMIN-EXPOSED", "A01-API-UNAUTH") and "/admin" in (f.get("url") or "")]
    assert state["admin_anonymous"] >= 1                         # it was probed anonymously
    assert "s3cret" not in str(doc) and PASSWORD not in str(doc["config"])


def test_a_scan_that_cannot_sign_in_fails_and_returns_its_credits(lab, monkeypatch):
    from app import entitlements
    from app.models import ScanConfig
    from app.orchestrator import Scan
    base, _ = lab
    refunds = []
    monkeypatch.setattr(entitlements, "refund", lambda org, op, charged, ref="", reason="refund": refunds.append((org, op, charged)))
    cfg = ScanConfig(modules=["A05"], login=_recipe(base, password="wrong").model_dump())
    scan = Scan(base + "/", cfg, org_id="org_x", meta={"credits": 3, "profile": "authenticated"})
    asyncio.run(scan.run())
    assert scan.status == "failed" and scan.error.startswith("Sign-in failed:")
    assert refunds == [("org_x", "authenticated_scan", 3)]
