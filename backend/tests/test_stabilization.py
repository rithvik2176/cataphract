"""Regression tests for the post-upgrade stabilization audit (STABILIZATION_AUDIT.md).

P0-1: the scan client must never send the customer's session to another origin, including on redirects.
P1-2: retesting an attack-simulation finding must not replay redacted identities or report it fixed.
"""
import asyncio
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def two_hosts(monkeypatch):
    """A target on 127.0.0.1 that redirects to a different host name (localhost) on another port."""
    import uvicorn
    from fastapi import FastAPI, Request
    from fastapi.responses import PlainTextResponse, RedirectResponse
    from app import config
    monkeypatch.setattr(config, "ALLOW_PRIVATE", True)
    seen = []
    other_p, target_p = _port(), _port()
    other, target = FastAPI(), FastAPI()

    @other.get("/collect")
    def collect(request: Request):
        seen.append(("other", request.headers.get("authorization"), request.headers.get("cookie"), request.headers.get("x-api-key")))
        return PlainTextResponse("ok")

    @target.get("/go")
    def go():
        return RedirectResponse(f"http://localhost:{other_p}/collect", status_code=302)

    @target.get("/me")
    def me(request: Request):
        seen.append(("target", request.headers.get("authorization"), request.headers.get("cookie"), request.headers.get("x-api-key")))
        return PlainTextResponse("ok")

    servers = []
    for app, p in ((other, other_p), (target, target_p)):
        srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=p, log_level="error"))
        threading.Thread(target=srv.run, daemon=True).start()
        servers.append(srv)
    for _ in range(50):
        if all(s.started for s in servers):
            break
        time.sleep(0.1)
    yield f"http://127.0.0.1:{target_p}", seen
    for s in servers:
        s.should_exit = True


def _client(base):
    from app.net import SafeClient
    cfg = SimpleNamespace(concurrency=2, max_requests=50, timeout_s=5, delay_ms=0,
                          custom_headers={"Authorization": "Bearer CUSTOMER-TOKEN", "Cookie": "session=CUSTOMER"})
    return SafeClient(base + "/", cfg, asyncio.Event())


def test_session_headers_never_follow_a_redirect_off_origin(two_hosts):
    base, seen = two_hosts

    async def main():
        c = _client(base)
        try:
            r = await c.request("GET", base + "/go", headers={"X-Api-Key": "IDENTITY-KEY"})
            await c.request("GET", base + "/me", headers={"X-Api-Key": "IDENTITY-KEY"})
            return r
        finally:
            await c.close()
    r = asyncio.run(main())
    assert r.status == 200 and "localhost" in r.url                     # the redirect itself is still followed
    other = [s for s in seen if s[0] == "other"]
    target = [s for s in seen if s[0] == "target"]
    assert other == [("other", None, None, None)]                       # nothing of the customer's leaves the origin
    assert target == [("target", "Bearer CUSTOMER-TOKEN", "session=CUSTOMER", "IDENTITY-KEY")]   # unchanged on-origin


def test_credentialed_origin_rule():
    from app.net import SafeClient
    cfg = SimpleNamespace(concurrency=1, max_requests=5, timeout_s=5, delay_ms=0, custom_headers={})
    http = SafeClient("http://app.test/", cfg, asyncio.Event())
    https = SafeClient("https://app.test:8443/", cfg, asyncio.Event())
    try:
        assert http.credentialed("http", "app.test", 80)
        assert http.credentialed("https", "app.test", 443)               # http -> https upgrade on the same host
        assert not http.credentialed("http", "app.test", 8080)           # another service on the host
        assert not http.credentialed("https", "evil.test", 443)
        assert not http.credentialed("http", "sub.app.test", 80)
        assert https.credentialed("https", "app.test", 8443)
        assert not https.credentialed("http", "app.test", 8443)          # never downgrade to cleartext
        assert not https.credentialed("https", "app.test", 443)
    finally:
        asyncio.run(http.close())
        asyncio.run(https.close())


def test_retest_never_replays_identities_and_refuses_simulation_findings():
    from fastapi import HTTPException
    from app import verify
    from app.models import ScanConfig
    stored = ScanConfig(custom_headers={"Cookie": "real"},
                        identities=[{"name": "alice", "role": "user", "headers": {"Cookie": "sid=a"}},
                                    {"name": "bob", "role": "user", "headers": {"Cookie": "sid=b"}}]).redacted()
    doc = {"config": stored, "kind": "web"}
    cfg = verify.retest_config(doc, {"owasp": "A01", "check_id": "A01-IDOR"})
    assert cfg.identities == [] and cfg.custom_headers == {} and cfg.modules == ["A01"]
    for cid in ("SIM-IDOR-CONFIRMED", "SIM-UNAUTH-ACCESS", "SIM-PRIV-ESC-VERTICAL"):
        with pytest.raises(HTTPException) as e:
            verify.retest_config(doc, {"owasp": "A01", "check_id": cid})
        assert e.value.status_code == 400 and "identities" in e.value.detail
