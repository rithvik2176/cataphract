"""Browser-based testing (headless Chromium) against a local app: proven DOM XSS, storage tokens, origin pinning."""
import asyncio
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

pytest.importorskip("playwright")

from app.browser import BrowserTester  # noqa: E402

VULN = """<!doctype html><html><body><div id="x"></div><a href="/spa/settings">Settings</a>
<script src="https://cdn.third-party.test/lib.js"></script>
<script>
document.getElementById('x').innerHTML = decodeURIComponent(location.hash.slice(1));
localStorage.setItem('auth_token', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVlLWhlcmU');
fetch('/api/me').catch(() => {});
</script></body></html>"""
SAFE = """<!doctype html><html><body><div id="x"></div><script>
document.getElementById('x').textContent = decodeURIComponent(location.hash.slice(1));
</script></body></html>"""


def serve():
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse
    import uvicorn
    app = FastAPI()
    hits = []

    @app.middleware("http")
    async def log(request, call_next):
        hits.append((request.url.path, request.headers.get("x-test-session")))
        return await call_next(request)

    @app.get("/")
    def root():
        return HTMLResponse(VULN)

    @app.get("/safe")
    def safe():
        return HTMLResponse(SAFE)

    @app.get("/api/me")
    def me():
        return JSONResponse({"id": 1})
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.1)
    return f"http://127.0.0.1:{port}", hits, server


class Ctx:
    def __init__(self):
        self.found = []
        self.site = SimpleNamespace(pages={}, param_urls=[])

    def add(self, **kw):
        self.found.append(kw)


def test_browser_proves_dom_xss_and_stays_on_origin():
    base, hits, server = serve()
    try:
        ctx = Ctx()
        bt = BrowserTester(ctx, base + "/", {"X-Test-Session": "s1"})
        r = asyncio.run(bt.run())
        bt.report(r)
        by = {f["check_id"]: f for f in ctx.found}
        assert by["A05-DOM-XSS"]["status"] == "confirmed" and by["A05-DOM-XSS"]["evidence"]["executed"] is True
        assert "#" in by["A05-DOM-XSS"]["evidence"]["payload_url"]                     # fragment vector: DOM-based
        assert by["A07-TOKEN-IN-STORAGE"]["parameter"] == "localStorage:auth_token"
        surf = by["RECON-BROWSER-SURFACE"]["evidence"]
        assert any(u.endswith("/spa/settings") for u in surf["routes"]) and any(x.endswith("/api/me") for x in surf["xhr"])
        assert "cdn.third-party.test" in surf["blocked_third_party_hosts"]            # third-party request aborted
        assert hits and all(h == "s1" for _, h in hits)                                 # session header on same-origin only
        ctx2 = Ctx()
        bt2 = BrowserTester(ctx2, base + "/safe", {})
        bt2.report(asyncio.run(bt2.run()))
        assert not any(f["check_id"].startswith("A05-") for f in ctx2.found)            # textContent: no false positive
    finally:
        server.should_exit = True
