"""Insecure file upload module against testlab/vuln_lab.py (vulnerable) and an in-test hardened control."""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "testlab"))

from app.checks.upload import UploadTester, multipart  # noqa: E402
from app.crawler import Form  # noqa: E402
from app.net import Resp  # noqa: E402

T = "http://lab.test"


class Ctx:
    def __init__(self, app, form_path="/avatar", file_field="avatar"):
        from fastapi.testclient import TestClient
        self.tc = TestClient(app, base_url=T)
        self.target_url = T + "/"
        self.cfg = SimpleNamespace(custom_headers={}, submit_forms=True)
        self.site = SimpleNamespace(forms=[Form(page_url=T + form_path, action=T + form_path, method="POST", enctype="multipart/form-data",
                                                inputs=[{"name": "caption", "type": "text", "value": "me"},
                                                        {"name": file_field, "type": "file"}], html="")])
        self.found, self.requests = [], []

    def url(self, p):
        return T + p

    async def req(self, method, url, content=None, headers=None, follow_redirects=True, **kw):
        self.requests.append((method, url))
        r = self.tc.request(method, url, content=content, headers=headers or {}, follow_redirects=False)
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers), body=r.content, elapsed=0.0,
                    req_headers=headers or {})

    async def get(self, url, **kw):
        return await self.req("GET", url, **kw)

    def add(self, **kw):
        self.found.append(kw)


def hardened_app():
    app = FastAPI()
    store = {}

    @app.post("/avatar")
    async def up(request: Request):
        f = (await request.form())["avatar"]
        data = await f.read()
        if not data.startswith(b"\x89PNG"):
            return HTMLResponse("<p>Only PNG images are allowed</p>", 400)
        store["a1b2.png"] = data
        return HTMLResponse('<a href="/uploads/a1b2.png">view</a>')

    @app.get("/uploads/{name}")
    def get(name: str):
        return Response(store.get(name, b""), media_type="application/octet-stream", headers={"Content-Disposition": "attachment"})
    return app


def test_vulnerable_upload_is_confirmed_with_cleanup_note():
    import vuln_lab
    ctx = Ctx(vuln_lab.app)
    asyncio.run(UploadTester(ctx).run())
    by = {}
    for f in ctx.found:
        by.setdefault(f["check_id"], []).append(f)
    rce = by["A06-UPLOAD-RCE"][0]
    assert rce["status"] == "confirmed" and rce["parameter"] == "avatar" and "/uploads/ctph-" in rce["url"]
    assert "<?php" not in rce["evidence"]["body_excerpt"] and rce["evidence"]["declared_type"] == "image/png"
    xss = by["A06-UPLOAD-STORED-XSS"]
    assert {x["url"].rsplit(".", 1)[-1] for x in xss} == {"html", "svg"}
    assert all("remove them" in x["description"] and x["evidence"]["files_left"] for x in xss)
    assert all(u.startswith(T) for _, u in ctx.requests)                       # never leaves the scanned origin


def test_hardened_upload_has_no_findings():
    ctx = Ctx(hardened_app())
    asyncio.run(UploadTester(ctx).run())
    assert ctx.found == []


def test_multipart_encoding_round_trips():
    body, ctype = multipart({"caption": "x"}, "f", "a.txt", "text/plain", b"hello")
    assert ctype.startswith("multipart/form-data; boundary=ctph") and b'filename="a.txt"' in body and body.endswith(b"--\r\n")
