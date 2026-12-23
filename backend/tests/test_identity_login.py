"""Test identities that sign in by themselves (app/identity_login.py), against an app whose sessions run out."""
import asyncio
import secrets
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.models import ApiIdentity, ScanConfig  # noqa: E402

PASSWORDS = {"alice": "pw-alice-1", "bob": "pw-bob-1", "root": "pw-root-1"}
NOTES = {1: ("alice", "Plates for the spring edition"), 2: ("bob", "Seal dies, second batch"), 3: ("root", "Payroll run")}


def build(lasts):
    """Alice may read Bob's notes (the flaw). /staff sends anyone but root to the sign-in page, session or not."""
    app, sessions, state = FastAPI(title="Notes"), {}, {"sign_ins": [], "disabled": False}
    app.state.lab = state

    def who(sid):
        left = sessions.get(sid)
        if not left or left[1] <= 0:
            return None
        left[1] -= 1
        return left[0]

    def new(user):
        sid = secrets.token_hex(8)
        sessions[sid] = [user, lasts]
        state["sign_ins"].append(user)
        return sid

    def shell(user, body):
        return HTMLResponse(f"<html><body><a href='/home'>Home</a> <a href='/staff'>Staff</a> Signed in as {user} {body}</body></html>")

    @app.get("/", response_class=HTMLResponse)
    def index():
        return HTMLResponse("<html><body><h1>Notes</h1><a href='/login'>Sign in</a> <a href='/home'>Home</a></body></html>")

    @app.get("/login")
    def form():
        return HTMLResponse("<form method='post' action='/login'><input name='user'><input type='password' name='pw'><button>Go</button></form>")

    @app.post("/login")
    async def login(request: Request):
        f = await request.form()
        if state["disabled"] or PASSWORDS.get(f.get("user")) != f.get("pw"):
            return HTMLResponse("<p>Wrong user name or password</p>")
        r = RedirectResponse("/home", 303)
        r.set_cookie("sid", new(f["user"]), httponly=True)
        return r

    @app.get("/home")
    def home(request: Request):
        user = who(request.cookies.get("sid"))
        if not user:
            return RedirectResponse("/login", 302)
        return shell(user, " ".join(f"<a href='/notes/{n}'>Note {n}</a>" for n, (o, _) in NOTES.items() if o == user))

    @app.get("/notes/{n}")
    def note(n: int, request: Request):
        user = who(request.cookies.get("sid"))
        if not user:
            return RedirectResponse("/login", 302)
        return shell(user, f"<h1>Note {n}</h1><p>{NOTES[n][1]}, kept by {NOTES[n][0]}</p>") if n in NOTES else HTMLResponse("none", 404)

    @app.get("/staff")
    def staff(request: Request):
        return shell("root", "<h1>Staff</h1><a href='/staff/search?q=march'>Search</a>") if who(request.cookies.get("sid")) == "root" \
            else RedirectResponse("/login", 302)

    @app.get("/staff/search")
    def search(request: Request, q: str = ""):
        if who(request.cookies.get("sid")) != "root":
            return RedirectResponse("/login", 302)
        return shell("root", f"<h1>Results for {q}</h1>")        # the flaw: q is not escaped

    # ---- the same as an API with bearer tokens
    @app.post("/api/token")
    async def token(request: Request):
        b = await request.json()
        if PASSWORDS.get(b.get("username")) != b.get("password"):
            return JSONResponse({"error": "no"}, 401)
        return {"data": {"token": new(b["username"])}}

    def bearer(request):
        return who(request.headers.get("authorization", "")[7:])

    @app.get("/api/me")
    def me(request: Request):
        u = bearer(request)
        return {"signed_in_as": u} if u else JSONResponse({"error": "token"}, 401)

    @app.get("/api/notes")
    def notes(request: Request):
        u = bearer(request)
        return [{"id": n, "text": t} for n, (o, t) in NOTES.items() if o == u] if u else JSONResponse({"error": "token"}, 401)

    @app.get("/api/notes/{note_id}")
    def one(note_id: int, request: Request):
        u = bearer(request)
        if not u:
            return JSONResponse({"error": "token"}, 401)
        return {"id": note_id, "text": NOTES[note_id][1], "owner": NOTES[note_id][0]} if note_id in NOTES else JSONResponse({}, 404)
    return app


@pytest.fixture
def lab(monkeypatch, request):
    import uvicorn
    from app import config
    monkeypatch.setattr(config, "ALLOW_PRIVATE", True)
    app = build(getattr(request, "param", 100000))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", app.state.lab
    srv.should_exit = True


def ident(base, name, role="user", password=None, **kw):
    return ApiIdentity(name=name, role=role, login={"url": base + "/login", "username": name, "password": password or PASSWORDS[name],
                                                   "check_text": f"Signed in as {name}", "check_url": base + "/home", **kw})


def token_ident(base, name):
    return ApiIdentity(name=name, login={"mode": "json", "url": base + "/api/token", "username": name, "password": PASSWORDS[name], "token_path": "data.token",
                                         "check_text": f'"signed_in_as":"{name}"', "check_url": base + "/api/me"})


def scan(base, **cfg):
    from app.orchestrator import Scan
    s = Scan(base + "/", ScanConfig(max_pages=10, max_requests=1500, concurrency=3, delay_ms=0, **cfg))
    asyncio.run(s.run())
    doc = s.snapshot(full=True)
    assert doc["status"] == "completed", doc.get("error")
    return doc


def session(base, who):
    """A signed-in identity and a way to ask for pages as it."""
    from types import SimpleNamespace

    from app.identity_login import LiveIdentity
    from app.net import SafeClient
    cfg = SimpleNamespace(concurrency=3, max_requests=500, timeout_s=5, delay_ms=0, custom_headers={})
    own = LiveIdentity(who, SafeClient(base + "/", cfg, asyncio.Event()), base + "/")

    async def get(path):
        gen = own.generation
        r = await own.client.request("GET", base + path, headers=dict(own.headers), send_cookies=False, follow_redirects=False)
        return r, await own.renewed(r, gen)
    return own, get


@pytest.mark.parametrize("lab", [6], indirect=True)
def test_a_web_scan_signs_each_identity_in_and_proves_the_flaw_across_expiring_sessions(lab):
    base, state = lab
    doc = scan(base, modules=["A01"], identities=[ident(base, "alice"), ident(base, "bob"), ident(base, "root", "admin")])
    assert [f for f in doc["findings"] if f["check_id"] == "SIM-IDOR-CONFIRMED" and "/notes/" in f["url"]]
    who = {i["name"]: i for i in doc["extra"]["identity_logins"]}
    assert set(who) == {"alice", "bob", "root"} and max(i["sign_ins"] for i in who.values()) >= 2
    assert not any(i["gave_up"] for i in who.values())
    assert not any(p in str(doc) for p in PASSWORDS.values())


def test_inputs_only_an_identity_reaches_are_tested_as_that_identity(lab):
    base, _ = lab
    doc = scan(base, modules=["A01", "A05"], identities=[ident(base, "alice"), ident(base, "root", "admin")])
    xss = [f for f in doc["findings"] if f["check_id"] == "A05-XSS-REFLECTED"]
    assert len(xss) == 1 and "/staff/search" in xss[0]["url"] and xss[0]["evidence"]["identity"] == "root"
    assert "test identity 'root'" in xss[0]["description"]
    assert doc["extra"]["identity_inputs"]["identities"]["root"] == 1
    from fastapi import HTTPException

    from app.verify import retest_config
    with pytest.raises(HTTPException):
        retest_config(doc, xss[0])
    quiet = scan(base, modules=["A01", "A05"], max_injection_points=0, identities=[ident(base, "root", "admin")])
    assert not [f for f in quiet["findings"] if f["check_id"].startswith("A05-XSS")]
    assert not quiet["extra"].get("identity_inputs", {}).get("points")


def test_an_identity_that_cannot_sign_in_is_left_out_and_reported(lab):
    base, _ = lab
    doc = scan(base, modules=["A01"], identities=[ident(base, "alice"), ident(base, "bob", password="wrong")])
    assert [i["name"] for i in doc["extra"]["identity_logins"]] == ["alice"]
    assert any("'bob' could not sign in" in i["reason"] for i in doc["incomplete"])
    assert "wrong" not in str(doc["config"])


def test_an_api_scan_uses_tokens_the_identities_fetch(lab):
    base, state = lab
    doc = scan(base, api={"identities": [token_ident(base, "alice"), token_ident(base, "bob")]}, modules=["API1"])
    assert [f for f in doc["findings"] if f["check_id"] == "API1-BOLA"]
    assert sorted(state["sign_ins"]) == ["alice", "bob"]
    assert not any(p in str(doc) for p in PASSWORDS.values())


def test_being_sent_away_is_not_the_same_as_being_signed_out(lab):
    base, state = lab
    own, get = session(base, ident(base, "alice"))

    async def main():
        await own.start()
        r, again = await get("/staff")
        assert r.status == 302 and not again
        assert not (await get("/staff"))[1]
        await own.client.close()
    asyncio.run(main())
    assert state["sign_ins"] == ["alice"]


@pytest.mark.parametrize("lab", [3], indirect=True)
def test_the_headers_are_renewed_in_place_and_giving_up_is_said(lab):
    base, state = lab
    own, get = session(base, ident(base, "alice"))
    held = own.headers

    async def main():
        await own.start()
        first = held["Cookie"]
        flags = [(await get("/home"))[1] for _ in range(4)]
        assert True in flags and held["Cookie"] != first
        state["disabled"] = True
        for _ in range(4):
            await get("/home")
        await own.client.close()
    asyncio.run(main())
    assert own.session.gave_up and own.headers is held


def test_passwords_are_hidden_in_every_shown_config():
    who = {"name": "a", "login": {"url": "https://a.test/login", "username": "u", "password": "s3cret", "check_text": "x", "extra_fields": {"pin": "1234"}}}
    for cfg in (ScanConfig(identities=[who]), ScanConfig(api={"identities": [who]})):
        assert "s3cret" not in str(cfg.redacted()) and "1234" not in str(cfg.redacted())
