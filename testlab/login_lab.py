"""A small app whose sessions run out, for recorded sign-in tests (backend/app/login.py). Bind to 127.0.0.1 only.

build_app(expire_after=N) gives each session N signed-in requests, then treats it as expired, the way a short idle
timeout would in the middle of a scan:

* GET /login: a form with a CSRF token (hidden field, checked against a cookie), "email", "password" and a submit
  button named "go" that the server insists on. POST /login signs in and redirects to /dashboard.
* /dashboard, /account, /orders, /orders/{n}, /admin: signed-in pages; signed out (or expired) they redirect to /login.
  /dashboard shows "Sign out". /admin is meant for signed-in users only: anonymous visitors are sent to /login, so a
  scan that reports it "reachable without authentication" while signed in is wrong.
* POST /api/login (JSON email/password) answers {"data": {"token": ...}}; GET /api/me with that bearer token answers
  200, or 401 once the token has expired.

`state` counts sign-ins and requests per session; set state["disabled"] = True to make further sign-ins fail.
"""
from __future__ import annotations

import secrets
from typing import Dict

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

EMAIL, PASSWORD = "alice@lab.test", "correct horse"


def build_app(expire_after: int = 1000) -> FastAPI:
    app = FastAPI(title="Login Lab")
    sessions: Dict[str, int] = {}   # session id -> signed-in requests left
    state = {"sign_ins": 0, "authed_requests": 0, "disabled": False, "admin_anonymous": 0}
    app.state.lab = state

    def new_session() -> str:
        sid = secrets.token_hex(12)
        sessions[sid] = expire_after
        state["sign_ins"] += 1
        return sid

    def signed_in(sid: str) -> bool:
        if not sid or sessions.get(sid, 0) <= 0:
            return False
        sessions[sid] -= 1
        state["authed_requests"] += 1
        return True

    def page(title: str, body: str) -> HTMLResponse:
        return HTMLResponse(f"<!doctype html><html><head><title>{title}</title></head><body><nav><a href='/dashboard'>Home</a> "
                            f"<a href='/account'>Account</a> <a href='/orders'>Orders</a> <a href='/admin'>Admin</a> "
                            f"<a href='/logout'>Sign out</a></nav><h1>{title}</h1>{body}</body></html>")

    def gate(request: Request):
        return None if signed_in(request.cookies.get("sid", "")) else RedirectResponse("/login", status_code=302)

    @app.get("/", response_class=HTMLResponse)
    def home():
        return HTMLResponse("<html><body><h1>Lab shop</h1><a href='/login'>Sign in</a> <a href='/dashboard'>Dashboard</a></body></html>")

    @app.get("/login", response_class=HTMLResponse)
    def login_page():
        token = secrets.token_hex(8)
        r = HTMLResponse("<html><body><h1>Sign in</h1><form method='post' action='/login'>"
                         f"<input type='hidden' name='csrf' value='{token}'>"
                         "<label>Email <input type='email' name='email'></label>"
                         "<label>Password <input type='password' name='password'></label>"
                         "<label><input type='checkbox' name='remember' value='1'> Remember me</label>"
                         "<button type='submit' name='go' value='1'>Sign in</button></form></body></html>")
        r.set_cookie("csrf", token, httponly=True)
        return r

    @app.post("/login")
    async def login(request: Request):
        form = await request.form()
        if (state["disabled"] or form.get("csrf") != request.cookies.get("csrf") or form.get("go") != "1"
                or form.get("email") != EMAIL or form.get("password") != PASSWORD):
            return HTMLResponse("<h1>Sign in</h1><p>Wrong email or password</p>", status_code=200)
        r = RedirectResponse("/dashboard", status_code=303)
        r.set_cookie("sid", new_session(), httponly=True)
        return r

    @app.get("/logout")
    def logout(request: Request):
        sessions.pop(request.cookies.get("sid", ""), None)
        return RedirectResponse("/login", status_code=302)

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard(request: Request):
        return gate(request) or page("Dashboard", "<p>Welcome back, Alice.</p>")

    @app.get("/account", response_class=HTMLResponse)
    def account(request: Request):
        return gate(request) or page("Account", "<form action='/account' method='get'><input name='nickname'><button>Save</button></form>")

    @app.get("/orders", response_class=HTMLResponse)
    def orders(request: Request):
        return gate(request) or page("Orders", "".join(f"<a href='/orders/{n}'>Order {n}</a> " for n in range(1, 9)))

    @app.get("/orders/{n}", response_class=HTMLResponse)
    def order(n: int, request: Request):
        return gate(request) or page(f"Order {n}", f"<p>Order {n}: 1 item</p><a href='/orders/{(n % 8) + 1}'>Next</a>")

    @app.get("/admin", response_class=HTMLResponse)
    def admin(request: Request):
        if not request.cookies.get("sid"):
            state["admin_anonymous"] += 1
        return gate(request) or page("Admin", "<p>Signed-in staff tools.</p>")

    @app.post("/api/login")
    async def api_login(request: Request):
        body = await request.json()
        if state["disabled"] or body.get("email") != EMAIL or body.get("password") != PASSWORD:
            return JSONResponse({"error": "bad credentials"}, status_code=401)
        return {"data": {"token": new_session()}}

    @app.get("/api/me")
    def me(request: Request):
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not signed_in(token):
            return JSONResponse({"error": "token expired"}, status_code=401)
        return {"email": EMAIL}

    return app
