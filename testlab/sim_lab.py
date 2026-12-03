"""Deliberately vulnerable LOCAL web app for validating Cataphract's attack simulation engine.

Bind to 127.0.0.1 only. It models a small multi-user application with cookie sessions and three
authorization flaws, each with a correctly-implemented hardened twin under /safe so false positives
can be measured:

  * Object-level authorization (IDOR): GET /orders/{id} lets any logged-in user read any order.
    Hardened: GET /safe/orders/{id} returns 403 unless the order belongs to the caller.
  * Vertical privilege escalation: GET /admin/panel only checks that you are logged in, not that
    you are an admin. Hardened: GET /safe/admin/panel requires role == admin.
  * Missing authentication: GET /api/report serves protected content with no session at all.
    Hardened: GET /safe/api/report returns 401 without a session.

Sessions: POST /login sets a `sid` cookie. Test identities:
  alice (user), bob (user), root (admin) — passwords are irrelevant to the simulation, which is
  driven by the session cookies the caller already holds.

Run: python -m uvicorn sim_lab:app --host 127.0.0.1 --port 8089
"""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

USERS = {
    "alice": {"id": 1, "username": "alice", "role": "user"},
    "bob": {"id": 2, "username": "bob", "role": "user"},
    "root": {"id": 3, "username": "root", "role": "admin"},
}
# sid cookie value -> username (fixed so tests can set the cookie directly).
SESSIONS = {"sid-alice": "alice", "sid-bob": "bob", "sid-root": "root"}
ORDERS = {
    1: {"id": 1, "owner": "alice", "item": "Intaglio plate", "total": 420.00, "card_last4": "1111"},
    2: {"id": 2, "owner": "bob", "item": "Armour scale set", "total": 95.50, "card_last4": "2222"},
    3: {"id": 3, "owner": "root", "item": "Master seal die", "total": 999.00, "card_last4": "3333"},
}


def build_app(vulnerable: bool = True) -> FastAPI:
    app = FastAPI(title="Sim Lab")

    def user_of(request: Request):
        return SESSIONS.get(request.cookies.get("sid", ""))

    def order_html(o: dict) -> str:
        return (f"<h1>Order {o['id']}</h1><p>Owner: {o['owner']}</p>"
                f"<p>Item: {o['item']}</p><p>Total: {o['total']}</p><p>Card: ****{o['card_last4']}</p>")

    @app.get("/", response_class=HTMLResponse)
    def home():
        return ("<h1>Sim Shop</h1><a href='/orders/1'>order</a> <a href='/admin/panel'>admin</a> "
                "<a href='/api/report'>report</a>")

    @app.post("/login")
    def login(username: str = "alice"):
        sid = f"sid-{username}"
        r = JSONResponse({"ok": username in USERS})
        if username in USERS:
            r.set_cookie("sid", sid, httponly=True)
        return r

    # ---- IDOR: /orders/{id} ------------------------------------------------
    @app.get("/orders/{oid}", response_class=HTMLResponse)
    def get_order(oid: int, request: Request):
        who = user_of(request)
        if not who:
            return HTMLResponse("<h1>Please log in</h1><form><input type=password></form>", status_code=401)
        o = ORDERS.get(oid)
        if not o:
            return HTMLResponse("Not found", status_code=404)
        return order_html(o)   # VULNERABLE: no ownership check — any logged-in user reads any order

    @app.get("/safe/orders/{oid}", response_class=HTMLResponse)
    def get_order_safe(oid: int, request: Request):
        who = user_of(request)
        if not who:
            return HTMLResponse("<h1>Please log in</h1><form><input type=password></form>", status_code=401)
        o = ORDERS.get(oid)
        if not o:
            return HTMLResponse("Not found", status_code=404)
        if o["owner"] != who and USERS[who]["role"] != "admin":
            return HTMLResponse("Forbidden", status_code=403)   # HARDENED: ownership enforced
        return order_html(o)

    # ---- Vertical escalation: /admin/panel --------------------------------
    @app.get("/admin/panel", response_class=HTMLResponse)
    def admin_panel(request: Request):
        who = user_of(request)
        if not who:
            return HTMLResponse("<h1>Please log in</h1><form><input type=password></form>", status_code=401)
        # VULNERABLE: checks login only, not role.
        return HTMLResponse("<h1>Admin panel</h1><table><tr><td>all users</td></tr>"
                            "<tr><td>alice</td><td>bob</td><td>root</td></tr></table>")

    @app.get("/safe/admin/panel", response_class=HTMLResponse)
    def admin_panel_safe(request: Request):
        who = user_of(request)
        if not who:
            return HTMLResponse("<h1>Please log in</h1><form><input type=password></form>", status_code=401)
        if USERS[who]["role"] != "admin":
            return HTMLResponse("Forbidden", status_code=403)   # HARDENED
        return HTMLResponse("<h1>Admin panel</h1><table><tr><td>all users</td></tr></table>")

    # ---- Missing authentication: /api/report ------------------------------
    @app.get("/api/report")
    def report(request: Request):
        # VULNERABLE: serves the protected report with no session.
        return JSONResponse({"report": "revenue", "secret_customers": ["alice", "bob", "root"], "mrr": 123456})

    @app.get("/safe/api/report")
    def report_safe(request: Request):
        if not user_of(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)   # HARDENED
        return JSONResponse({"report": "revenue", "secret_customers": ["alice", "bob", "root"], "mrr": 123456})

    if vulnerable:
        return app
    # In hardened mode, rebind the three public paths to their safe implementations.
    hardened = FastAPI(title="Sim Lab (hardened)")

    @hardened.get("/", response_class=HTMLResponse)
    def h_home():
        return home()

    @hardened.post("/login")
    def h_login(username: str = "alice"):
        return login(username)

    @hardened.get("/orders/{oid}", response_class=HTMLResponse)
    def h_order(oid: int, request: Request):
        return get_order_safe(oid, request)

    @hardened.get("/admin/panel", response_class=HTMLResponse)
    def h_admin(request: Request):
        return admin_panel_safe(request)

    @hardened.get("/api/report")
    def h_report(request: Request):
        return report_safe(request)

    return hardened


app = build_app(vulnerable=True)
