"""Deliberately vulnerable LOCAL web app for validating Cataphract's attack simulation engine.

Bind to 127.0.0.1 only. A small multi-user shop with cookie sessions. build_app(vulnerable=True) contains three
authorization flaws; build_app(vulnerable=False) is the correctly implemented twin, used to measure false positives.

Flaws (vulnerable mode) and their fixes (hardened mode):
  * Object-level authorization (IDOR): GET /orders/{id} lets any signed-in user read any order.
    Hardened: only the order's owner (or an administrator) may read it.
  * Vertical privilege escalation: GET /admin/panel only checks that you are signed in, not that you are an admin.
    Hardened: requires role == admin.
  * Authorization skipped without a session: GET /api/report is for administrators; signed-in non-admins get 403,
    but the role check only runs when a session exists, so an anonymous request is served the report.
    Hardened: anonymous requests get 401.

False-positive traps, identical in both modes (the engine must never confirm anything here):
  * GET /api/products: a public API, served to everyone by design.
  * GET /dashboard: each signed-in user's own dashboard (login required, nothing administrative about it).
  * GET /catalog and /catalog/{id}: items every signed-in user may see (shared, not owned).
  * An administrator reading any order (allowed by design in both modes).

Sessions: the `sid` cookie. Fixed values so tests can set them directly:
  sid-alice (alice, user), sid-bob (bob, user), sid-root (root, admin).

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
SESSIONS = {"sid-alice": "alice", "sid-bob": "bob", "sid-root": "root"}
ORDERS = {
    1: {"id": 1, "owner": "alice", "item": "Intaglio plate", "total": 420.00, "card_last4": "1111"},
    2: {"id": 2, "owner": "bob", "item": "Armour scale set", "total": 95.50, "card_last4": "2222"},
    3: {"id": 3, "owner": "root", "item": "Master seal die", "total": 999.00, "card_last4": "3333"},
}
CATALOG = {10: "Engraving burin", 11: "Rosette lathe", 12: "Guilloché wheel"}
LOGIN_WALL = "<h1>Please log in</h1><form method=post action=/login><input name=u><input type=password name=p></form>"


def build_app(vulnerable: bool = True) -> FastAPI:
    app = FastAPI(title="Sim Lab" + ("" if vulnerable else " (hardened)"))

    def user_of(request: Request):
        return SESSIONS.get(request.cookies.get("sid", ""))

    def wall():
        return HTMLResponse(LOGIN_WALL, status_code=401)

    @app.get("/", response_class=HTMLResponse)
    def home():
        return ("<h1>Sim Shop</h1><a href='/orders'>My orders</a> <a href='/dashboard'>Dashboard</a> "
                "<a href='/catalog'>Catalogue</a> <a href='/admin/panel'>Admin</a> "
                "<a href='/api/report'>Report</a> <a href='/api/products'>Products API</a>")

    @app.post("/login")
    def login(username: str = "alice"):
        r = JSONResponse({"ok": username in USERS})
        if username in USERS:
            r.set_cookie("sid", f"sid-{username}", httponly=True)
        return r

    # ---- orders: the list shows only the caller's own orders --------------------------------------------
    @app.get("/orders", response_class=HTMLResponse)
    def orders(request: Request):
        who = user_of(request)
        if not who:
            return wall()
        mine = [o for o in ORDERS.values() if o["owner"] == who]
        return "<h1>My orders</h1>" + "".join(f"<a href='/orders/{o['id']}'>Order {o['id']}</a> " for o in mine)

    @app.get("/orders/{oid}", response_class=HTMLResponse)
    def order(oid: int, request: Request):
        who = user_of(request)
        if not who:
            return wall()
        o = ORDERS.get(oid)
        if not o:
            return HTMLResponse("Not found", status_code=404)
        if not vulnerable and o["owner"] != who and USERS[who]["role"] != "admin":
            return HTMLResponse("Forbidden", status_code=403)          # HARDENED: ownership enforced
        return (f"<h1>Order {o['id']}</h1><p>Owner: {o['owner']}</p><p>Item: {o['item']}</p>"
                f"<p>Total: {o['total']}</p><p>Card: ****{o['card_last4']}</p>")   # VULNERABLE: no ownership check

    # ---- admin panel ---------------------------------------------------------------------------------------
    @app.get("/admin/panel", response_class=HTMLResponse)
    def admin_panel(request: Request):
        who = user_of(request)
        if not who:
            return wall()
        if not vulnerable and USERS[who]["role"] != "admin":
            return HTMLResponse("Forbidden", status_code=403)          # HARDENED: role enforced
        return HTMLResponse("<h1>Admin panel</h1><table><tr><th>user</th><th>role</th></tr>"
                            + "".join(f"<tr><td>{u}</td><td>{d['role']}</td></tr>" for u, d in USERS.items())
                            + "</table>")                               # VULNERABLE: login only

    # ---- admin report API: role check skipped without a session ----------------------------------------------
    @app.get("/api/report")
    def report(request: Request):
        who = user_of(request)
        if who and USERS[who]["role"] != "admin":
            return JSONResponse({"error": "forbidden"}, status_code=403)
        if not who and not vulnerable:
            return JSONResponse({"error": "unauthorized"}, status_code=401)   # HARDENED
        return JSONResponse({"report": "revenue", "customers": sorted(USERS), "mrr": 123456})   # VULNERABLE when anonymous

    # ---- false-positive traps (identical in both modes) ------------------------------------------------------
    @app.get("/api/products")
    def products():
        return JSONResponse([{"id": k, "name": v} for k, v in CATALOG.items()])

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard(request: Request):
        who = user_of(request)
        if not who:
            return wall()
        n = sum(o["owner"] == who for o in ORDERS.values())
        return f"<h1>Dashboard</h1><p>Signed in as {who}</p><p>{n} order(s)</p>"

    @app.get("/catalog", response_class=HTMLResponse)
    def catalog(request: Request):
        if not user_of(request):
            return wall()
        return "<h1>Catalogue</h1>" + "".join(f"<a href='/catalog/{k}'>{v}</a> " for k, v in CATALOG.items())

    @app.get("/catalog/{cid}", response_class=HTMLResponse)
    def catalog_item(cid: int, request: Request):
        if not user_of(request):
            return wall()
        if cid not in CATALOG:
            return HTMLResponse("Not found", status_code=404)
        return f"<h1>{CATALOG[cid]}</h1><p>Item {cid}, available to every customer.</p>"

    return app


app = build_app(vulnerable=True)
