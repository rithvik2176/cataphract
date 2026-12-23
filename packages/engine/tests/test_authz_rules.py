"""Authorization rules that read the program model (authz.py): what is reported, and what must stay quiet."""
import pytest

from cataphract_engine import authz, code_findings, sast
from cataphract_engine.pyindex import PyIndex

FASTAPI = '''
from fastapi import FastAPI, APIRouter, Depends, HTTPException, Request
app = FastAPI()
SESSIONS, ROWS = {}, {}
def current_user(request: Request):
    user = SESSIONS.get(request.cookies.get("sid"))
    if user is None:
        raise HTTPException(401)
    return user
'''
FLASK = '''
from flask import Flask, abort, session, request, render_template
from flask_login import login_required, current_user
app = Flask(__name__)
USERS = {}
'''


def rules(text, **more):
    texts = {"app.py": text, **more}
    return {(f["rule"], f["route"]["path"]) for f in authz.scan(texts, PyIndex(texts))}


def test_admin_route_behind_login_only():
    t = FASTAPI + '@app.get("/admin/users")\ndef users(user=Depends(current_user)):\n    return list(ROWS.values())\n'
    assert rules(t) == {("admin-route-without-role-check", "/admin/users")}
    assert rules(t.replace("return list", "if user['role'] != 'admin':\n        raise HTTPException(403)\n    return list")) == set()


@pytest.mark.parametrize("deps", ["Depends(require_role('admin'))", "Depends(RoleChecker(['admin']))", "Depends(current_superuser)",
                                  "Security(current_user, scopes=['admin'])"])
def test_role_dependencies_keep_it_quiet(deps):
    assert rules(FASTAPI + f'@app.get("/admin/users")\ndef users(user={deps}):\n    return list(ROWS.values())\n') == set()


def test_role_check_in_a_helper_with_a_plain_name():
    t = FASTAPI + '''
def gate(user):
    if user["role"] != "admin":
        raise HTTPException(403)
@app.get("/admin/users")
def users(user=Depends(current_user)):
    gate(user)
    return list(ROWS.values())
'''
    assert rules(t) == set()


def test_role_checked_for_the_whole_router_or_in_middleware():
    router = FASTAPI + '''
def staff(user=Depends(current_user)):
    if not user["is_admin"]:
        raise HTTPException(403)
router = APIRouter(prefix="/admin", dependencies=[Depends(staff)])
@router.get("/users")
def users(user=Depends(current_user)):
    return list(ROWS.values())
'''
    assert rules(router) == set()
    assert rules(router.replace(", dependencies=[Depends(staff)]", "")) == {("admin-route-without-role-check", "/admin/users")}
    middleware = FASTAPI + '''
@app.middleware("http")
async def gate(request, call_next):
    if request.url.path.startswith("/admin") and SESSIONS[request.cookies["sid"]]["role"] != "admin":
        raise HTTPException(403)
    return await call_next(request)
@app.get("/admin/users")
def users(user=Depends(current_user)):
    return list(ROWS.values())
'''
    assert rules(middleware) == set()


def test_prefix_given_where_the_router_is_mounted():
    accounts = ('from fastapi import APIRouter, Depends\nfrom app import current_user\nrouter = APIRouter()\n'
                '@router.get("/users")\ndef users(user=Depends(current_user)):\n    return load()\n')
    main = FASTAPI + 'import accounts\napp.include_router(accounts.router, prefix="/admin")\n'
    assert rules(main, **{"accounts.py": accounts}) == {("admin-route-without-role-check", "/admin/users")}
    assert rules(main.replace("/admin", "/shop"), **{"accounts.py": accounts}) == set()


def test_open_admin_route():
    t = FLASK + '@app.route("/admin/export")\ndef export():\n    return {"users": list(USERS)}\n'
    assert rules(t) == {("route-missing-auth", "/admin/export")}
    assert rules(t.replace("/admin/export", "/admin/login")) == set()                               # has to be open
    assert rules(t.replace('{"users": list(USERS)}', '"<h1>Admin</h1>"')) == set()                 # nothing to protect
    assert rules(t + "@app.before_request\ndef gate():\n    if not session.get('uid'):\n        abort(401)\n") \
        == {("admin-route-without-role-check", "/admin/export")}


def test_role_check_a_missing_session_skips():
    body = '@app.route("/reports")\ndef reports():\n    user = USERS.get(session.get("uid"))\n    if {}:\n        abort(403)\n    return dict(USERS)\n'
    assert rules(FLASK + body.format('user and user["role"] != "boss"')) == {("role-check-skipped-without-session", "/reports")}
    assert rules(FLASK + body.format('not user or user["role"] != "boss"')) == set()
    refused_later = body.format('user and user["role"] != "boss"').replace("    return", "    if not user:\n        abort(401)\n    return")
    assert rules(FLASK + refused_later) == set()


def test_object_loaded_without_reference_to_the_caller():
    body = '''
@app.get("/invoices/{invoice_id}")
def invoice(invoice_id: int, request: Request):
    who = SESSIONS.get(request.cookies.get("sid"))
    if not who:
        raise HTTPException(401)
    row = ROWS.get(invoice_id)
    return row
'''
    assert rules(FASTAPI + body) == {("object-without-ownership-check", "/invoices/{invoice_id}")}
    assert rules(FASTAPI + body.replace("return row", "return row if row['of'] == who else None")) == set()
    assert rules(FASTAPI + body.replace("/invoices/", "/products/")) == set()      # a catalogue is meant for everyone


def test_express():
    head = 'const { requireLogin } = require("./auth");\n'
    route = 'app.get("/admin/users", requireLogin, (req, res) => {\n  res.json(users);\n});\n'

    def js(t):
        return [f["rule"] for f in authz.scan({"app.js": t})]
    assert js(head + route) == ["admin-route-without-role-check"]
    assert js(head + route.replace("requireLogin, (", "requireLogin, requireAdmin, (")) == []
    assert js(head + route.replace("res.json", "if (!req.user.isAdmin) return res.sendStatus(403);\n  res.json")) == []
    assert js(head + "app.use('/admin', requireAdmin);\n" + route) == []
    assert js(head + route.replace("(req, res) => {\n  res.json(users);\n}", "listUsers")) == []    # its handler is elsewhere


def test_same_finding_as_the_file_rule_is_reported_once_and_partial_trees_report_nothing():
    t = FLASK + '@app.route("/orders/<int:order_id>")\n@login_required\ndef order(order_id):\n    return Order.query.get_or_404(order_id)\n'
    texts = {"app.py": t}
    idx = PyIndex(texts)
    both = code_findings.merge([sast.scan(texts), authz.scan(texts, idx)])
    assert [f["rule"] for f in both] == ["object-without-ownership-check"]
    assert authz.scan(texts, idx, complete=False) == []


def test_a_public_catalogue_is_not_missing_sign_in():
    from cataphract_engine import sast
    py = ("from fastapi import Depends, FastAPI\napp = FastAPI()\n\n"
          + "".join(f"@app.get('/api/{n}')\ndef {n}(user=Depends(current_user)):\n    return []\n\n" for n in ("orders", "invoices"))
          + "@app.get('/api/products')\ndef products(search: str = ''):\n    return []\n\n"
          + "@app.post('/api/products')\ndef add_product(p: dict):\n    return p\n\n"
          + "@app.get('/api/exports')\ndef exports():\n    return []\n")
    found = {f["code"].split(" → ")[0] for f in sast.scan({"app.py": py}) if f["rule"] == "route-missing-auth"}
    assert found == {"POST /api/products", "GET /api/exports"}
    js = ("app.get('/orders', requireAuth, list);\napp.get('/invoices', requireAuth, list);\napp.get('/pricing', show);\n"
          "app.put('/pricing', save);\napp.get('/exports', dump);\n")
    found = {f["code"] for f in sast.scan({"app.js": js}) if f["rule"] == "route-missing-auth"}
    assert found == {"PUT /pricing", "GET /exports"}
