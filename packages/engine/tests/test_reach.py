"""Program model (C1) and reachability v1 (C3). The demotion tests are adversarial on purpose: every way a function can
be reached without a plain call must keep it out of `unreachable` / `test_only`."""
import textwrap

import pytest

from cataphract_engine.evidence import verify_code
from cataphract_engine.intel_schema import REACHABILITY
from cataphract_engine.ir import Program, is_test_path
from cataphract_engine.reach import Reach


def tree(**files):
    return {name.replace("__", "/").replace("_DOT_", "."): textwrap.dedent(src).lstrip("\n") for name, src in files.items()}


def line_of(texts, file, needle):
    for i, ln in enumerate(texts[file].splitlines(), 1):
        if needle in ln:
            return i
    raise AssertionError(f"{needle!r} not in {file}")


def verdict(texts, file, needle):
    rc = Reach(Program(texts))
    res = rc.at(file, line_of(texts, file, needle))
    for ev in res.evidence:
        assert verify_code(ev, rc.pm.texts) or not ev.locator.file.endswith(".py"), ev.claim
    return res


FLASK_HEAD = """
import sqlite3
from flask import Flask, request
app = Flask(__name__)
db = sqlite3.connect("x.db")

@app.route("/ok")
def ok():
    return "ok"
"""


# ---------------------------------------------------------------------------------------------- call resolution
def test_resolution_follows_methods_modules_imports_and_closures():
    t = tree(
        app_DOT_py=FLASK_HEAD + """
from . import helpers
from .services import Billing
from .util import fmt as f

@app.route("/a")
def a():
    helpers.load(request.args["x"])
    Billing().charge(1)
    return f("x")

def outer():
    def inner():
        return 1
    return inner()
""",
        helpers_DOT_py="def load(x):\n    return run(x)\n\ndef run(x):\n    return x\n",
        services_DOT_py="class Base:\n    def audit(self):\n        return 1\n\nclass Billing(Base):\n    def charge(self, n):\n        return self.audit()\n",
        util_DOT_py="def fmt(s):\n    return s\n",
    )
    pm = Program(t)
    edges = {(c.caller.split("::")[1], c.callee.split("::")[1]) for c in pm.calls if c.callee}
    assert ("a", "load") in edges and ("load", "run") in edges
    assert ("a", "Billing.charge") in edges and ("Billing.charge", "Base.audit") in edges
    assert ("a", "fmt") in edges and ("outer", "outer.inner") in edges
    unresolved = [c for c in pm.calls if c.status == "unresolved"]
    assert not unresolved, [c.to_dict() for c in unresolved]
    assert pm.stats()["resolution_rate"] == 1.0


def test_unresolved_calls_carry_reasons_and_candidates():
    t = tree(app_DOT_py=FLASK_HEAD + """
class Repo:
    def fetch(self):
        return 1

@app.route("/b")
def b(handler, obj):
    handler()
    return obj.fetch()
""")
    pm = Program(t)
    un = {c.text: c for c in pm.calls if c.status == "unresolved"}
    assert un["handler"].reason.startswith("higher-order")
    assert un["obj.fetch"].reason == "dynamic attribute" and un["obj.fetch"].candidates == ["app.py::Repo.fetch"]


# ---------------------------------------------------------------------------------------------- guards
FASTAPI = """
from typing import Optional
from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.security import HTTPBearer
app = FastAPI()
strict = HTTPBearer()
lax = HTTPBearer(auto_error=False)

def current_user(cred=Depends(lax)):
    if not cred:
        raise HTTPException(401, "no")
    return cred

def optional_user(cred=Depends(lax)):
    return None

def admin(user=Depends(current_user)):
    return user

@app.get("/me")
def me(user=Depends(current_user)):
    return user  # ME

@app.get("/reports")
def reports(user=Depends(optional_user)):
    return []  # REPORTS

@app.get("/sub")
def sub(user=Depends(admin)):
    return user  # SUB

@app.get("/scheme")
def scheme(cred=Depends(strict)):
    return 1  # STRICT

@app.get("/lax")
def laxr(cred=Depends(lax)):
    return 1  # LAX

private = APIRouter(dependencies=[Depends(current_user)])

@private.get("/private")
def private_view():
    return 1  # PRIVATE

open_router = APIRouter()

@open_router.get("/included")
def included():
    return 1  # INCLUDED

app.include_router(open_router, dependencies=[Depends(current_user)])
"""


@pytest.mark.parametrize("needle,expected", [
    ("# ME", "reachable_authenticated"), ("# REPORTS", "reachable_public"), ("# SUB", "reachable_authenticated"),
    ("# STRICT", "reachable_authenticated"), ("# LAX", "reachable_public"), ("# PRIVATE", "reachable_authenticated"),
    ("# INCLUDED", "reachable_authenticated"),
])
def test_fastapi_guards_count_only_when_enforced(needle, expected):
    res = verdict(tree(main_DOT_py=FASTAPI), "main.py", needle)
    assert res.verdict == expected, res.to_dict()
    if expected == "reachable_authenticated":
        assert res.reachability.guards and all(g["evidence"] in res.reachability.witness for g in res.reachability.guards)


def test_dependency_code_runs_before_authentication_completes():
    t = tree(main_DOT_py=FASTAPI.replace("    if not cred:\n", "    parse(cred)  # PARSE\n    if not cred:\n")
             + "\ndef parse(c):\n    return c  # IN_PARSE\n")
    res = verdict(t, "main.py", "# IN_PARSE")
    assert res.verdict == "reachable_public"
    assert "before its authentication check" in res.evidence[0].claim


FLASK_AUTH = """
from functools import wraps
from flask import Flask, Blueprint, abort, redirect, request, session
from flask_login import login_required
app = Flask(__name__)
admin_bp = Blueprint("admin", __name__)

def fake_guard(f):
    @wraps(f)
    def inner(*a, **k):
        return f(*a, **k)
    return inner

def real_guard(f):
    @wraps(f)
    def inner(*a, **k):
        if "uid" not in session:
            abort(401)
        return f(*a, **k)
    return inner

@admin_bp.before_request
def must_login():
    if not session.get("uid"):
        return redirect("/login")

@admin_bp.route("/admin/x")
def admin_x():
    return "x"  # BP

@app.route("/lib")
@login_required
def lib():
    return "x"  # LIB

@app.route("/fake")
@fake_guard
def fake():
    return "x"  # FAKE

@app.route("/real")
@real_guard
def real():
    return "x"  # REAL

@app.route("/login", methods=["POST"])
def login():
    u = USERS.get(request.form["u"])
    if not u:
        abort(401)
    return "ok"  # LOGIN

@app.route("/inline")
def inline():
    pre = request.args.get("q")  # PRE
    uid = session.get("uid")
    if not uid:
        abort(401)
    return pre  # POST
"""


@pytest.mark.parametrize("needle,expected", [
    ("# BP", "reachable_authenticated"), ("# LIB", "reachable_authenticated"), ("# FAKE", "reachable_public"),
    ("# REAL", "reachable_authenticated"), ("# LOGIN", "reachable_public"), ("# PRE", "reachable_public"),
    ("# POST", "reachable_authenticated"), ('@app.route("/inline")', "reachable_authenticated"),
])
def test_flask_guards(needle, expected):
    res = verdict(tree(app_DOT_py=FLASK_AUTH), "app.py", needle)
    assert res.verdict == expected, res.to_dict()


GUARD_HELPERS = """
from fastapi import APIRouter, HTTPException, Request
from . import security
router = APIRouter()

def require_admin(request: Request):
    p = getattr(request.state, "principal", None)
    if p is None or p.email not in ADMINS:
        raise HTTPException(404, "Not found")
    return p

def lookup(request: Request, oid: int):
    row = DB.get(oid)
    if row is None:
        raise HTTPException(404, "no such order")
    return row

@router.get("/admin")
def admin(request: Request):
    p = require_admin(request)
    return p  # ADMIN

@router.get("/scans")
def scans(request: Request):
    log(request.url)  # BEFORE
    p = security.require(request, "viewer")
    return p  # SCANS

@router.get("/orders/{oid}")
def order(request: Request, oid: int):
    row = lookup(request, oid)
    return row  # ORDER
"""
SECURITY = """
def require(request, role="viewer"):
    p = getattr(request.state, "principal", None)
    if p is None:
        raise HTTPException(401, "Authentication required")
    if not p.can(role):
        raise HTTPException(403, "role")
    return p
"""


@pytest.mark.parametrize("needle,expected", [
    ("# ADMIN", "reachable_authenticated"), ("# SCANS", "reachable_authenticated"), ("# BEFORE", "reachable_public"),
    ("# ORDER", "reachable_public"),       # a 404 for a missing record is not authentication
])
def test_guard_helper_calls(needle, expected):
    t = tree(app__api_DOT_py=GUARD_HELPERS, app__security_DOT_py=SECURITY)
    res = verdict(t, "app/api.py", needle)
    assert res.verdict == expected, res.to_dict()


def test_django_class_views_and_mixins():
    t = tree(
        shop__urls_DOT_py="from django.urls import path\nfrom . import views\nurlpatterns = [path('a/', views.A.as_view()), path('b/', views.B.as_view())]\n",
        shop__views_DOT_py=("from django.contrib.auth.mixins import LoginRequiredMixin\nfrom django.views import View\n\n"
                            "class A(View):\n    def get(self, request):\n        return 1  # A\n\n"
                            "class B(LoginRequiredMixin, View):\n    def get(self, request):\n        return 1  # B\n"),
    )
    assert verdict(t, "shop/views.py", "# A").verdict == "reachable_public"
    assert verdict(t, "shop/views.py", "# B").verdict == "reachable_authenticated"


def test_internal_entries():
    t = tree(app_DOT_py=FLASK_HEAD + """
import click
from celery import shared_task

@shared_task
def nightly():
    return cleanup()

def cleanup():
    return 1  # CLEANUP

@click.command()
def cli():
    return 2  # CLI

if __name__ == "__main__":
    main_only()

def main_only():
    return 3  # MAIN
""")
    for needle in ("# CLEANUP", "# CLI", "# MAIN"):
        assert verdict(t, "app.py", needle).verdict == "reachable_internal", needle


# ---------------------------------------------------------------------------------------------- demotion safety
DEAD = FLASK_HEAD + """
def legacy(term):
    return db.execute("SELECT %s" % term)  # LEGACY
"""


def test_dead_function_is_unreachable_with_absence_evidence():
    res = verdict(tree(app_DOT_py=DEAD), "app.py", "# LEGACY")
    assert res.verdict == "unreachable"
    assert [e.kind for e in res.evidence] == ["absence"] and res.reachability.witness == [res.evidence[0].id]


@pytest.mark.parametrize("extra", [
    {"jobs_DOT_py": "import app\nfn = getattr(app, 'legacy')\n"},                       # by string
    {"Procfile": "worker: python -c 'from app import legacy; legacy(1)'\n"},             # outside Python
    {"setup_DOT_cfg": "[options.entry_points]\nconsole_scripts =\n    l = app:legacy\n"},
    {"other_DOT_py": "from app import legacy as L\nHANDLERS = {'x': L}\n"},              # aliased reference
    {"parse_error_DOT_py": "def broken(:\n"},                                            # incomplete graph
])
def test_any_mention_or_doubt_keeps_a_function_out_of_unreachable(extra):
    t = tree(app_DOT_py=DEAD, **extra)
    assert verdict(t, "app.py", "# LEGACY").verdict in ("unknown", "reachable_internal")


@pytest.mark.parametrize("src", [
    DEAD.replace("def legacy", "@some.register\ndef legacy"),                        # a decorator may register it
    DEAD.replace("def legacy(term):", "class Old:\n    def legacy(self, term):").replace("    return db", "        return db"),
    DEAD + "\n__all__ = ['legacy']\n",
    DEAD.replace("legacy", "__legacy__"),
    DEAD + "\ndef other(o):\n    return o.legacy(1)\n",                               # unresolved obj.legacy()
])
def test_structural_doubt_keeps_unknown(src):
    res = verdict(tree(app_DOT_py=src), "app.py", "# LEGACY")
    assert res.verdict == "unknown" and res.reasons


def test_library_without_entry_points_is_unknown_not_unreachable():
    t = tree(lib_DOT_py="import hashlib\n\ndef store(p):\n    return hashlib.md5(p).hexdigest()  # MD5\n")
    res = verdict(t, "lib.py", "# MD5")
    assert res.verdict == "unknown" and "no HTTP entry point" in res.reasons[0]


def test_test_only():
    t = tree(app_DOT_py=FLASK_HEAD + "\ndef seed(c, n):\n    return c.execute(f'INSERT {n}')  # SEED\n",
             tests__test_app_DOT_py="from app import seed\n\ndef test_seed():\n    seed(None, 'x')  # IN_TEST\n")
    assert verdict(t, "tests/test_app.py", "# IN_TEST").verdict == "test_only"
    res = verdict(t, "app.py", "# SEED")
    assert res.verdict == "test_only" and res.evidence[0].kind == "entrypoint"
    # the same helper also named by production code: no longer provably test-only
    t["jobs.py"] = "import app\nJOBS = [app.seed]\n"
    assert verdict(t, "app.py", "# SEED").verdict != "test_only"


def test_is_test_path():
    assert all(is_test_path(p) for p in ("tests/x.py", "a/test/y.py", "test_a.py", "pkg/a_test.py", "conftest.py"))
    assert not any(is_test_path(p) for p in ("latest.py", "contest/app.py", "attestation.py"))


# ---------------------------------------------------------------------------------------------- module level, witness
def test_module_level_code():
    t = tree(app_DOT_py=FLASK_HEAD + "SECRET = 'x'  # SECRET\n", settings_DOT_py="KEY = 'y'  # KEY\n",
             cors_DOT_py="from fastapi import FastAPI\napp = FastAPI()\napp.add_middleware(object)  # MW\n")
    assert verdict(t, "app.py", "# SECRET").verdict == "reachable_public"
    assert verdict(t, "settings.py", "# KEY").verdict == "unknown"
    assert verdict(t, "cors.py", "# MW").verdict == "reachable_public"


def test_witness_is_entry_then_call_edges_in_order():
    t = tree(app_DOT_py=FLASK_HEAD + """
@app.route("/w")
def w():
    return one()

def one():
    return two()

def two():
    return db.execute(request.args["q"])  # SINK
""")
    res = verdict(t, "app.py", "# SINK")
    assert res.verdict == "reachable_public"
    kinds = [e.kind for e in res.evidence]
    assert kinds == ["entrypoint", "call_edge", "call_edge"]
    assert res.evidence[1].derived_from == [res.evidence[0].id] and res.evidence[2].derived_from == [res.evidence[1].id]
    assert all(e.verified for e in res.evidence)


def test_verdicts_are_deterministic_and_valid():
    t = tree(main_DOT_py=FASTAPI, app_DOT_py=FLASK_AUTH)
    runs = []
    for _ in range(2):
        rc = Reach(Program(t))
        runs.append([(f, n, rc.at(f, n).to_dict()["reachability"]["verdict"], rc.at(f, n).reachability.witness)
                     for f in sorted(t) for n in range(1, t[f].count("\n") + 1)])
    assert runs[0] == runs[1]
    assert {v for _, _, v, _ in runs[0]} <= set(REACHABILITY)
