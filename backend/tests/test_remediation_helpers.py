"""Tracing and fixing SQL injection that goes through a project's own database helper, e.g.

    def query(sql, params=()): return conn.execute(sql, params).fetchall()
    rows = query(f"... WHERE c = '{category}'")

Before this, a helper named like a driver method (query/execute/fetch...) hid the sink from the tracer, and the fix
playbook only handled SQL built directly inside execute()."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.codeintel.pyindex import PyIndex  # noqa: E402
from app.remediation.playbooks import fix_sqli_via_wrapper  # noqa: E402

DB = '''import sqlite3
conn = sqlite3.connect(":memory:")


def query(sql, params=()):
    return conn.execute(sql, params).fetchall()
'''
ROUTES = '''from fastapi import APIRouter
from .db import query

router = APIRouter()


@router.get("/products")
def products(category: str = "outdoor"):
    rows = query(f"SELECT name FROM products WHERE category = '{category}'")
    return {"rows": rows}
'''


def sqli_hits(texts):
    return [h.to_dict() for h in PyIndex(texts).trace_all() if h.vclass == "sqli"]


def test_trace_follows_a_query_helper_to_the_driver():
    hits = sqli_hits({"app/db.py": DB, "app/routes.py": ROUTES})
    assert len(hits) == 1 and hits[0]["file"] == "app/db.py"
    notes = [s["note"] for s in hits[0]["steps"]]
    assert "Request parameter 'category' enters handler products()" in notes[0]
    assert "Passed to query() as 'sql'" in notes and notes[-1].startswith("Reaches sqli sink")


def test_fix_binds_the_parameter_at_the_call_site():
    texts = {"app/db.py": DB, "app/routes.py": ROUTES}
    file, new, note = fix_sqli_via_wrapper(texts, sqli_hits(texts)[0])
    assert file == "app/routes.py"
    assert "query('SELECT name FROM products WHERE category = ?', (category,))" in new
    assert "{category}" not in new and "qmark" in note


def test_no_fix_when_the_helper_does_not_forward_parameters():
    concat = DB.replace("return conn.execute(sql, params).fetchall()",
                        "return conn.execute(sql + ' LIMIT 50', params).fetchall()")   # helper rewrites the SQL itself
    texts = {"app/db.py": concat, "app/routes.py": ROUTES}
    hits = sqli_hits(texts)
    assert hits and fix_sqli_via_wrapper(texts, hits[0]) is None
    ignores = DB.replace("def query(sql, params=()):", "def query(sql, limit=50):").replace("conn.execute(sql, params)", "conn.execute(sql, ())")
    texts = {"app/db.py": ignores, "app/routes.py": ROUTES}
    assert all(fix_sqli_via_wrapper(texts, h) is None for h in sqli_hits(texts))


def test_no_fix_when_the_call_already_passes_arguments():
    two = ROUTES.replace("WHERE category = '{category}'\")", "WHERE category = '{category}'\", ())")
    texts = {"app/db.py": DB, "app/routes.py": two}
    assert all(fix_sqli_via_wrapper(texts, h) is None for h in sqli_hits(texts))


def test_routes_sharing_a_helper_each_get_their_own_trace_and_fix():
    two_routes = ROUTES + '''

@router.get("/product")
def product(id: str = "1"):
    return {"rows": query(f"SELECT name FROM products WHERE id = {id}")}
'''
    texts = {"app/db.py": DB, "app/routes.py": two_routes}
    hits = sqli_hits(texts)
    assert sorted(h["route"]["path"] for h in hits) == ["/product", "/products"]   # not collapsed onto one route
    fixes = {h["route"]["path"]: fix_sqli_via_wrapper(texts, h)[1] for h in hits}
    assert "WHERE id = ?', (id,))" in fixes["/product"]
    assert "WHERE category = ?', (category,))" in fixes["/products"]
