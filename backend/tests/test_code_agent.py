"""The code agent: a linked repository's access-control findings steer the attack simulation (simulation/code_hints.py).

A route the code declares without authentication is tested live even though it does not look administrative, and the
confirmation names the file and line; a matching hypothesis runs earlier. Without an explicit asset <-> repository
link nothing is loaded, and nothing is ever confirmed from code alone."""
import json
import sys
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testlab"))

from app.models import CONFIRMED  # noqa: E402
from app.simulation import agents, code_hints, engine  # noqa: E402
from app.simulation.model import build_model  # noqa: E402
from tests.test_simulation_engine import ALICE, BOB, ROOT_ADMIN, T, _ctx, _run, _summary  # noqa: E402

EXPRESS = """const express = require('express');
const router = express.Router();
router.get('/orders', requireAuth, (req, res) => res.json(listOrders(req.user)));
router.get('/orders/:id', requireAuth, async (req, res) => res.json(await Order.findById(req.params.id)));
router.get('/reports/:id', (req, res) => res.send(renderReport(req.params.id)));
module.exports = router;
"""


def _report_app():
    """/reports/{id}: alice's report. bob is refused, but the handler skips the check when there is no session."""
    app = FastAPI()
    owner = {"sid-alice": "alice", "sid-bob": "bob", "sid-root": "root"}

    @app.get("/", response_class=HTMLResponse)
    def home():
        return "<html><body>Shop</body></html>"

    @app.get("/reports/{rid}", response_class=HTMLResponse)
    def report(rid: int, request: Request):
        who = owner.get(request.cookies.get("sid", ""))
        if who == "bob":
            return HTMLResponse("<h1>Forbidden</h1>", status_code=403)
        return f"<html><body><h1>Quarterly report {rid}</h1><p>Revenue 1,204,000. Margin 31%. Owner alice.</p></body></html>"

    return app


def _engine_findings():
    from cataphract_engine import sast
    return sast.structural("routes/orders.js", EXPRESS)


def test_real_engine_findings_become_hints_with_routes():
    hints = [h for h in (code_hints.normalize(f) for f in _engine_findings()) if h]
    by_kind = {h["kind"]: h for h in hints}
    assert by_kind["missing_auth"]["path"] == "/reports/:id" and by_kind["missing_auth"]["method"] == "GET"
    assert by_kind["ownership"]["path"] == "/orders/:id"
    assert by_kind["missing_auth"]["file"] == "routes/orders.js" and by_kind["missing_auth"]["line"]
    assert code_hints.normalize({"rule": "taint-sqli", "vclass": "sqli", "route": {"path": "/user"}}) is None   # not access control
    assert code_hints.normalize({"rule": "route-missing-auth", "vclass": "authz", "code": "app.use(x)"}) is None  # no route


def test_route_matching():
    m = code_hints.matches
    assert m("/orders/:id", "/orders/{id}") and m("/orders/<int:oid>", "/orders/{id}") and m("/orders/{oid}", "/orders/{id}")
    assert m("/orders/:id", "/api/orders/{id}")              # router mounted under a prefix
    assert not m("/orders/export", "/orders/{id}")           # a literal never matches a crawled id
    assert not m("/:id", "/orders/{id}")                     # a bare parameter route does not match everything
    assert not m("/orders/:id", "/orders")
    assert m("/", "/") and not m("/", "/orders")


def test_code_flagged_route_is_tested_and_the_confirmation_names_the_file():
    hints = [h for h in (code_hints.normalize(f, f"fnd_{i}", "repo_1") for i, f in enumerate(_engine_findings())) if h]
    summary = {"pages": [{"url": T + "/", "status": 200, "title": "Shop"}],
               "endpoints": [{"url": T + p, "params": []} for p in ("/", "/reports/7")], "js_endpoints": [], "forms": []}

    ctx, scan = _ctx(vulnerable=True, summary=summary, app=_report_app())
    without = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    assert not [f for f in scan.findings if f.check_id == "SIM-UNAUTH-ACCESS"]      # /reports looks like nothing special
    assert without["code"] == {"repositories": 0, "findings": 0, "hypotheses_raised": 0}

    ctx, scan = _ctx(vulnerable=True, summary=summary, app=_report_app())
    res = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN],
                                     code={"repositories": ["repo_1"], "hints": hints}))
    found = [f for f in scan.findings if f.check_id == "SIM-UNAUTH-ACCESS"]
    assert found and found[0].status == CONFIRMED and found[0].url.endswith("/reports/7")
    code = found[0].evidence["code"]
    assert code["file"] == "routes/orders.js" and code["rule"] == "route-missing-auth" and code["repo_id"] == "repo_1"
    assert res["code"]["repositories"] == 1 and res["code"]["hypotheses_raised"] >= 1
    rec = next(r for r in res["confirmed"] if r["hypothesis"]["route"] == "/reports/{id}")
    assert "routes/orders.js:" in rec["hypothesis"]["rationale"]


def test_a_matching_hypothesis_runs_earlier_and_unrelated_ones_do_not_move():
    m = build_model(T, _summary(), findings=[], identities=[ALICE, BOB, ROOT_ADMIN])
    base = {(h.kind, h.route_template): h.priority for h in agents.collect_hypotheses(m)}
    hint = {"kind": "missing_auth", "path": "/api/report", "method": "GET", "file": "api.py", "line": 12, "rule": "route-missing-auth"}
    post_only = {"kind": "missing_auth", "path": "/api/products", "method": "POST", "file": "api.py", "line": 30}
    hyps = agents.collect_hypotheses(m, code_findings=[hint, post_only])
    raised = next(h for h in hyps if h.kind == "unauth_access" and h.route_template == "/api/report")
    assert raised.priority == base[("unauth_access", "/api/report")] + agents.CodeAgent.BOOST
    assert raised.code["file"] == "api.py" and raised.to_dict()["code"]["line"] == 12
    for h in hyps:
        if h is not raised:
            assert h.priority == base[(h.kind, h.route_template)] and not h.code       # POST-only and other kinds untouched


def test_hints_load_only_through_an_explicit_link():
    from app import assets, findings_index, store
    from tests.test_cli_auth import make_org
    org = make_org("CodeAgent")
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    a = assets.register(org, uid, "website", "Shop", "https://shop-ca.example.test")
    fs = [dict(f, fingerprint=f"fp{i}") for i, f in enumerate(_engine_findings())]
    fs.append({"fingerprint": "fpx", "rule": "taint-sqli", "vclass": "sqli", "route": {"path": "/user"}, "title": "SQLi", "severity": "high"})
    findings_index.ingest_code(org, "repo_ca", fs, "abc", "console", complete=True)

    assert code_hints.load(org, a["id"]) == {"repositories": [], "hints": []}          # no link, nothing loaded
    store.x("INSERT INTO asset_repositories (org_id, asset_id, repo_id, created_by, created) VALUES (?,?,?,?,?)",
            (org, a["id"], "repo_ca", uid, time.time()))
    got = code_hints.load(org, a["id"])
    assert got["repositories"] == ["repo_ca"]
    assert sorted(h["kind"] for h in got["hints"]) == ["missing_auth", "ownership"]
    assert all(h["id"].startswith("fnd") and h["repo_id"] == "repo_ca" for h in got["hints"])
    assert code_hints.load("another_org", a["id"])["hints"] == []
    assert json.dumps(got)                                                              # stored on the scan as-is
