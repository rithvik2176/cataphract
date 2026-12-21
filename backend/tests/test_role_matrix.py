"""The role matrix and access rules: with a declared rule, a role that opens a page it is kept out of is proof."""
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testlab"))

from app.models import CONFIRMED, ApiIdentity, RoleRule, ScanConfig  # noqa: E402
from app.simulation import engine, regression, roles  # noqa: E402
from tests.test_simulation_engine import ALICE, BOB, ROOT_ADMIN, T, _ctx, _run  # noqa: E402

MIA = ApiIdentity(name="mia", role="Manager", headers={"Cookie": "sid=sid-mia"})
SAM = ApiIdentity(name="sam", role="support", headers={"Cookie": "sid=sid-sam"})
WHO = {"sid-alice": "user", "sid-bob": "user", "sid-root": "admin", "sid-mia": "manager", "sid-sam": "support"}
SUMMARY = {"pages": [{"url": T + "/", "status": 200, "title": "Shop"}], "endpoints": [], "js_endpoints": [], "forms": []}


def rule(path, *names):
    return RoleRule(path=path, roles=list(names))


RULES = [rule("/reports/public", "*"), rule("/reports/*", "admin", "manager"), rule("/payroll", "admin"), rule("/help", "anonymous")]


def _app(fixed=False):
    app = FastAPI()
    allowed = {"/reports/q1": {"admin", "manager"}, "/payroll": {"admin"}, "/notes": {"admin", "manager"}, "/admin/audit": {"admin"}}

    @app.get("/{path:path}")
    def any_page(path: str, request: Request):
        path, role = "/" + path, WHO.get(request.cookies.get("sid", ""))
        if path == "/":
            return HTMLResponse("<html><a href='/reports/q1'>Q1</a> <a href='/reports/public'>Public</a> <a href='/notes'>Notes</a> "
                                "<a href='/help'>Help</a> <a href='/admin/audit'>Audit</a></html>")
        if path == "/help":
            return HTMLResponse("<h1>Help</h1><p>How to place an order.</p>")
        if role is None and (fixed or path != "/payroll"):
            return HTMLResponse("no session", status_code=401)
        if path == "/notes" and role in ("user", "support"):
            return HTMLResponse("<h1>Sorry</h1><p>Your plan does not include this. Talk to whoever runs your account.</p>")   # a soft refusal
        if fixed and role not in allowed.get(path, {role}):
            return HTMLResponse("Forbidden", status_code=403)
        return HTMLResponse(f"<h1>Internal {path}</h1><p>Figures for the whole company, 1,204,000 in total, by region.</p>")
    return app


def _simulate(rules=RULES, idents=(ALICE, BOB, MIA, SAM, ROOT_ADMIN), **kw):
    ctx, scan = _ctx(vulnerable=True, summary=SUMMARY, app=_app(**kw))
    ctx.cfg.role_rules = list(rules)
    return _run(engine.run_simulation(ctx, identities=list(idents))), scan


def test_paths():
    m = roles._path_matches
    assert m("/reports/*", "/reports") and m("/reports/*", "/reports/a/b") and not m("/reports/*", "/reporting")
    assert m("/", "/") and not m("/", "/x") and m("/*", "/anything/at/all")
    assert m("/orders/:id/items", "/orders/{id}/items") and m("/orders/*/items", "/orders/{id}/items")
    assert m("/orders/7", "/orders/{id}") and not m("/orders/7", "/orders/export") and not m("/orders", "/orders/{id}")
    assert roles.rule_for(RULES, "/reports/public").roles == ["*"] and roles.rule_for(RULES, "/reports/q1").roles == ["admin", "manager"]
    assert roles.allows(RULES[1], "Manager") and not roles.allows(RULES[0], "anonymous") and roles.allows(RULES[3], "user")


def test_a_role_kept_out_by_a_rule_is_confirmed_once_per_page():
    res, scan = _simulate()
    found = {(f.check_id, f.url[len(T):]): f for f in scan.findings if f.check_id.startswith("SIM-")}
    assert set(found) == {("SIM-PRIV-ESC-VERTICAL", "/reports/q1"), ("SIM-PRIV-ESC-VERTICAL", "/payroll"), ("SIM-UNAUTH-ACCESS", "/payroll"),
                          ("SIM-PRIV-ESC-VERTICAL", "/admin/audit")}        # the last without a rule: its path is administrative
    q1 = found[("SIM-PRIV-ESC-VERTICAL", "/reports/q1")]
    assert q1.status == CONFIRMED and "access rules" in q1.title
    assert {p["identity"] for p in q1.evidence["probes"]} >= {"alice", "sam"}   # both roles kept out, one finding
    assert "mia" not in {p["identity"] for p in q1.evidence["probes"] if p["label"] == "not allowed"}
    assert res["paths"][0]["score"] > 0

    rows = {r["route"]: r for r in res["role_matrix"]["rows"]}
    assert res["role_matrix"]["roles"] == ["user", "manager", "support", "admin"]
    assert rows["/reports/q1"]["outside_rule"] == ["support", "user"] and rows["/reports/q1"]["rule"] == ["admin", "manager"]
    assert rows["/payroll"]["outside_rule"] == ["manager", "support", "user"]     # declared, linked nowhere, still loaded
    assert rows["/reports/public"]["outside_rule"] == [] and rows["/help"]["outside_rule"] == []


def test_every_role_is_tried_against_the_administrators_view():
    res, _ = _simulate(rules=[])
    tried = {r["hypothesis"]["boundary"] for r in res["confirmed"] if r["hypothesis"]["route"] == "/admin/audit"}
    assert tried == {"user->admin", "manager->admin", "support->admin"}


def test_a_correct_application_confirms_nothing_and_a_soft_refusal_is_no_proof():
    res, scan = _simulate(rules=RULES + [rule("/notes", "admin", "manager")], fixed=True)
    assert not [f for f in scan.findings if f.check_id.startswith("SIM-")]
    rows = {r["route"]: r for r in res["role_matrix"]["rows"]}
    assert rows["/reports/q1"]["access"] == {"user": "none", "manager": "all", "support": "none", "admin": "all"}
    notes = [r for r in res["hypothetical"] if r["hypothesis"]["route"] == "/notes" and "Needs review" in r["outcome"]["detail"]]
    assert len(notes) == 2


def test_rules_that_could_not_be_checked_are_named():
    res, _ = _simulate(rules=[rule("/ghost/*", "admin"), rule("/reports/*", "auditor")], idents=(ALICE, ROOT_ADMIN))
    text = " ".join(res["notes"])
    assert "auditor" in text and "/ghost/*" in text


def test_replay_follows_the_rule_as_it_is_now():
    res, _ = _simulate()
    recipes = [r for r in regression.recipes_from(res) if r["kind"] == "role_rule"]
    assert recipes

    def replay(rules, fixed):
        ctx, _ = _ctx(vulnerable=True, summary=SUMMARY, app=_app(fixed=fixed))
        ctx.cfg.role_rules = rules
        return _run(regression.replay(ctx, recipes, [ALICE, BOB, MIA, SAM, ROOT_ADMIN]))
    assert replay(RULES, False)["regressions"] == len(recipes)
    assert replay(RULES, True)["fixed"] == len(recipes)
    assert replay([rule("/*", "anonymous")], False)["results"] == []     # opened up on purpose


@pytest.mark.parametrize("bad", [{"path": "reports", "roles": ["a"]}, {"path": "/a?b=1", "roles": ["a"]}, {"path": "/a", "roles": []},
                                 {"path": "/a", "roles": [" "]}])
def test_bad_rules_are_refused(bad):
    with pytest.raises(ValidationError):
        RoleRule(**bad)


def test_rules_need_identities():
    with pytest.raises(ValidationError, match="test identities"):
        ScanConfig(role_rules=[rule("/a", "admin")])
    assert ScanConfig(role_rules=[{"path": "/a", "roles": ["Admin", "admin"]}], identities=[ALICE]).role_rules[0].roles == ["admin"]
