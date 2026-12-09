"""SI-S3: assessments made during code analysis, persisted with evidence, and read through /api/v1 and the CLI.

Acceptance (design section 7, C11): an assessment failure never fails the analysis (fault injection); re-analysis of an
unchanged tree adds no version (idempotent on inputs_hash); another org's IDs are 404 on every new endpoint; plan
gating on read; existing response fields unchanged; one test runs the real dispatch path."""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import entitlements, migrations, store  # noqa: E402
from app.services import analysis_service, assessment_service  # noqa: E402
from tests.test_cli_auth import bearer, login, make_org, member  # noqa: E402
from tests.test_cli_projects import VULN, run_analysis, setup_project, tgz, upload  # noqa: E402

GUARDED = b'''from flask import Flask, request, abort, session
import sqlite3

app = Flask(__name__)


def login_required(f):
    def wrapper(*a, **kw):
        if not session.get("user"):
            abort(401)
        return f(*a, **kw)
    return wrapper


@app.route("/report")
@login_required
def report():
    month = request.args.get("month")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM reports WHERE month = '{month}'").fetchall())


def unused(term):
    db = sqlite3.connect("app.db")
    return db.execute("SELECT * FROM t WHERE name = '%s'" % term).fetchall()
'''

FINDING_FIELDS = {"id", "source", "project", "asset", "check_id", "engine", "title", "severity", "confidence", "status", "tier",
                  "location", "first_seen", "last_seen", "fixed_at"}


def analysed(monkeypatch, files, consent="full", **params):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project(consent=consent)
    snap = upload(console, h, proj["id"], tgz(files), scope="full", **params).json()
    aid = console.post(f"/api/v1/projects/{proj['id']}/analyses", json={"snapshot_id": snap["id"]}).json()["id"]
    run_analysis(org, aid)
    res = console.get(f"/api/v1/analyses/{aid}").json()
    assert res["status"] == "completed", res
    return org, console, h, proj, res


def taint_id(res, file="app.py"):
    return next(f["id"] for f in res["result"]["findings"] if f.get("rule") == "taint-sqli" and f["file"] == file)


def test_migrations_11_and_12():
    store.init()
    assert {11, 12} <= set(migrations.applied())
    from app import db
    assert {"exploitability", "priority_score"} <= db.database().columns("findings")
    assert {"inputs_hash", "doc", "version"} <= db.database().columns("finding_assessments")
    assert {"locator", "verified", "finding_id"} <= db.database().columns("evidence")


def test_analysis_stores_assessments_and_the_api_serves_them(monkeypatch):
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": VULN}, head_commit="abc1234", branch="main")
    assert "assessments" not in json.dumps(res["result"])                     # never stored inside the analysis result
    fid = taint_id(res)
    f = console.get(f"/api/v1/findings/{fid}").json()
    assert FINDING_FIELDS <= set(f)                                           # existing fields unchanged; new ones added
    assert f["exploitability"] == "likely" and f["assessment"]["exploitability"]["verdict"] == "likely"
    assert f["assessment"]["reachability"]["verdict"] == "reachable_public"
    a = console.get(f"/api/v1/findings/{fid}/assessment").json()
    assert a["exploitability"]["rule"].startswith("exploit-table@v1#") and a["version"] == 1 and a["finding_id"] == fid
    assert a["confidence"]["legacy"] in ("certain", "firm", "tentative")
    ev = console.get(f"/api/v1/findings/{fid}/evidence").json()
    assert ev["items"] and any(e["verified"] for e in ev["items"])            # >= 1 verified evidence item
    assert {e["id"] for e in ev["items"]} == set(a["evidence"])
    kinds = {e["kind"] for e in ev["items"]}
    assert {"entrypoint", "source", "sink"} <= kinds
    assert set(a["explanation"]["citations"]) <= {e["id"] for e in ev["items"]}
    # Every finding of the analysis was assessed, the secret too, and no excerpt leaks the key.
    for g in res["result"]["findings"]:
        doc = console.get(f"/api/v1/findings/{g['id']}/evidence").json()
        assert "AKIAQWERTYUIOPASDFGH" not in json.dumps(doc)
    lst = console.get("/api/v1/findings", params={"project": proj["id"], "exploitability": "likely"}).json()["findings"]
    assert fid in {x["id"] for x in lst} and all(x["exploitability"] == "likely" for x in lst)
    assert console.get("/api/v1/findings", params={"exploitability": "bogus"}).status_code == 400


def test_reachability_and_exploitability_follow_the_code(monkeypatch):
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": GUARDED})
    fid = taint_id(res)
    a = console.get(f"/api/v1/findings/{fid}/assessment").json()
    assert a["reachability"]["verdict"] == "reachable_authenticated" and a["reachability"]["guards"]
    assert a["exploitability"]["verdict"] == "possible"                       # injection behind a login
    dead = [g for g in res["result"]["findings"] if g["line"] == GUARDED.decode().splitlines().index(
        "    return db.execute(\"SELECT * FROM t WHERE name = '%s'\" % term).fetchall()") + 1]
    assert dead
    for g in dead:
        d = console.get(f"/api/v1/findings/{g['id']}/assessment").json()
        assert d["reachability"]["verdict"] == "unreachable" and d["exploitability"]["verdict"] == "theoretical"
        assert d["reachability"]["witness"]                                   # demotion carries positive evidence


def test_reanalysis_is_idempotent_and_changes_add_versions(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project(consent="full")
    pid = proj["id"]

    def analyse(files, commit):
        snap = upload(console, h, pid, tgz(files), scope="full", head_commit=commit, branch="feature/x").json()
        aid = console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"]}).json()["id"]
        run_analysis(org, aid)
        return console.get(f"/api/v1/analyses/{aid}").json()

    res = analyse({"app.py": VULN}, "c0ffee1")
    fid = taint_id(res)
    analyse({"app.py": VULN}, "c0ffee1")                                     # same tree, same commit: nothing new
    assert [v["version"] for v in console.get(f"/api/v1/findings/{fid}/assessment/history").json()["versions"]] == [1]
    analyse({"app.py": VULN, "extra.py": b"x = 1\n"}, "c0ffee2")             # the tree changed
    hist = console.get(f"/api/v1/findings/{fid}/assessment/history").json()["versions"]
    assert [v["version"] for v in hist] == [1, 2] and hist[1]["changes"] == {}
    assert console.get(f"/api/v1/findings/{fid}/assessment").json()["version"] == 2


def test_assessment_failure_never_fails_the_analysis(monkeypatch):
    import cataphract_engine.assessment as engine_assessment

    def boom(*a, **kw):
        raise RuntimeError("assessor exploded")
    monkeypatch.setattr(engine_assessment, "assess_findings", boom)
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": VULN})
    fid = taint_id(res)
    assert any("assessment: RuntimeError" in e for e in res["result"]["errors"])
    assert console.get(f"/api/v1/findings/{fid}").json()["assessment"] is None
    assert console.get(f"/api/v1/findings/{fid}/assessment").status_code == 404

    # A failing store is logged and swallowed too.
    monkeypatch.undo()
    monkeypatch.setattr(assessment_service, "persist", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("db down")))
    org2, console2, h2, proj2, res2 = analysed(monkeypatch, {"app.py": VULN})
    assert res2["status"] == "completed" and res2["result"]["findings"]


def test_other_orgs_get_404_on_every_new_endpoint(monkeypatch):
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": VULN})
    fid = taint_id(res)
    other = make_org("Other")
    _, oconsole = member(other, "admin")
    oh = bearer(login(oconsole)["access_token"])
    for path in (f"/api/v1/findings/{fid}/assessment", f"/api/v1/findings/{fid}/assessment/history",
                 f"/api/v1/findings/{fid}/evidence"):
        assert oconsole.get(path, headers=oh).status_code == 404, path
    assert oconsole.get("/api/v1/findings", params={"exploitability": "likely"}, headers=oh).json()["findings"] == []


def test_plan_gating_on_read(monkeypatch):
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": VULN})
    fid = taint_id(res)
    monkeypatch.setattr(entitlements, "has", lambda o, cap: cap != "intel.reachability")
    for path in (f"/api/v1/findings/{fid}/assessment", f"/api/v1/findings/{fid}/evidence",
                 f"/api/v1/findings/{fid}/assessment/history"):
        assert console.get(path).status_code == 402, path
    f = console.get(f"/api/v1/findings/{fid}").json()
    assert "assessment" not in f and "exploitability" not in f               # the finding itself is unchanged
    assert console.get("/api/v1/findings", params={"exploitability": "likely"}).status_code == 402
    # Without deep analysis the step-by-step evidence is withheld, the entry point, source and sink stay.
    monkeypatch.setattr(entitlements, "has", lambda o, cap: cap != "web.sast_deep")
    ev = console.get(f"/api/v1/findings/{fid}/evidence").json()
    assert {e["kind"] for e in ev["items"]} <= {"source", "sink", "entrypoint", "guard", "credential", "pattern_match", "config", "absence"}
    assert ev.get("steps_hidden_by_plan", 0) >= 1


def test_deleting_a_project_removes_its_assessments_and_evidence(monkeypatch):
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": VULN})
    assert store.q("SELECT 1 AS x FROM evidence WHERE org_id=?", (org,))
    assert console.delete(f"/api/repos/{proj['id']}").status_code == 200
    for t in ("evidence", "finding_assessments"):
        assert not store.q(f"SELECT 1 AS x FROM {t} WHERE org_id=?", (org,)), t


def test_real_dispatch_path_stores_assessments():
    """No monkeypatching: route -> event-loop task -> worker -> engine -> persistence."""
    import httpx
    from app import security
    from app.main import app
    org, uid, console, h, proj = setup_project()
    snap = upload(console, h, proj["id"], tgz({"app.py": VULN})).json()

    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test", headers={**h, security.CSRF_HEADER: "1"}) as c:
            r = await c.post(f"/api/v1/projects/{proj['id']}/analyses", json={"snapshot_id": snap["id"]})
            aid = r.json()["id"]
            for _ in range(600):
                a = (await c.get(f"/api/v1/analyses/{aid}")).json()
                if a["status"] in ("completed", "failed"):
                    break
                await asyncio.sleep(0.1)
            fid = taint_id(a)
            return (await c.get(f"/api/v1/findings/{fid}/assessment")).json()
    doc = asyncio.run(go())
    assert doc["exploitability"]["verdict"] == "likely" and doc["evidence"]


# ------------------------------------------------------------------------------------------------- SI-S4
def test_assessed_findings_get_v2_priority_and_sort_by_it(monkeypatch):
    org, console, h, proj, res = analysed(monkeypatch, {"app.py": GUARDED})
    fid = taint_id(res)
    a = console.get(f"/api/v1/findings/{fid}/assessment").json()
    assert a["priority"]["tier"] and a["priority"]["model"] == "priority-v2"
    assert any(r.startswith("Exploitability possible") for r in a["priority"]["reasons"])
    listed = console.get("/api/v1/findings", params={"project": proj["id"], "sort": "priority"}).json()["findings"]
    scores = [f["priority_score"] for f in listed]
    assert all(s is not None for s in scores) and scores == sorted(scores, reverse=True)
    assert all(f["tier"] for f in listed if f["status"] == "open")             # every open finding has a tier
    by_id = {f["id"]: f for f in listed}
    dead = [g["id"] for g in res["result"]["findings"] if g["rule"] == "taint-sqli" and g["id"] != fid]
    assert all(by_id[d]["priority_score"] < by_id[fid]["priority_score"] for d in dead if d in by_id)  # theoretical sinks
    assert console.get("/api/v1/findings", params={"sort": "nonsense"}).status_code == 400
    sarif = json.loads(console.get(f"/api/v1/projects/{proj['id']}/report", params={"format": "sarif"}).text)
    props = [r["properties"] for r in sarif["runs"][0]["results"] if r["properties"].get("exploitability")]
    assert props and all({"exploitability", "reachability", "priorityScore", "tier"} <= set(p) for p in props)


def test_a_partial_upload_never_concludes_unreachable(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project(consent="full")
    snap = upload(console, h, proj["id"], tgz({"app.py": GUARDED}), scope="changed").json()
    aid = console.post(f"/api/v1/projects/{proj['id']}/analyses", json={"snapshot_id": snap["id"]}).json()["id"]
    run_analysis(org, aid)
    res = console.get(f"/api/v1/analyses/{aid}").json()
    assert res["status"] == "completed", res
    verdicts = {console.get(f"/api/v1/findings/{g['id']}/assessment").json()["reachability"]["verdict"]
                for g in res["result"]["findings"] if g.get("rule") == "taint-sqli"}
    assert verdicts and "unreachable" not in verdicts
