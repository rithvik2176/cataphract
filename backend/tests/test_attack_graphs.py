"""SI-S5: web <-> code correlation through an explicit asset <-> repository link, persisted attack graphs, the path term,
and the read API (design section 7 C7 and C8).

C7 (b): zero links without an asset <-> repository association. A confirmed web finding linked to a code finding gives
it runtime proof (exploitability proven, priority >= P2) as a new assessment version that a re-analysis keeps.
C8 (d) on the product path: the canonical chain (traversal -> committed signing secret -> forged admin token -> admin)
is a hypothesis before attack-path validation and proven after it."""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import assets, entitlements, findings_index, migrations, store  # noqa: E402
from app.services import analysis_service, graph_service  # noqa: E402
from tests.test_cli_auth import make_org, member  # noqa: E402
from tests.test_cli_projects import run_analysis, setup_project, tgz, upload  # noqa: E402

APP = b'''from flask import Flask, request
import sqlite3

app = Flask(__name__)
JWT_SECRET = "shop-jwt-signing-4f9c2a7e"


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''
TARGET = "https://shop.example.test"
WEB = [{"id": "wf-sqli", "fingerprint": "fp-sqli", "check_id": "A05-SQLI-ERROR", "title": "SQL injection", "severity": "high",
        "status": "confirmed", "confidence": "certain", "url": f"{TARGET}/user?name=x", "parameter": "name"},
       {"id": "wf-trav", "fingerprint": "fp-trav", "check_id": "A01-PATH-TRAVERSAL", "title": "Path traversal", "severity": "high",
        "status": "confirmed", "confidence": "certain", "url": f"{TARGET}/download?file=x", "parameter": "file"}]
PENTEST_DOC = {"paths": [{"id": "path1", "status": "proven", "entry": {"finding_id": "wf-trav"}, "steps": [
    {"technique": "T1190", "title": "Path traversal", "proven": True},
    {"technique": "T1083", "title": "Read 2 application file(s)", "proven": True},
    {"technique": "T1552.001", "title": "Harvested 2 secret(s)", "proven": True,
     "evidence": {"secrets": [{"name": "JWT_SECRET", "kind": "jwt", "masked": "shop-****"}]}},
    {"technique": "T1606.001", "title": "Forged an administrator token", "proven": True},
    {"technique": "T1078", "title": "Accessed 1 privileged endpoint(s) as administrator", "proven": True}]}]}


def analysed(monkeypatch, files=None):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project(consent="full")
    aid = analyse(console, h, org, proj["id"], files or {"app.py": APP})
    return org, uid, console, h, proj, aid


def analyse(console, h, org, pid, files, commit="abc1234"):
    snap = upload(console, h, pid, tgz(files), scope="full", head_commit=commit, branch="main").json()
    aid = console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"]}).json()["id"]
    run_analysis(org, aid)
    res = console.get(f"/api/v1/analyses/{aid}").json()
    assert res["status"] == "completed", res
    return res


def web_scan(org, uid):
    a = assets.register(org, uid, "website", "Shop", TARGET)
    findings_index.ingest_web(org, "scan_shop1", TARGET, WEB)
    return a["id"]


def taint_id(res):
    return next(f["id"] for f in res["result"]["findings"] if f.get("rule") == "taint-sqli")


def test_migration_13():
    store.init()
    assert 13 in migrations.applied()
    from app import db
    for t, cols in (("attack_graphs", {"inputs", "paths", "scope_id"}), ("asset_repositories", {"asset_id", "repo_id"}),
                    ("finding_links", {"web_id", "code_id", "repo_id"})):
        assert cols <= db.database().columns(t), t


def test_no_association_no_link_and_code_paths_alone(monkeypatch):
    org, uid, console, h, proj, res = analysed(monkeypatch)
    web_scan(org, uid)
    graph_service.refresh(org, proj["id"])
    assert not store.q("SELECT 1 AS x FROM finding_links WHERE org_id=?", (org,))
    g = console.get(f"/api/v1/projects/{proj['id']}/attack-graph").json()
    assert g["model_version"] == "attack-graph@v1" and not any(n["domain"] == "web" for n in g["nodes"] if n["kind"] == "weakness")
    [p] = [p for p in g["paths"] if p["asset"] == "database"]
    assert p["status"] == "hypothesis" and taint_id(res) in p["findings"]
    for e in g["edges"]:
        assert e.get("evidence") or (e.get("inferred") and e.get("reason"))


def test_linking_correlates_proves_the_code_finding_and_builds_the_chain(monkeypatch):
    org, uid, console, h, proj, res = analysed(monkeypatch)
    aid = web_scan(org, uid)
    fid = taint_id(res)
    before = console.get(f"/api/v1/findings/{fid}/assessment").json()
    assert before["exploitability"]["verdict"] == "likely"
    r = console.put(f"/api/v1/assets/{aid}/repositories", json={"repositories": [proj["id"]]})
    assert r.status_code == 200 and r.json() == {"repositories": [proj["id"]]}
    assert console.get(f"/api/v1/assets/{aid}/repositories").json() == {"repositories": [proj["id"]]}
    links = store.q("SELECT web_id, code_id, detail FROM finding_links WHERE org_id=?", (org,))
    assert [l["code_id"] for l in links] == [fid] and json.loads(links[0]["detail"])["parameter"] == "name"
    after = console.get(f"/api/v1/findings/{fid}/assessment").json()
    assert after["exploitability"]["verdict"] == "proven" and after["version"] == before["version"] + 1
    assert after["runtime_proof"]["check_id"] == "A05-SQLI-ERROR"
    assert after["priority"]["tier"] in ("P1", "P2")
    g = console.get(f"/api/v1/projects/{proj['id']}/attack-graph").json()
    assert any(e["kind"] == "corroborates" for e in g["edges"])
    [admin] = [p for p in g["paths"] if p["asset"] == "admin_function"]
    assert admin["status"] == "hypothesis" and admin["severity"] == "high"
    kinds = [s["kind"] for s in admin["steps"]]
    assert kinds[:3] == ["entry", "weakness", "capability"] and "Path traversal" in admin["steps"][1]["label"]
    one = console.get(f"/api/v1/attack-paths/{admin['id']}").json()
    assert one["id"] == admin["id"] and all(e.get("evidence") or e.get("reason") for e in one["edges"])
    # the code finding on a path gets the path term
    sec = [f for f in admin["findings"] if f != admin["steps"][1].get("finding")]
    assert sec and any("attack path" in r for r in console.get(f"/api/v1/findings/{sec[0]}/assessment").json()["priority"]["reasons"])
    # re-analysing the same tree keeps the proof and adds no version
    analyse(console, h, org, proj["id"], {"app.py": APP})
    again = console.get(f"/api/v1/findings/{fid}/assessment").json()
    assert again["version"] == after["version"] and again["exploitability"]["verdict"] == "proven"


def test_attack_path_validation_proves_the_chain(monkeypatch):
    org, uid, console, h, proj, res = analysed(monkeypatch)
    aid = web_scan(org, uid)
    console.put(f"/api/v1/assets/{aid}/repositories", json={"repositories": [proj["id"]]})
    store.x("""INSERT INTO pentests (id, org_id, scan_id, target, user_id, status, options, created, finished, doc)
               VALUES (?,?,?,?,?,?,?,?,?,?)""", ("pt_1", org, "scan_shop1", TARGET, uid, "completed", "{}", time.time(), time.time(),
                                                json.dumps(PENTEST_DOC)))
    graph_service.refresh_for_web_scan(org, TARGET)
    g = console.get(f"/api/v1/projects/{proj['id']}/attack-graph").json()
    [admin] = [p for p in g["paths"] if p["asset"] == "admin_function"]
    assert admin["status"] == "proven" and admin["severity"] == "critical" and admin["inferred_steps"] == 0
    org_graph = console.get("/api/graph").json()                  # the organization graph reads the persisted paths
    assert org_graph["code_paths"] >= 1 and any(p.get("path_id") == admin["id"] and p["status"] == "proven" for p in org_graph["paths"])


def test_tenancy_roles_and_plan(monkeypatch):
    org, uid, console, h, proj, res = analysed(monkeypatch)
    aid = web_scan(org, uid)
    other = make_org("Other")
    _, stranger = member(other, "owner")
    assert stranger.get(f"/api/v1/projects/{proj['id']}/attack-graph").status_code == 404
    g = console.get(f"/api/v1/projects/{proj['id']}/attack-graph").json()
    assert stranger.get(f"/api/v1/attack-paths/{g['paths'][0]['id']}").status_code == 404
    assert stranger.put(f"/api/v1/assets/{aid}/repositories", json={"repositories": []}).status_code == 404
    _, own_asset = None, assets.register(other, member(other, "owner")[0], "website", "Theirs", "https://theirs.example.test")
    assert console.put(f"/api/v1/assets/{own_asset['id']}/repositories", json={"repositories": [proj["id"]]}).status_code == 404
    _, plain = member(org, "member")
    assert plain.put(f"/api/v1/assets/{aid}/repositories", json={"repositories": [proj["id"]]}).status_code == 403
    monkeypatch.setattr(entitlements, "has", lambda o, cap: cap != "intel.attack_graph")
    assert console.get(f"/api/v1/projects/{proj['id']}/attack-graph").status_code == 402
    assert console.get(f"/api/v1/attack-paths/{g['paths'][0]['id']}").status_code == 402


def test_graph_failure_never_fails_the_analysis(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("graph down")
    monkeypatch.setattr(graph_service, "build", boom)
    org, uid, console, h, proj, res = analysed(monkeypatch)
    assert res["status"] == "completed" and taint_id(res)


def test_deleting_a_project_removes_graphs_links_and_associations(monkeypatch):
    org, uid, console, h, proj, res = analysed(monkeypatch)
    aid = web_scan(org, uid)
    console.put(f"/api/v1/assets/{aid}/repositories", json={"repositories": [proj["id"]]})
    assert store.q("SELECT 1 AS x FROM attack_graphs WHERE org_id=?", (org,))
    assert console.delete(f"/api/repos/{proj['id']}").status_code == 200
    for t in ("attack_graphs", "finding_links", "asset_repositories"):
        assert not store.q(f"SELECT 1 AS x FROM {t} WHERE org_id=?", (org,)), t
