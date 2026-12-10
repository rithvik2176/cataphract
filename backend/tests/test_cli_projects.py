"""Phase 4B: CLI projects and consent, hardened snapshot intake, worker-side analysis, the finding index, reports."""
import asyncio
import hashlib
import io
import json
import sys
import tarfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, entitlements, findings_index, migrations, projects, retention, snapshots, store  # noqa: E402
from app.services import analysis_service  # noqa: E402
from tests.test_cli_auth import bearer, login, make_org, member  # noqa: E402

VULN = b'''from flask import Flask, request
import sqlite3

app = Flask(__name__)
AWS_KEY = "AKIAQWERTYUIOPASDFGH"


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''


def tgz(files, manifest=None, extra=None):
    """files: {path: bytes}. extra: callable(tarfile) adding hostile members. manifest: override."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, data in files.items():
            ti = tarfile.TarInfo(path)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if extra:
            extra(tf)
        m = manifest if manifest is not None else {"version": 1, "files": [
            {"path": p, "size": len(d), "sha256": hashlib.sha256(d).hexdigest()} for p, d in files.items()]}
        raw = json.dumps(m).encode()
        ti = tarfile.TarInfo(snapshots.MANIFEST_NAME)
        ti.size = len(raw)
        tf.addfile(ti, io.BytesIO(raw))
    return buf.getvalue()


def setup_project(consent="changed", role="admin"):
    org = make_org()
    uid, console = member(org, role)
    tok = login(console, ("read", "scan"))
    h = bearer(tok["access_token"])
    r = console.post("/api/v1/projects", json={"name": "shop", "remote": "git@github.com:Acme/Shop.git", "default_branch": "main",
                                               "consent": consent})
    assert r.status_code == 201, r.text
    return org, uid, console, h, r.json()["project"]


def upload(client, h, pid, data, scope="changed", sha=None, **params):
    return client.post(f"/api/v1/projects/{pid}/snapshots", params={"scope": scope, **params}, content=data,
                       headers={**h, "Content-Type": "application/gzip", "X-Content-SHA256": sha or hashlib.sha256(data).hexdigest()})


def test_migrations_5_to_7_and_remote_normalisation():
    store.init()
    assert {5, 6, 7} <= set(migrations.applied())
    from app import db
    assert {"source", "consent", "remote_fingerprint"} <= set(db.database().columns("repositories"))
    for t in ("snapshots", "code_analyses", "findings"):
        assert db.database().columns(t)
    n = projects.normalize_remote
    assert n("https://user:tok@GitHub.com/Acme/Shop.git") == n("git@github.com:acme/shop") == n("ssh://git@github.com:22/Acme/Shop/") \
        == "github.com/acme/shop"
    assert n("/home/me/repo") is None and n("") is None and n("https://github.com/../x") is None


def test_project_create_link_and_consent_rules():
    org, uid, console, h, proj = setup_project()
    assert proj["consent"]["mode"] == "changed" and proj["consent"]["allows"] == ["changed", "staged"] and not proj["server_clone"]
    _, mconsole = member(org, "member")
    # A member links the same remote (any URL form) instead of creating a second project.
    r = mconsole.post("/api/v1/projects", json={"name": "x", "remote": "https://github.com/acme/shop", "consent": "full"})
    assert r.status_code == 201 and r.json() == {"project": r.json()["project"], "created": False}
    assert r.json()["project"]["id"] == proj["id"] and r.json()["project"]["consent"]["mode"] == "changed"  # linking never widens consent
    # ... but cannot create one, or change consent.
    assert mconsole.post("/api/v1/projects", json={"name": "other", "remote": "https://github.com/acme/other"}).status_code == 403
    assert mconsole.put(f"/api/v1/projects/{proj['id']}/consent", json={"mode": "full"}).status_code == 403
    assert console.put(f"/api/v1/projects/{proj['id']}/consent", json={"mode": "full"}).json()["consent"]["mode"] == "full"
    acts = [a["action"] for a in store.audit_list(org)]
    assert {"project.created", "project.linked", "project.consent_changed"} <= set(acts)
    # CLI projects have no server-side clone: server paths that would clone refuse.
    assert console.post(f"/api/repos/{proj['id']}/analyze").status_code == 400
    assert console.post(f"/api/v1/projects/{proj['id']}/analyses", json={"ref": "default"}).status_code == 400


def test_other_orgs_cannot_see_or_use_a_project():
    org, uid, console, h, proj = setup_project()
    other = make_org("Other")
    _, oconsole = member(other, "admin")
    otok = bearer(login(oconsole)["access_token"])
    for method, path in (("GET", f"/api/v1/projects/{proj['id']}"), ("PUT", f"/api/v1/projects/{proj['id']}/consent"),
                         ("POST", f"/api/v1/projects/{proj['id']}/analyses"), ("GET", f"/api/v1/projects/{proj['id']}/report")):
        r = oconsole.request(method, path, json={"mode": "full", "snapshot_id": "snap_x"})
        assert r.status_code == 404, (method, path, r.status_code)
    assert upload(oconsole, otok, proj["id"], tgz({"a.py": b"x"})).status_code == 404
    assert oconsole.post("/api/v1/projects", json={"name": "y", "link": proj["id"]}).status_code == 404


def test_snapshot_consent_and_integrity_checks():
    org, uid, console, h, proj = setup_project(consent="changed")
    pid = proj["id"]
    ok = tgz({"app.py": VULN})
    assert upload(console, h, pid, ok, scope="full").status_code == 412          # consent 'changed' never allows a full upload
    assert upload(console, h, pid, ok, sha="0" * 64).status_code == 400          # altered in transit
    r = upload(console, h, pid, ok, head_commit="abc1234", branch="feature/x")
    assert r.status_code == 201, r.text
    snap = snapshots.load(org, r.json()["id"])
    stored = (snapshots.root() / snap["path"]).read_bytes()
    assert b"AKIA" not in stored and stored != ok                               # encrypted at rest
    assert any(a["action"] == "snapshot.uploaded" for a in store.audit_list(org))
    console.put(f"/api/v1/projects/{pid}/consent", json={"mode": "none"})
    assert upload(console, h, pid, ok).status_code == 412


def _sym(tf):
    ti = tarfile.TarInfo("link.py")
    ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
    tf.addfile(ti)


def _hard(tf):
    ti = tarfile.TarInfo("hard.py")
    ti.type, ti.linkname = tarfile.LNKTYPE, "app.py"
    tf.addfile(ti)


def _dev(tf):
    ti = tarfile.TarInfo("dev")
    ti.type = tarfile.CHRTYPE
    tf.addfile(ti)


@pytest.mark.parametrize("files,manifest,extra,needle", [
    ({"../evil.py": b"x"}, None, None, "traversal"),
    ({"/etc/cron.d/x": b"x"}, None, None, "absolute"),
    ({"a/./b.py": b"x"}, None, None, "traversal"),
    ({".git/config": b"[core]\nfsmonitor=x"}, None, None, "git metadata"),
    ({"app.py": b"x"}, None, _sym, "regular files"),
    ({"app.py": b"x"}, None, _hard, "regular files"),
    ({"app.py": b"x"}, None, _dev, "regular files"),
    ({"app.py": b"x"}, {"files": [{"path": "app.py", "size": 1, "sha256": "0" * 64}]}, None, "mismatch"),
    ({"app.py": b"x", "b.py": b"y"}, {"files": [{"path": "app.py", "size": 1, "sha256": hashlib.sha256(b"x").hexdigest()}]}, None, "does not match"),
    ({"big.py": b"a" * (snapshots.MAX_FILE + 1)}, None, None, "larger than"),
])
def test_hostile_archives_are_rejected(files, manifest, extra, needle):
    org, uid, console, h, proj = setup_project()
    r = upload(console, h, proj["id"], tgz(files, manifest, extra))
    assert r.status_code == 422 and needle in r.json()["detail"], r.text
    assert not store.q("SELECT 1 AS x FROM snapshots WHERE org_id=?", (org,))


def test_not_an_archive_and_oversized_bodies():
    org, uid, console, h, proj = setup_project()
    assert upload(console, h, proj["id"], b"not a tarball").status_code == 422
    assert upload(console, h, proj["id"], b"").status_code == 400
    big = console.post(f"/api/v1/projects/{proj['id']}/snapshots", content=b"x",
                       headers={**h, "Content-Length": str(snapshots.MAX_COMPRESSED + 1), "X-Content-SHA256": "0" * 64})
    assert big.status_code == 413


def test_decompression_bomb_ratio(monkeypatch):
    monkeypatch.setattr(snapshots, "RATIO_FLOOR", 1000)
    org, uid, console, h, proj = setup_project()
    r = upload(console, h, proj["id"], tgz({"zeros.py": b"0" * 1_000_000}))
    assert r.status_code == 422 and "ratio" in r.json()["detail"]


def run_analysis(org, aid):
    asyncio.run(analysis_service.run(org, aid))


def test_analysis_indexes_findings_restricts_to_changed_files_and_deletes_the_snapshot(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)  # run it here, as the worker would
    org, uid, console, h, proj = setup_project(consent="full")
    pid = proj["id"]
    snap = upload(console, h, pid, tgz({"app.py": VULN, "other.py": VULN.replace(b"/user", b"/other")}), scope="full",
                  head_commit="abcdef1", branch="feature/x").json()
    a = console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"], "changed_files": ["app.py"]})
    assert a.status_code == 202 and a.json()["status"] == "queued"
    # Single use: the same snapshot cannot be analysed twice.
    assert console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"]}).status_code == 409
    run_analysis(org, a.json()["id"])
    res = console.get(f"/api/v1/analyses/{a.json()['id']}").json()
    assert res["status"] == "completed", res
    fs = res["result"]["findings"]
    assert fs and all(f["file"] == "app.py" for f in fs)                      # restricted to the changed file
    assert all(f["id"].startswith("fnd_") and f["baseline"] == "new" for f in fs)
    assert any(f.get("engine") == "secrets" or "secrets" in f.get("engines", []) for f in fs)
    assert all("AKIAQWERTYUIOPASDFGH" not in json.dumps(f) for f in fs)       # secrets are masked
    assert res["summary"]["new"] == len(fs)
    row = snapshots.load(org, snap["id"])
    assert row["deleted"] and not (snapshots.root() / row["path"]).exists()
    # The index serves them by ID and by prefix; a second analysis reports them as existing, not new.
    fid = fs[0]["id"]
    assert console.get(f"/api/v1/findings/{fid[:12]}").json()["id"] == fid
    lst = console.get("/api/v1/findings", params={"project": pid}).json()
    assert {f["id"] for f in lst["findings"]} == {f["id"] for f in fs}
    snap2 = upload(console, h, pid, tgz({"app.py": VULN}), scope="changed").json()
    a2 = console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap2["id"]}).json()
    run_analysis(org, a2["id"])
    res2 = console.get(f"/api/v1/analyses/{a2['id']}").json()
    assert {f["baseline"] for f in res2["result"]["findings"]} == {"existing"} and res2["result"]["limited_to_uploaded_files"]
    # A partial analysis never marks anything fixed ...
    snap3 = upload(console, h, pid, tgz({"app.py": b"print('clean')\n"}), scope="changed").json()
    run_analysis(org, console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap3["id"]}).json()["id"])
    assert console.get(f"/api/v1/findings/{fid}").json()["status"] == "open"
    # ... a complete analysis of the default branch does.
    snap4 = upload(console, h, pid, tgz({"app.py": b"print('clean')\n"}), scope="full", branch="main").json()
    run_analysis(org, console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap4["id"]}).json()["id"])
    assert console.get(f"/api/v1/findings/{fid}").json()["status"] == "fixed"
    assert console.get("/api/v1/findings", params={"project": pid}).json()["findings"] == []
    acts = {a["action"] for a in store.audit_list(org)}
    assert {"analysis.started", "analysis.completed", "snapshot.deleted"} <= acts


def test_reports_json_and_sarif(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project()
    pid = proj["id"]
    snap = upload(console, h, pid, tgz({"app.py": VULN})).json()
    aid = console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"]}).json()["id"]
    assert console.get(f"/api/v1/projects/{pid}/report", params={"analysis": aid}).status_code == 409   # not finished
    run_analysis(org, aid)
    js = console.get(f"/api/v1/projects/{pid}/report", params={"analysis": aid}).json()
    assert js["summary"]["total"] == len(js["findings"]) > 0
    sarif = console.get(f"/api/v1/projects/{pid}/report", params={"format": "sarif"})
    assert sarif.headers["content-type"].startswith("application/sarif+json")
    doc = sarif.json()
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]


def test_plan_gating_applies_on_read(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project()
    pid = proj["id"]
    snap = upload(console, h, pid, tgz({"app.py": VULN})).json()
    aid = console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"]}).json()["id"]
    run_analysis(org, aid)
    fid = console.get(f"/api/v1/analyses/{aid}").json()["result"]["findings"][0]["id"]
    monkeypatch.setattr(entitlements, "has", lambda o, cap: cap != "web.sast")
    assert console.get(f"/api/v1/analyses/{aid}").json()["result"]["findings"] == []
    assert console.get(f"/api/v1/findings/{fid}").status_code == 402
    assert "code" in console.get("/api/v1/findings").json()["hidden_by_plan"]
    # Starting an analysis needs the plan too (same capability as the console's code scan).
    snap2 = upload(console, h, pid, tgz({"app.py": VULN})).json()
    assert console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap2["id"]}).status_code == 402


def test_scopes_and_org_keys(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    org, uid, console, h, proj = setup_project()
    entitlements.set_subscription(org, "web:enterprise", "active", provider="manual")
    read_only = bearer(login(console, ("read",))["access_token"])
    from tests.test_cli_auth import cli
    fresh = cli()  # no session cookie: only the bearer credential authenticates
    assert fresh.get(f"/api/v1/projects/{proj['id']}", headers=read_only).status_code == 200
    assert upload(fresh, read_only, proj["id"], tgz({"app.py": b"x"})).status_code == 403      # needs the scan scope
    key = console.post("/api/org/api-keys", json={"name": "ci"}).json()["key"]
    kh = bearer(key)
    assert fresh.get(f"/api/v1/projects/{proj['id']}", headers=kh).status_code == 200
    assert upload(fresh, kh, proj["id"], tgz({"app.py": b"x"})).status_code == 201             # CI can scan
    assert fresh.post("/api/v1/projects", json={"name": "z"}, headers=kh).status_code == 403   # ... not create projects
    assert fresh.put(f"/api/v1/projects/{proj['id']}/consent", json={"mode": "full"}, headers=kh).status_code == 403


def test_web_and_dependency_findings_are_indexed_and_backfilled():
    org = make_org()
    rid = store.new_id("repo")
    store.x("""INSERT INTO repositories (id, org_id, provider, full_name, clone_url, default_branch, branch, targets, meta, created, intel)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (rid, org, "github", "acme/api", "https://github.com/acme/api.git", "main", "main", "[]", "{}", time.time(),
             json.dumps({"code_findings": {"commit": "abc", "findings": [{"fingerprint": "fp1", "rule": "r", "title": "SQLi",
                                                                           "severity": "high", "file": "a.py", "line": 3}]}})))
    store.x("INSERT INTO dep_scans (id, org_id, repo_id, status, created, doc) VALUES (?,?,?,?,?,?)",
            ("deps_1", org, rid, "completed", time.time(),
             json.dumps({"findings": [{"fingerprint": "sca|pypi|flask|req.txt", "title": "Vulnerable dependency: flask", "severity": "medium",
                                       "evidence": {"file": "requirements.txt"}, "parameter": "flask@0.1"}]})))
    from app import db
    db.save({"id": "scan_web1", "target": "https://shop.example.com", "status": "completed", "created": time.time(), "org_id": org,
             "findings": [{"fingerprint": "abcd", "check_id": "XSS", "title": "Reflected XSS", "severity": "high",
                           "url": "https://shop.example.com/q", "parameter": "q"}]})
    findings_index.backfill()
    findings_index.backfill()  # idempotent
    rows = store.q("SELECT source, repo_id, asset, title FROM findings WHERE org_id=? ORDER BY source", (org,))
    assert [(r["source"], r["title"]) for r in rows] == [("code", "SQLi"), ("dep", "Vulnerable dependency: flask"), ("web", "Reflected XSS")]
    assert rows[2]["asset"] == "shop.example.com"
    # A completed web scan is indexed as it finishes; the same fingerprint on another host is another finding.
    findings_index.ingest_web_safe(org, {"id": "scan_web2", "target": "https://admin.example.com", "status": "completed",
                                         "findings": [{"fingerprint": "abcd", "title": "Reflected XSS", "severity": "high"}]})
    assert store.q("SELECT COUNT(*) AS n FROM findings WHERE org_id=? AND source='web'", (org,), one=True)["n"] == 2


def test_retention_removes_expired_snapshots():
    org, uid, console, h, proj = setup_project()
    sid = upload(console, h, proj["id"], tgz({"app.py": b"x"})).json()["id"]
    path = snapshots.root() / snapshots.load(org, sid)["path"]
    assert path.exists()
    assert retention.sweep(dry_run=True, now=time.time() + snapshots.RETENTION_S + 10)["expired source snapshots"] >= 1
    retention.sweep(now=time.time() + snapshots.RETENTION_S + 10)
    assert not path.exists() and not snapshots.load(org, sid)


def test_deleting_a_project_removes_its_snapshots_analyses_and_findings(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project()
    pid = proj["id"]
    snap = upload(console, h, pid, tgz({"app.py": VULN})).json()
    run_analysis(org, console.post(f"/api/v1/projects/{pid}/analyses", json={"snapshot_id": snap["id"]}).json()["id"])
    upload(console, h, pid, tgz({"app.py": VULN}))
    assert console.delete(f"/api/repos/{pid}").status_code == 200
    for t in ("snapshots", "code_analyses", "findings"):
        assert not store.q(f"SELECT 1 AS x FROM {t} WHERE org_id=? AND repo_id=?", (org, pid))


def test_server_clone_analysis_updates_the_console_view_and_the_index(tmp_path, monkeypatch):
    """`ref: default` analyses a connected repository's branch on the worker, exactly as the console's Analyze does."""
    import subprocess
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    monkeypatch.setattr(config, "ALLOW_LOCAL_REPOS", True)
    monkeypatch.setattr(config, "LOCAL_REPO_ROOT", str(tmp_path))
    src = tmp_path / "shop"
    src.mkdir()
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@lab.test", "-c", "commit.gpgsign=false"]
    subprocess.run(g + ["init", "-q", "-b", "main"], cwd=src, check=True)
    (src / "app.py").write_bytes(VULN)
    subprocess.run(g + ["add", "."], cwd=src, check=True)
    subprocess.run(g + ["commit", "-q", "-m", "x"], cwd=src, check=True)
    org = make_org()
    uid, console = member(org, "admin")
    repo = console.post("/api/repos", json={"provider": "local", "path": str(src)})
    assert repo.status_code == 201, repo.text
    rid = repo.json()["id"]
    a = console.post(f"/api/v1/projects/{rid}/analyses", json={"ref": "default"})
    assert a.status_code == 202, a.text
    assert console.post(f"/api/v1/projects/{rid}/analyses", json={"ref": "default"}).status_code == 409  # one at a time
    run_analysis(org, a.json()["id"])
    res = console.get(f"/api/v1/analyses/{a.json()['id']}").json()
    assert res["status"] == "completed" and res["branch"] == "main" and res["result"]["findings"], res
    intel = console.get(f"/api/repos/{rid}/code-findings").json()
    assert intel["analyzed"] and {f["fingerprint"] for f in intel["findings"]} >= {f["fingerprint"] for f in res["result"]["findings"]}
    indexed = console.get("/api/v1/findings", params={"project": rid}).json()["findings"]
    assert indexed
    # Each console row carries its indexed finding, so the console can open its assessment and AI reasoning.
    linked = [f for f in intel["findings"] if f.get("finding_id")]
    assert linked and {f["finding_id"] for f in linked} <= {f["id"] for f in indexed}
    assert all(f["tier"] for f in linked) and any(f["exploitability"] for f in linked)
    assert console.get(f"/api/v1/findings/{linked[0]['finding_id']}/assessment").status_code in (200, 404)
    # The console's own Analyze button indexes through the same service.
    store.x("DELETE FROM findings WHERE org_id=?", (org,))
    assert console.post(f"/api/repos/{rid}/analyze").status_code == 200
    assert console.get("/api/v1/findings", params={"project": rid}).json()["findings"]


def test_single_process_dispatch_runs_the_analysis_on_the_event_loop():
    """No monkeypatching: the route records the analysis in a thread and starts it on the server's own event loop
    (CATAPHRACT_ROLE=all). Regression: a synchronous route called background.spawn with no running loop (500)."""
    import httpx
    from app import security
    from app.main import app
    org, uid, console, h, proj = setup_project()
    snap = upload(console, h, proj["id"], tgz({"app.py": VULN})).json()

    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test", headers={**h, security.CSRF_HEADER: "1"}) as c:
            r = await c.post(f"/api/v1/projects/{proj['id']}/analyses", json={"snapshot_id": snap["id"]})
            assert r.status_code == 202, r.text
            aid = r.json()["id"]
            for _ in range(600):
                a = (await c.get(f"/api/v1/analyses/{aid}")).json()
                if a["status"] in ("completed", "failed"):
                    return a
                await asyncio.sleep(0.1)
            raise AssertionError("analysis never finished")
    a = asyncio.run(go())
    assert a["status"] == "completed" and a["result"]["findings"], a


def test_interrupted_and_lost_analyses_fail_and_delete_their_snapshots(monkeypatch):
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: None)
    org, uid, console, h, proj = setup_project()
    started = []
    for _ in range(2):
        snap = upload(console, h, proj["id"], tgz({"app.py": VULN})).json()
        started.append((console.post(f"/api/v1/projects/{proj['id']}/analyses", json={"snapshot_id": snap["id"]}).json()["id"], snap["id"]))
    analysis_service.mark_lost(started[0][0])           # the task queue gave up (distributed)
    analysis_service.recover()                           # the single process restarted
    for aid, sid in started:
        a = console.get(f"/api/v1/analyses/{aid}").json()
        assert a["status"] == "failed" and a["error"] in ("worker lost", "interrupted (server restarted)")
        row = snapshots.load(org, sid)
        assert row["deleted"] and not (snapshots.root() / row["path"]).exists()
