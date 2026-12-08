"""Phase 4D: investigation and hybrid remediation for code findings. Tiers are decided server-side; approvals, apply
grants and publication follow them, and no flag, scope or credential lowers a tier."""
import asyncio
import hashlib
import json
import threading

import pytest

from app import store
from app.remediation import autonomy, orchestrator, playbooks
from app.services import analysis_service
from tests.test_cli_auth import bearer, cli, login, make_org, member
from tests.test_cli_projects import tgz, upload

SQLI = b'''from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''
SECRET = b'GITHUB = "ghp_' + b"e" * 36 + b'"\n'
REQS = b"flask==2.0.1\nrequests==2.19.0\n"


def run_inline(coro):
    """The worker's job, finished before the request returns (a thread with its own loop)."""
    t = threading.Thread(target=lambda: asyncio.run(coro))
    t.start()
    t.join()


@pytest.fixture()
def lab(monkeypatch):
    # Same behaviour on every machine: CI runners have Docker, developer machines often do not. The sandboxed path has
    # its own test (test_sandbox_build_artifacts_never_enter_the_patch).
    from app.remediation import testing
    monkeypatch.setattr(testing, "sandbox_mode", lambda: "disabled")
    monkeypatch.setattr(analysis_service, "dispatch", lambda org, aid: run_inline(analysis_service.run(org, aid)))
    monkeypatch.setattr(orchestrator.background, "spawn", run_inline)
    org = make_org()
    uid, console = member(org, "owner")
    tok = login(console, ("read", "scan", "remediate", "approve"))
    h = bearer(tok["access_token"])
    c = cli()
    proj = console.post("/api/v1/projects", json={"name": "shop", "remote": "https://github.com/acme/shop.git", "consent": "full"}).json()["project"]
    return {"org": org, "console": console, "cli": c, "h": h, "pid": proj["id"]}


def analyse(lab, files):
    snap = upload(lab["cli"], lab["h"], lab["pid"], tgz(files), scope="full", head_commit="abc1234", branch="main").json()
    a = lab["cli"].post(f"/api/v1/projects/{lab['pid']}/analyses", json={"snapshot_id": snap["id"]}, headers=lab["h"]).json()
    res = lab["cli"].get(f"/api/v1/analyses/{a['id']}", headers=lab["h"]).json()
    assert res["status"] == "completed", res
    return res["result"]["findings"]


def start(lab, fid, files, mode="remediations"):
    snap = upload(lab["cli"], lab["h"], lab["pid"], tgz(files), scope="full", head_commit="abc1234", branch="main").json()
    r = lab["cli"].post(f"/api/v1/findings/{fid}/{mode}", json={"snapshot_id": snap["id"]}, headers=lab["h"])
    assert r.status_code == 202, r.text
    job = lab["cli"].get(f"/api/v1/remediations/{r.json()['id']}", headers=lab["h"]).json()
    return job, snap


# ------------------------------------------------------------------ classifier
def test_tiers_are_monotonic_and_decided_by_rules():
    secret = autonomy.pre_patch({"engines": ["secrets"], "check_id": "SECRET-GITHUB-TOKEN"}, {"classification": "secret"})
    assert secret["tier"] == "high"
    authz = autonomy.pre_patch({"engines": ["rules"], "vclass": "jwt"}, {"classification": "static_potential", "vclass": "jwt"})
    assert authz["tier"] == "high"
    sqli = autonomy.pre_patch({"engines": ["taint"]}, {"classification": "confirmed_source", "vclass": "sqli"})
    assert sqli["tier"] == "low"
    dep_major = autonomy.pre_patch({"engines": ["sca"]}, {"classification": "dependency", "same_major": False})
    assert dep_major["tier"] == "medium"
    prot = autonomy.pre_patch({"engines": ["taint"], "file": "app/admin/views.py"},
                              {"classification": "confirmed_source", "vclass": "sqli", "primary": {"file": "app/admin/views.py"}},
                              ["app/admin/**"])
    assert prot["tier"] == "high"
    # post-patch can only raise: a low pre-patch tier with an unsandboxed run becomes medium, never lower
    job = {"patch": {"strategy": "playbook", "diff": "--- a/x.py\n+++ b/x.py\n-a\n+b\n"}, "tests": {"post": {"ran": True, "ok": True, "mode": "unsandboxed"}}}
    assert autonomy.post_patch(sqli, job)["tier"] == "medium"
    job["tests"]["post"]["mode"] = "docker"  # containers on the worker: not the isolated runner (P7)
    assert autonomy.post_patch(sqli, job)["tier"] == "medium"
    job["tests"]["post"]["mode"] = "runner"
    assert autonomy.post_patch(sqli, job)["tier"] == "low"
    job["patch"]["diff"] = "--- a/auth/login.py\n+++ b/auth/login.py\n-a\n+b\n"
    assert autonomy.post_patch(sqli, job)["tier"] == "high"
    assert [autonomy.decide(m, t) for m, t in (("autonomous", "low"), ("autonomous", "medium"), ("assisted", "low"),
                                                ("autonomous", "high"), ("suggestion", "low"))] == \
        ["auto", "approval", "approval", "recommend", "recommend"]


def test_requirement_bump_playbook_only_touches_exact_pins():
    text = "Flask==2.0.1  # web\nrequests[socks]==2.19.0\nurllib3>=1.0\n"
    assert playbooks.bump_requirement(text, "requests", "2.19.0", "2.31.0") == "Flask==2.0.1  # web\nrequests[socks]==2.31.0\nurllib3>=1.0\n"
    assert playbooks.bump_requirement(text, "urllib3", "1.0", "2.0") is None


# ------------------------------------------------------------------ the full flow
def test_sqli_fix_needs_approval_then_an_apply_grant(lab):
    findings = analyse(lab, {"app.py": SQLI})
    sqli = next(f for f in findings if "taint" in f["engines"])
    job, snap = start(lab, sqli["id"], {"app.py": SQLI})
    assert job["status"] == "ready", (job.get("error"), job.get("outcome"))
    assert job["tier"]["tier"] == "medium"  # no isolated sandbox here, so nothing is low
    assert any("sandbox" in r for r in job["tier"]["reasons"]) and job["decision"] == "approval"
    assert job["patch"]["strategy"] == "playbook" and job["patch"]["files"] == ["app.py"]
    assert job["analysis"]["classification"] == "confirmed_source" and job["base_commit"] == "abc1234"
    assert store.q("SELECT deleted FROM snapshots WHERE id=?", (snap["id"],), one=True)["deleted"]  # upload removed after the job
    c, h, jid = lab["cli"], lab["h"], job["id"]
    diff = c.get(f"/api/v1/remediations/{jid}/patch", headers=h).text
    assert "execute(" in diff and "?" in diff  # parameterised
    assert c.post(f"/api/v1/remediations/{jid}/apply-grant", headers=h).status_code == 409  # not approved yet
    assert c.post(f"/api/v1/remediations/{jid}/approve", json={"base_commit": "fff9999"}, headers=h).status_code == 409  # other commit
    r = c.post(f"/api/v1/remediations/{jid}/approve", json={"base_commit": "abc1234"}, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "approved", r.text
    g = c.post(f"/api/v1/remediations/{jid}/apply-grant", headers=h).json()
    assert g["diff"] == diff and g["sha256"] == hashlib.sha256(diff.encode()).hexdigest() and g["base_commit"] == "abc1234"
    assert c.post(f"/api/v1/remediations/{jid}/applied", json={"grant_id": g["grant_id"], "result": "applied", "head_commit": "abc1234"},
                  headers=h).json()["result"] == "applied"
    acts = [a["action"] for a in store.audit_list(lab["org"])]
    assert {"remediation.start", "remediation.approved", "remediation.apply_granted", "remediation.applied_locally"} <= set(acts)
    row = store.q("SELECT tier, tier_reasons FROM findings WHERE id=?", (sqli["id"],), one=True)
    assert row["tier"] == "medium" and json.loads(row["tier_reasons"])


def test_secrets_are_recommendation_only_everywhere(lab):
    findings = analyse(lab, {"keys.py": SECRET})
    sec = next(f for f in findings if "secrets" in f["engines"])
    job, _ = start(lab, sec["id"], {"keys.py": SECRET})
    assert job["status"] == "recommendation_only" and job["tier"]["tier"] == "high"
    assert "rotat" in (job["recommendation"] or "").lower() and job["patch"] is None
    assert "e" * 36 not in json.dumps(job)
    c, h, jid = lab["cli"], lab["h"], job["id"]
    assert c.get(f"/api/v1/remediations/{jid}/patch", headers=h).status_code == 404
    assert c.post(f"/api/v1/remediations/{jid}/apply-grant", headers=h).status_code == 409
    assert c.post(f"/api/v1/remediations/{jid}/approve", json={}, headers=h).status_code == 403
    assert lab["console"].post(f"/api/remediation/jobs/{jid}/approve", json={}).status_code == 403  # nor from the console


def test_investigation_stops_before_any_patch(lab):
    findings = analyse(lab, {"app.py": SQLI})
    sqli = next(f for f in findings if "taint" in f["engines"])
    job, _ = start(lab, sqli["id"], {"app.py": SQLI}, mode="investigations")
    assert job["status"] == "investigated" and job["mode"] == "investigate" and job["patch"] is None
    assert job["analysis"]["steps"] and job["analysis"]["route"]["path"] == "/user"
    assert lab["cli"].get(f"/api/v1/investigations/{job['id']}", headers=lab["h"]).json()["id"] == job["id"]


def test_dependency_bump_is_a_playbook_fix(lab):
    from app import findings_index
    findings_index.ingest_deps(lab["org"], lab["pid"], [{
        "fingerprint": "sca|PyPI|requests|requirements.txt", "check_id": "SCA-VULN-DEP", "title": "Vulnerable dependency: requests 2.19.0",
        "severity": "high", "confidence": "firm", "url": "requirements.txt", "parameter": "requests@2.19.0",
        "remediation": "Upgrade requests to 2.31.0 or later.",
        "evidence": {"file": "requirements.txt", "line": 2, "fixed_version": "2.31.0", "advisories": [{"id": "GHSA-x"}]}}], "deps_1", "dep_scan")
    fid = store.q("SELECT id FROM findings WHERE org_id=? AND source='dep'", (lab["org"],), one=True)["id"]
    job, _ = start(lab, fid, {"requirements.txt": REQS, "app.py": b"import requests\n"})
    assert job["status"] == "ready", (job.get("error"), job.get("outcome"))
    assert job["analysis"]["classification"] == "dependency" and job["patch"]["strategy"] == "playbook"
    # low before patching (same-major bump); medium after, because no isolated sandbox ran the tests
    assert job["tier"]["pre_patch"]["tier"] == "low" and job["tier"]["tier"] == "medium"
    diff = lab["cli"].get(f"/api/v1/remediations/{job['id']}/patch", headers=lab["h"]).text
    assert "-requests==2.19.0" in diff and "+requests==2.31.0" in diff


def test_policy_refusals(lab):
    c, h = lab["cli"], lab["h"]
    sqli = next(f for f in analyse(lab, {"app.py": SQLI}) if "taint" in f["engines"])
    # A CLI project has no clone: a fix needs an uploaded full snapshot.
    assert c.post(f"/api/v1/findings/{sqli['id']}/remediations", json={}, headers=h).status_code == 412
    changed = upload(c, h, lab["pid"], tgz({"app.py": SQLI}), scope="changed").json()
    assert c.post(f"/api/v1/findings/{sqli['id']}/remediations", json={"snapshot_id": changed["id"]}, headers=h).status_code == 400
    # Org setting: approvals only in the console.
    job, _ = start(lab, sqli["id"], {"app.py": SQLI})
    s = store.org_settings(lab["org"])
    store.set_org_settings(lab["org"], {**s, "cli_approvals": "console_only"})
    assert c.post(f"/api/v1/remediations/{job['id']}/approve", json={}, headers=h).status_code == 403
    store.set_org_settings(lab["org"], s)
    # A device without the approve scope, and org keys, cannot approve.
    no_approve = bearer(login(lab["console"], ("read", "scan", "remediate"))["access_token"])
    assert c.post(f"/api/v1/remediations/{job['id']}/approve", json={}, headers=no_approve).status_code == 403
    # Other organizations see nothing.
    other = make_org("Other")
    _, oc = member(other, "owner")
    oh = bearer(login(oc, ("read", "scan", "remediate", "approve"))["access_token"])
    for method, path in (("GET", f"/api/v1/remediations/{job['id']}"), ("GET", f"/api/v1/remediations/{job['id']}/patch"),
                         ("POST", f"/api/v1/remediations/{job['id']}/approve"), ("POST", f"/api/v1/remediations/{job['id']}/apply-grant"),
                         ("POST", f"/api/v1/findings/{sqli['id']}/remediations")):
        assert c.request(method, path, json={}, headers=oh).status_code == 404, path


def test_autonomous_mode_no_longer_publishes_medium_fixes(monkeypatch):
    """P6: autonomous mode used to open a pull request for any verified fix; now only for an `auto` decision."""
    jm = orchestrator.JobManager()
    published = []
    monkeypatch.setattr(jm, "publish", lambda doc, draft=True: published.append(doc["id"]))
    monkeypatch.setattr(orchestrator.providers, "load_repo", lambda o, r: {"meta": {"policy": {"mode": "autonomous", "delivery": "pull_request"}}})
    monkeypatch.setattr("app.entitlements.has", lambda o, c: True)
    doc = {"id": "job_x", "org_id": "o", "repo_id": "r", "events": [], "tests": {"fix_verified": True}, "decision": "approval",
           "tier": {"tier": "medium"}, "status": "ready"}
    monkeypatch.setattr(jm, "_save", lambda d: None)
    jm._maybe_autopublish(doc)
    assert published == []
    doc["decision"] = "auto"
    jm._maybe_autopublish(doc)
    assert published == ["job_x"]


def test_meta_says_whether_low_tier_is_possible():
    meta = cli().get("/api/v1/meta").json()
    assert meta["features"]["remediation"] is True and meta["features"]["sandbox"] in (True, False)


def test_sandbox_build_artifacts_never_enter_the_patch(lab, monkeypatch):
    """Regression (CI on GitHub, where Docker exists): Python inside the sandbox wrote __pycache__ into the job's copy,
    the diff picked the .pyc files up, and the review rejected the fix as changing unrelated (binary) files."""
    from app.remediation import testing

    def fake_run(root, framework, select=None):  # what a real containerised pytest run leaves behind
        for rel in ("__pycache__/app.cpython-312.pyc", "tests/__pycache__/conftest.cpython-312.pyc", ".pytest_cache/v/cache/nodeids"):
            p = root.joinpath(*rel.split("/"))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"\x00\x01binary")
        vulnerable = 'f"SELECT' in (root / "app.py").read_text()  # the generated test fails before the fix, passes after
        return {"ran": True, "ok": not vulnerable, "mode": "docker", "summary": "1 failed" if vulnerable else "1 passed",
                "cases": {"tests/t.py::test_x": "failed" if vulnerable else "passed"}}
    monkeypatch.setattr(testing, "run_tests", fake_run)
    sqli = next(f for f in analyse(lab, {"app.py": SQLI}) if "taint" in f["engines"])
    job, _ = start(lab, sqli["id"], {"app.py": SQLI})
    assert job["status"] == "ready", (job.get("outcome"), job.get("review"), job["patch"])
    assert job["patch"]["files"] == ["app.py"]
    diff = lab["cli"].get(f"/api/v1/remediations/{job['id']}/patch", headers=lab["h"]).text
    assert "__pycache__" not in diff and ".pytest_cache" not in diff and "Binary" not in diff


def test_files_a_test_run_creates_stay_out_and_an_unproven_fix_is_not_reverted(lab, monkeypatch):
    """Found in the live check: the app's tests created app.db (sqlite3.connect), which entered the diff and made the
    review reject the fix; and the generated test failed before AND after (no table set up), which rolled the fix
    back although the re-trace showed the injection gone. Now: test output is removed, and the fix is ready but
    unproven, so it needs a person's approval."""
    from app.remediation import testing

    def fake_run(root, framework, select=None):
        (root / "app.db").write_bytes(b"SQLite format 3\x00")
        (root / "reports").mkdir(exist_ok=True)
        (root / "reports" / "junit.txt").write_text("x")
        return {"ran": True, "ok": False, "mode": "docker", "summary": "1 failed", "cases": {"tests/t.py::test_x": "failed"}}
    monkeypatch.setattr(testing, "run_tests", fake_run)
    sqli = next(f for f in analyse(lab, {"app.py": SQLI}) if "taint" in f["engines"])
    job, _ = start(lab, sqli["id"], {"app.py": SQLI})
    assert job["status"] == "ready", (job.get("outcome"), job.get("review"))
    assert job["patch"]["files"] == ["app.py"] and job["tier"]["tier"] == "medium"
    assert job["tests"]["fix_verified"] is False
    assert any("did not prove the fix" in r for r in job["tier"]["reasons"])
    diff = lab["cli"].get(f"/api/v1/remediations/{job['id']}/patch", headers=lab["h"]).text
    assert "b/app.db" not in diff and "b/reports/" not in diff  # (app.db is named in the code itself)
    doc = store.get_job(lab["org"], job["id"])
    assert any("the fix is unproven" in n for n in doc["regression"]["notes"]) and not doc["regression"]["issues"]


from tests.test_sandbox_runner import runner  # noqa: E402,F401  (fixture re-exported)


def test_a_runner_proven_fix_is_low_risk(lab, runner, monkeypatch):
    """Phase 4E: with the sandbox runner configured, the regression test fails before the fix and passes after (judged
    from the files the runner actually received), so the playbook fix is low risk; without the runner it never is."""
    from app.remediation import testing
    monkeypatch.setattr(testing, "sandbox_mode", lambda: "runner")
    sqli = next(f for f in analyse(lab, {"app.py": SQLI}) if "taint" in f["engines"])
    job, _ = start(lab, sqli["id"], {"app.py": SQLI})
    assert job["status"] == "ready" and job["tests"]["post"]["mode"] == "runner"
    assert job["tests"]["fix_verified"] is True and job["tier"]["tier"] == "low", job["tier"]
    assert job["decision"] == "approval"  # low, but the repository policy is assisted: still a person's call
