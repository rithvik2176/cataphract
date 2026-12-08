"""Phase 4E: independent verification of code and dependency fixes (P9). A verdict comes from re-analysing the code as it
is now; `fixed` closes the finding in the index, and the regression test runs only on the sandbox runner."""
import json
import time

import pytest

from app import store
from app.services import verification_service
from tests.test_cli_auth import bearer, login, make_org, member
from tests.test_cli_projects import tgz, upload
from tests.test_cli_remediation import REQS, SQLI, analyse, lab, run_inline  # noqa: F401  (fixture re-exported)
from tests.test_sandbox_runner import runner  # noqa: F401  (fixture re-exported)

FIXED = SQLI.replace(b'''db.execute(f"SELECT * FROM users WHERE name = '{name}'")''', b'''db.execute("SELECT * FROM users WHERE name = ?", (name,))''')


@pytest.fixture()
def v(lab, monkeypatch):
    monkeypatch.setattr(verification_service, "dispatch", lambda org, vid: run_inline(verification_service.run(org, vid)))
    return lab


def verify(lab, fid, files, scope="full"):
    snap = upload(lab["cli"], lab["h"], lab["pid"], tgz(files), scope=scope, head_commit="abc1234", branch="main").json()
    r = lab["cli"].post(f"/api/v1/findings/{fid}/verifications", json={"snapshot_id": snap["id"]}, headers=lab["h"])
    assert r.status_code == 202, r.text
    out = lab["cli"].get(f"/api/v1/verifications/{r.json()['id']}", headers=lab["h"]).json()
    assert out["status"] == "completed", out
    return out, snap


def sqli_id(lab):
    return next(f for f in analyse(lab, {"app.py": SQLI}) if "taint" in f["engines"])["id"]


def test_a_fixed_finding_is_closed_and_a_vulnerable_one_is_not(v):
    fid = sqli_id(v)
    out, _ = verify(v, fid, {"app.py": SQLI})
    assert out["result"] == "still_reproducible" and "app.py:11" in out["detail"]["detail"]
    assert store.q("SELECT status FROM findings WHERE id=?", (fid,), one=True)["status"] == "open"
    out, snap = verify(v, fid, {"app.py": FIXED})
    assert out["result"] == "fixed" and out["source"] == "code"
    row = store.q("SELECT status, fixed_at FROM findings WHERE id=?", (fid,), one=True)
    assert row["status"] == "fixed" and row["fixed_at"]
    assert store.q("SELECT deleted FROM snapshots WHERE id=?", (snap["id"],), one=True)["deleted"]  # the upload is gone
    acts = {a["action"] for a in store.audit_list(v["org"])}
    assert {"verification.started", "verification.completed"} <= acts


def test_partial_uploads_never_claim_a_taint_fix(v):
    fid = sqli_id(v)
    # consent 'full' allows a 'changed' upload of one file: a taint path can span files, so that cannot prove a fix
    out, _ = verify(v, fid, {"app.py": FIXED}, scope="changed")
    assert out["result"] == "inconclusive" and "whole project" in out["detail"]["detail"]
    out, _ = verify(v, fid, {"other.py": b"x = 1\n"}, scope="changed")
    assert out["result"] == "inconclusive" and "not uploaded" in out["detail"]["detail"]
    out, _ = verify(v, fid, {"other.py": b"x = 1\n"}, scope="full")  # the whole project, without the file
    assert out["result"] == "fixed" and "no longer in the project" in out["detail"]["detail"]


def test_dependency_verification_compares_with_the_fixed_version(v):
    from app import findings_index
    findings_index.ingest_deps(v["org"], v["pid"], [{
        "fingerprint": "sca|PyPI|requests|requirements.txt", "check_id": "SCA-VULN-DEP", "title": "Vulnerable dependency: requests 2.19.0",
        "severity": "high", "url": "requirements.txt", "parameter": "requests@2.19.0",
        "evidence": {"file": "requirements.txt", "line": 2, "fixed_version": "2.31.0"}}], "deps_1", "dep_scan")
    fid = store.q("SELECT id FROM findings WHERE org_id=? AND source='dep'", (v["org"],), one=True)["id"]
    out, _ = verify(v, fid, {"requirements.txt": REQS})
    assert out["result"] == "still_reproducible" and "2.19.0" in out["detail"]["detail"]
    out, _ = verify(v, fid, {"requirements.txt": REQS.replace(b"2.19.0", b"2.32.3")})
    assert out["result"] == "fixed" and "2.32.3" in out["detail"]["detail"]


def test_the_fixes_regression_test_runs_only_on_the_runner(v, runner, monkeypatch):
    """With the runner configured and the whole project uploaded, the job's generated regression test decides too: a
    failing test means still reproducible even when static re-analysis is clean."""
    from app.remediation import testing
    fid = sqli_id(v)
    store.save_job({"id": "job_reg", "org_id": v["org"], "repo_id": v["pid"], "status": "approved", "created": time.time(),
                    "finding": {"index_id": fid}, "tests": {"generated": {"path": "tests/test_reg.py"}}})
    tc, seen = runner
    monkeypatch.setattr(testing, "sandbox_mode", lambda: "runner")
    # The fake runner fails a test whenever app.py still formats SQL; here the file is clean, so it passes.
    out, _ = verify(v, fid, {"app.py": FIXED, "tests/test_reg.py": b"def test_x(): pass\n"})
    assert out["result"] == "fixed" and out["detail"]["regression_test"]["mode"] == "runner" and seen["select"] == ["tests/test_reg.py"]
    monkeypatch.setattr(testing, "execute_in_containers", lambda root, fw, select=None, runtime="", mode="docker":
                        {"ran": True, "ok": False, "mode": mode, "cases": {"tests/test_reg.py::test_x": "failed"}, "summary": "1 failed"})
    store.x("UPDATE findings SET status='open', fixed_at=NULL WHERE id=?", (fid,))
    out, _ = verify(v, fid, {"app.py": FIXED, "tests/test_reg.py": b"def test_x(): assert 0\n"})
    assert out["result"] == "still_reproducible" and "regression test fails" in out["detail"]["detail"]


def test_tenancy_keys_and_the_cli_project_rule(v):
    fid = sqli_id(v)
    c = v["cli"]
    assert c.post(f"/api/v1/findings/{fid}/verifications", json={}, headers=v["h"]).status_code == 412  # no clone, no upload
    other = make_org("Other")
    _, oc = member(other, "owner")
    oh = bearer(login(oc, ("read", "scan", "remediate"))["access_token"])
    assert c.post(f"/api/v1/findings/{fid}/verifications", json={}, headers=oh).status_code == 404
    out, _ = verify(v, fid, {"app.py": FIXED})
    assert c.get(f"/api/v1/verifications/{out['id']}", headers=oh).status_code == 404
    read_only = bearer(login(v["console"], ("read",))["access_token"])
    assert c.post(f"/api/v1/findings/{fid}/verifications", json={}, headers=read_only).status_code == 403
    assert c.get(f"/api/v1/verifications/{out['id']}", headers=read_only).json()["result"] == "fixed"


def test_interrupted_verifications_decide_nothing(v):
    fid = sqli_id(v)
    snap = upload(v["cli"], v["h"], v["pid"], tgz({"app.py": FIXED}), scope="full").json()
    from app.services import verification_service as vs
    p = type("P", (), {"auth_method": "cli", "org_id": v["org"], "user_id": "u", "device_id": "d"})()
    from app.services import findings_service
    out = vs.start(p, findings_service.get(v["org"], fid), snap["id"])
    vs.recover()
    after = vs.get(v["org"], out["id"])
    assert after["result"] == "inconclusive" and "restart" in json.dumps(after["detail"])
    assert store.q("SELECT status FROM findings WHERE id=?", (fid,), one=True)["status"] == "open"
    assert store.q("SELECT deleted FROM snapshots WHERE id=?", (snap["id"],), one=True)["deleted"]
