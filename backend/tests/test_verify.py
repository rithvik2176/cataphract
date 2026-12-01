"""Fix verification: verdict logic, history, monitor closure, and plan gating of retests."""
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import db, store, verify  # noqa: E402

ORIG = {"id": "f1", "fingerprint": "fp_sqli", "owasp": "A05", "check_id": "A05-SQLI", "status": "confirmed"}


def retest(status="completed", mod_status="completed", again=False):
    return {"status": status, "modules": [{"id": "A05", "status": mod_status}],
            "findings": [{"id": "r1", "fingerprint": "fp_sqli", "status": "confirmed", "evidence": {"payload": "'"}}] if again else []}


def test_verdicts():
    assert verify.judge(ORIG, retest())["result"] == "fixed"
    v = verify.judge(ORIG, retest(again=True))
    assert v["result"] == "still_reproducible" and v["retest_finding"] == "r1"
    assert verify.judge(ORIG, retest(mod_status="partial"))["result"] == "inconclusive"     # budget ran out: never "fixed"
    assert verify.judge(ORIG, retest(status="failed"))["result"] == "inconclusive"
    assert verify.judge(ORIG, {"status": "timeout"})["result"] == "inconclusive"


def test_fixed_closes_monitor_state_and_keeps_history():
    store.init()
    org = store.new_id("org")
    mon = store.new_id("mon")
    store.x("""INSERT INTO finding_state (org_id, monitor_id, fingerprint, status, first_seen, last_seen) VALUES (?,?,?,?,?,?)""",
            (org, mon, "fp_sqli", "open", time.time(), time.time()))
    vid = store.new_id("ver")
    store.x("""INSERT INTO finding_verifications (id, org_id, scan_id, finding_id, fingerprint, retest_scan_id, status, created, created_by)
               VALUES (?,?,?,?,?,?,?,?,?)""", (vid, org, "scan_o", "f1", "fp_sqli", "scan_r", "running", time.time(), "u"))
    verify.finish(org, vid, verify.judge(ORIG, retest()))
    assert store.q("SELECT status, fixed_at FROM finding_state WHERE monitor_id=?", (mon,), one=True)["status"] == "fixed"
    h = verify.history(org, "fp_sqli")
    assert h[0]["result"] == "fixed" and h[0]["detail"]["result"] == "fixed"
    assert verify.history("org_other", "fp_sqli") == []                                     # tenant-scoped
    assert "finding.retest_fixed" in [a["action"] for a in store.audit_list(org)]


def test_retest_config_narrows_to_the_finding_module_and_refuses_other_kinds():
    doc = {"kind": "web", "config": {"max_pages": 20, "modules": ["A01", "A05"], "custom_headers": {"Cookie": "[redacted]"}}}
    cfg = verify.retest_config(doc, ORIG)
    assert cfg.modules == ["A05"] and cfg.custom_headers == {} and cfg.max_pages == 20
    for kind in ("api", "llm"):
        with pytest.raises(HTTPException):
            verify.retest_config({"kind": kind, "config": {}}, ORIG)
    with pytest.raises(HTTPException):
        verify.retest_config(doc, {**ORIG, "owasp": "A02", "check_id": "NUCLEI-x"} | {"owasp": "NUCLEI"})


def test_plan_without_active_scanning_cannot_retest_an_active_check(monkeypatch):
    from app import catalog, config
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    # Free includes active scanning by default; take it away to prove the retest is gated by the plan's depth.
    doc = catalog.validate(catalog.current())
    doc["divisions"]["web"]["free"]["capabilities"] = [c for c in doc["divisions"]["web"]["free"]["capabilities"]
                                                       if c != "web.active_scan"]
    catalog.save(doc, "usr_verify_test", "test")
    try:
        org = store.new_id("org")
        store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "V", time.time(), "{}"))
        sid = store.new_id("scn")
        db.save({"id": sid, "target": "https://shop.example.test/", "status": "completed", "created": time.time(), "org_id": org,
                 "kind": "web", "config": {"modules": ["A05"]}, "summary": {}, "findings": [ORIG]})
        with pytest.raises(HTTPException) as e:
            verify.start(org, "u", sid, "f1", {})
        assert e.value.status_code == 402
    finally:
        store.x("DELETE FROM catalog WHERE saved_by='usr_verify_test'")
        catalog.invalidate()
