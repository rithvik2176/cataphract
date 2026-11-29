"""Agent runtime (traces, retries, budgets, approvals, cancellation), business-logic agent and the analyst."""
import asyncio
import json
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import store  # noqa: E402
from app.agents import logic, runtime, workflow  # noqa: E402
from app.net import Resp  # noqa: E402


def new_run(options=None):
    store.init()
    org, rid = store.new_id("org"), store.new_id("run")
    store.x("INSERT INTO agent_runs (id, org_id, target, status, created, options) VALUES (?,?,?,?,?,?)",
            (rid, org, "http://shop.test/", "queued", time.time(), json.dumps(options or {})))
    return runtime.Run(store.q("SELECT * FROM agent_runs WHERE id=?", (rid,), one=True))


def test_tool_trace_retry_and_timeout():
    run = new_run()
    calls = []

    async def flaky():
        calls.append(1)
        if len(calls) < 2:
            raise RuntimeError("transient")
        return {"_summary": {"pages": 3}}

    async def slow():
        await asyncio.sleep(5)

    assert asyncio.run(run.tool("mapping", "crawler", "x", flaky, retries=1))["_summary"] == {"pages": 3}
    assert asyncio.run(run.tool("recon", "probe", "y", slow, retries=0, timeout_s=0.2)) is None
    steps = runtime.load(run.org_id, run.id)["steps"]
    assert [(s["agent"], s["status"], s["attempts"]) for s in steps] == [("mapping", "completed", 2), ("recon", "failed", 1)]
    assert steps[0]["output"] == {"pages": 3} and "timed out" in steps[1]["output"]["error"]


def test_cancellation_and_time_budget():
    run = new_run({"max_minutes": 5})
    assert workflow.request_cancel(run.org_id, run.id)
    with pytest.raises(runtime.Cancelled):
        run.check()
    run2 = new_run()
    run2.deadline = time.time() - 1
    with pytest.raises(runtime.BudgetSpent):
        run2.check()


def test_approval_checkpoint_waits_for_admin_decision():
    run = new_run()
    aid = run.request_approval("write_tests", "submit forms")

    async def scenario():
        async def approve_later():
            await asyncio.sleep(0.3)
            assert runtime.decide(run.org_id, aid, "usr_admin", True)
        asyncio.get_running_loop().create_task(approve_later())
        return await run.wait_approval(aid, timeout_s=10)
    assert asyncio.run(scenario()) is True
    assert not runtime.decide(run.org_id, aid, "usr_admin", False)            # cannot be decided twice
    aid2 = run.request_approval("high_impact_validation", "token forgery")
    assert asyncio.run(run.wait_approval(aid2, timeout_s=0.5)) is False         # nobody approved: the step is skipped
    assert store.q("SELECT status FROM agent_approvals WHERE id=?", (aid2,), one=True)["status"] == "expired"
    assert not runtime.decide("org_other", aid, "x", True)                     # tenant-scoped


# ------------------------------------------------------------------ business logic
def shop(vulnerable: bool):
    app = FastAPI()
    state = {"paid": False}

    @app.post("/cart/pay")
    def pay():
        state["paid"] = True
        return {"ok": True}

    @app.post("/cart/confirm")
    async def confirm(request: Request):
        b = await request.json()
        if not vulnerable and not state["paid"]:
            return JSONResponse({"error": "payment required"}, 402)
        if not vulnerable and b.get("price", 1) <= 0:
            return JSONResponse({"error": "invalid price"}, 400)
        state["paid"] = False
        return {"order": 7, "price": b.get("price"), "qty": b.get("qty"), "status": "confirmed"}
    return app


class TC:
    def __init__(self, app):
        from fastapi.testclient import TestClient
        self.tc = TestClient(app, base_url="http://shop.test")

    async def request(self, method, url, content=None, headers=None, **kw):
        r = self.tc.request(method, url, content=content, headers=headers or {})
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers), body=r.content, elapsed=0.0,
                    req_headers=headers or {})


WF = [{"name": "checkout", "steps": [{"method": "POST", "path": "/cart/pay", "body": {}},
                                     {"method": "POST", "path": "/cart/confirm", "body": {"price": 49.5, "qty": 1}}]}]


def test_business_logic_detects_skip_and_tamper_only_when_vulnerable():
    wfs = logic.validate_workflows(WF, "http://shop.test/")
    found = []
    asyncio.run(logic.test_workflow(TC(shop(True)), wfs[0], {}, lambda **kw: found.append(kw)))
    ids = {f["check_id"] for f in found}
    assert ids == {"BL-STEP-SKIP", "BL-VALUE-TAMPER"}
    tamper = next(f for f in found if f["check_id"] == "BL-VALUE-TAMPER")
    assert tamper["parameter"] == "price" and tamper["evidence"]["value"] == 0
    found.clear()
    asyncio.run(logic.test_workflow(TC(shop(False)), wfs[0], {}, lambda **kw: found.append(kw)))
    assert found == []


def test_workflow_validation_rejects_off_origin_and_delete():
    with pytest.raises(ValueError):
        logic.validate_workflows([{"steps": [{"method": "POST", "path": "https://evil.test/x"}]}], "http://shop.test/")
    with pytest.raises(ValueError):
        logic.validate_workflows([{"steps": [{"method": "DELETE", "path": "/x"}]}], "http://shop.test/")


# ------------------------------------------------------------------ analyst
def test_analyst_dedupes_and_ranks_by_evidence():
    run = new_run({"has_session": False})
    web = {"findings": [{"id": "f1", "fingerprint": "fp1", "check_id": "A05-SQLI", "status": "confirmed", "severity": "critical", "title": "SQLi"},
                        {"id": "f2", "fingerprint": "fp2", "check_id": "NUCLEI-x", "status": "potential", "severity": "high", "title": "sig"},
                        {"id": "f3", "fingerprint": "fp3", "check_id": "A02-HDR", "status": "informational", "severity": "info"}]}
    api = {"findings": [{"id": "g1", "fingerprint": "fp1", "check_id": "A05-SQLI", "status": "confirmed", "severity": "critical", "title": "SQLi"}]}
    paths = [{"title": "DB dump", "status": "proven", "severity": "critical", "entry": {"finding_id": "f1"}, "steps": []}]
    plan = [{"agent": "api", "name": "API Testing Agent", "run": False, "why": "Skipped: no spec"}]
    rep = workflow.analyse(run, web, api, [], paths, plan)
    top = rep["top"]
    assert top[0]["check_id"] == "A05-SQLI" and top[0]["confidence"] == "validated" and top[0]["sources"] == ["api", "web"]
    assert next(t for t in top if t["check_id"] == "NUCLEI-x")["confidence"] == "low"
    assert rep["counts"]["total"] == 2 and "proven" in rep["headline"]
    assert any("test session" in n for n in rep["not_tested"]) and any("no spec" in n for n in rep["not_tested"])


def test_recon_budget_is_a_valid_scan_config():
    import inspect
    from app.models import ScanConfig
    src = inspect.getsource(workflow._recon)
    import re
    n = int(re.search(r"ScanConfig\(max_requests=(\d+)", src).group(1))
    ScanConfig(max_requests=n)     # regression: 40 was below the model's minimum and the recon step failed


def test_approval_wait_does_not_spend_time_budget_and_expires_on_cancel():
    run = new_run()
    run.deadline = time.time() + 0.3                 # tiny budget
    aid = run.request_approval("write_tests", "x")
    assert asyncio.run(run.wait_approval(aid, timeout_s=0.8)) is False
    run.check()                                      # still inside budget: the 0.8 s wait was credited back
    aid2 = run.request_approval("write_tests", "y")
    workflow.request_cancel(run.org_id, run.id)
    with pytest.raises(runtime.Cancelled):
        asyncio.run(run.wait_approval(aid2, timeout_s=5))
    assert store.q("SELECT status FROM agent_approvals WHERE id=?", (aid2,), one=True)["status"] == "expired"
