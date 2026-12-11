"""Losing a worker: every job kind reaches a truthful state, credits come back once, and a replaced worker changes nothing."""
import asyncio
import json
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import catalog, config, db, entitlements, jobs, store, taskqueue, verify, worker  # noqa: E402
from app.models import ScanConfig  # noqa: E402
from app.orchestrator import Scan, ScanManager  # noqa: E402

PARENTS = {  # column -> a value for the NOT NULL columns and the ones the recovery code reads
    "target": "https://shop.test/", "options": "{}", "categories": "[]", "doc": "{}", "state": "{}", "scan_id": "", "finding_id": "fnd_x",
}


@pytest.fixture(autouse=True)
def distributed(monkeypatch):
    monkeypatch.setattr(config, "ROLE", "worker")
    store.init()
    store.x("UPDATE tasks SET status='done' WHERE status IN ('queued','running')")


@pytest.fixture
def billing(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    catalog.invalidate()
    yield
    catalog.invalidate()


def new_org():
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "T", time.time(), "{}"))
    entitlements.set_subscription(oid, "enterprise_unified", "active", provider="manual")
    return oid


def job(kind, org, status="running", age=0.0, **cols):
    """A job row of any kind, filled just enough to be valid on SQLite and PostgreSQL."""
    k, jid = jobs.KINDS[kind], store.new_id("job")
    created = time.time() - age
    if kind == "remediation":
        doc = {"id": jid, "org_id": org, "repo_id": "r", "status": status, "created": created, "finding": {"check_id": "A05-SQLI"}}
        store.save_job(doc)
        return jid
    row = {"id": jid, "org_id": org, "status": status, k.created: created, **cols}
    if kind == "scan":
        row["doc"] = json.dumps({"id": jid, "org_id": org, "target": row.get("target", PARENTS["target"]), "status": status, "created": created})
    need = {"scan": ["target"], "agent_run": ["target", "options"], "cloud_assessment": ["asset_id", "categories"], "pentest": ["scan_id"],
            "monitor_run": ["monitor_id"], "asm_run": ["domain_id"], "dep_scan": ["repo_id"], "image_scan": ["image"],
            "code_verification": ["scan_id", "finding_id", "fingerprint", "source"]}.get(kind, [])
    for c in need:
        row.setdefault(c, {"source": "code"}.get(c) or PARENTS.get(c) or store.new_id("ref"))
    for c, default in required(k.table).items():
        row.setdefault(c, default)
    store.x(f"INSERT INTO {k.table} ({','.join(row)}) VALUES ({','.join('?' * len(row))})", tuple(row.values()))
    return jid


def required(table):
    """Columns that must have a value, with a harmless one."""
    d = db.database()
    if d.dialect == "postgres":
        rows = d.query("SELECT column_name AS name, data_type AS type FROM information_schema.columns WHERE table_name=? "
                       "AND table_schema='public' AND is_nullable='NO' AND column_default IS NULL AND is_identity='NO'", (table,))
    else:
        rows = [r for r in d.query(f"PRAGMA table_info({table})") if r["notnull"] and r["dflt_value"] is None]
    return {r["name"]: 0 if re.search("int|double|real|float", r["type"], re.I) else "{}" for r in rows}


def running_task(kind, org, jid, attempts=1, stale=True, payload=None):
    tid = taskqueue.enqueue(kind, org, jid, payload or {})
    store.x("UPDATE tasks SET status='running', worker_id='dead:1#aa', attempts=?, heartbeat=? WHERE id=?",
            (attempts, time.time() - (600 if stale else 0), tid))
    return tid


def status(table, jid):
    return store.q(f"SELECT status FROM {table} WHERE id=?", (jid,), one=True)["status"]


# ------------------------------------------------------------------ the declaration is complete
def test_every_task_kind_has_a_recovery_rule():
    src = Path(worker.__file__).read_text(encoding="utf-8")
    handled = set(re.findall(r'if kind == "(\w+)"', src.split("async def execute")[1].split("def abandon")[0]))
    queued = set()
    for p in Path(worker.__file__).parent.rglob("*.py"):
        queued |= set(re.findall(r'taskqueue\.enqueue\("(\w+)"', p.read_text(encoding="utf-8")))
    assert handled == set(jobs.KINDS) and queued == set(jobs.KINDS)


# ------------------------------------------------------------------ reaping
@pytest.mark.parametrize("kind", sorted(jobs.KINDS))
def test_giving_up_closes_the_job(kind):
    org = new_org()
    jid = job(kind, org)
    tid = running_task(kind, org, jid, attempts=taskqueue.MAX_ATTEMPTS)
    assert taskqueue.reap() == 1
    assert status("tasks", tid) == "failed"
    assert not jobs.unfinished(kind, jid)
    assert status(jobs.KINDS[kind].table, jid) == ("completed" if kind == "code_verification" else "failed")


@pytest.mark.parametrize("kind", sorted(jobs.KINDS))
def test_first_loss_repeats_only_safe_work(kind):
    org = new_org()
    jid = job(kind, org)
    tid = running_task(kind, org, jid, attempts=1)
    taskqueue.reap()
    if jobs.KINDS[kind].retry:
        assert status("tasks", tid) == "queued" and jobs.unfinished(kind, jid)
        t = taskqueue.claim()
        assert t["id"] == tid and t["attempts"] == 2
    else:
        assert status("tasks", tid) == "failed" and not jobs.unfinished(kind, jid)


def test_a_repeated_reasoning_run_is_not_skipped():
    """run() only accepts a queued row: without the reset, the second attempt did nothing and left it running."""
    org = new_org()
    jid = job("si_reasoning", org)
    running_task("si_reasoning", org, jid)
    taskqueue.reap()
    assert status("finding_reasoning", jid) == "queued"


def test_a_job_that_finished_before_its_worker_died_is_not_repeated():
    org = new_org()
    jid = job("scan", org, status="completed")
    tid = running_task("scan", org, jid)
    taskqueue.reap()
    assert status("tasks", tid) == "done" and status("scans", jid) == "completed"


def test_one_failing_recovery_does_not_stop_the_others(monkeypatch):
    org = new_org()
    bad, good = job("pentest", org), job("asm_run", org)
    running_task("pentest", org, bad)
    running_task("asm_run", org, good, attempts=2)
    real = jobs.lost

    def lost(kind, jid):
        if kind == "pentest":
            raise RuntimeError("boom")
        real(kind, jid)
    monkeypatch.setattr(jobs, "lost", lost)
    assert taskqueue.reap() == 1 and status("asm_runs", good) == "failed"


# ------------------------------------------------------------------ blocked work starts again
def test_a_lost_monitor_run_no_longer_blocks_the_monitor():
    from app.monitoring.scheduler import Scheduler
    org, mid = new_org(), store.new_id("mon")
    jid = job("monitor_run", org, monitor_id=mid)
    assert Scheduler().is_running(mid)
    running_task("monitor_run", org, jid, attempts=2, payload={"monitor_id": mid})
    taskqueue.reap()
    assert not Scheduler().is_running(mid)


def test_agent_run_closes_what_it_had_started():
    org = new_org()
    scan = job("scan", org)
    pt = job("pentest", org, scan_id=scan)
    rid = job("agent_run", org, status="awaiting_approval", state=json.dumps({"scans": {"web": scan}, "pentest": pt}))
    store.x("INSERT INTO agent_approvals (id, run_id, org_id, action, detail, status, requested) VALUES (?,?,?,?,?,?,?)",
            (store.new_id("apr"), rid, org, "write_tests", "x", "pending", time.time()))
    running_task("agent_run", org, rid)
    taskqueue.reap()
    assert [status("agent_runs", rid), status("scans", scan), status("pentests", pt)] == ["failed"] * 3
    assert store.q("SELECT status FROM agent_approvals WHERE run_id=?", (rid,), one=True)["status"] == "expired"


# ------------------------------------------------------------------ credits
def used(org):
    return entitlements.credits(org)["used"]


@pytest.mark.parametrize("kind,op,ref", [
    ("scan", "advanced_web_scan", "https://shop.test/"), ("agent_run", "autonomous_pentest", "https://shop.test/"),
    ("pentest", "autonomous_pentest", "scan_1"), ("cloud_assessment", "cloud_assessment", "schedule:ast_1"),
    ("remediation", "remediation_agent", "A05-SQLI")])
def test_credits_of_a_lost_job_come_back_once(billing, kind, op, ref):
    org = new_org()
    entitlements.spend(org, "passive_scan", ref="https://other.test/")
    before = used(org)
    charged = entitlements.spend(org, op, ref=ref)
    assert charged > 0
    jid = job(kind, org, **{"pentest": {"scan_id": ref}, "cloud_assessment": {"asset_id": "ast_1"}}.get(kind, {}))
    running_task(kind, org, jid, attempts=2)
    taskqueue.reap()
    assert used(org) == before
    jobs.lost(kind, jid)
    assert used(org) == before


def test_a_retried_monitor_run_is_charged_for_one_scan(billing):
    org, mid = new_org(), store.new_id("mon")
    charged = entitlements.spend(org, "advanced_web_scan", ref=f"monitor:{mid}")
    scan = job("scan", org)
    jid = job("monitor_run", org, monitor_id=mid, scan_id=scan)
    running_task("monitor_run", org, jid, payload={"monitor_id": mid})
    assert used(org) == charged
    taskqueue.reap()
    assert used(org) == 0 and status("scans", scan) == "failed" and status("monitor_runs", jid) == "queued"


# ------------------------------------------------------------------ one owner per claim
def claimed(org, kind="scan"):
    jid = job(kind, org, status="queued")
    tid = taskqueue.enqueue(kind, org, jid, {})
    t = taskqueue.claim()
    assert t["id"] == tid
    return t


def test_a_replaced_worker_cannot_heartbeat_or_finish():
    old = claimed(new_org())
    assert taskqueue.heartbeat(old) == "ok"
    store.x("UPDATE tasks SET heartbeat=? WHERE id=?", (time.time() - 600, old["id"]))
    taskqueue.reap()
    new = taskqueue.claim()   # same process, so the same host and pid: the claim itself must tell them apart
    assert new["id"] == old["id"] and new["worker_id"] != old["worker_id"]
    assert taskqueue.heartbeat(old) == "lost" and not taskqueue.finish(old, "failed", "late")
    assert status("tasks", new["id"]) == "running"
    assert taskqueue.heartbeat(new) == "ok" and taskqueue.finish(new) and status("tasks", new["id"]) == "done"
    assert not taskqueue.finish(new, "failed")


def test_a_worker_told_it_lost_a_scan_stops_and_saves_nothing(monkeypatch):
    org = new_org()
    t = claimed(org)
    mgr = ScanManager()
    monkeypatch.setattr("app.orchestrator.manager", mgr)
    monkeypatch.setattr(taskqueue, "HEARTBEAT_S", 0.05)

    async def execute(task):
        scan = Scan("https://shop.test/", ScanConfig(), org, scan_id=task["ref_id"])
        mgr.active[scan.id] = scan
        scan.status = "running"
        scan.persist(force=True)
        taskqueue._fence(dict(task), None)   # someone else takes the task
        await asyncio.wait_for(scan.cancel_event.wait(), 5)
        scan.status = "cancelled"
        scan.persist(force=True)
        return "cancelled"
    monkeypatch.setattr(worker, "execute", execute)
    asyncio.run(worker.handle(t))
    assert status("scans", t["ref_id"]) == "running" and status("tasks", t["id"]) == "running"


def test_a_closed_agent_run_is_not_reopened_by_its_old_worker():
    from app.agents import runtime
    org = new_org()
    rid = job("agent_run", org)
    run = runtime.Run(store.q("SELECT * FROM agent_runs WHERE id=?", (rid,), one=True))
    jobs.lost("agent_run", rid)
    run.set(status="completed", finished=time.time())
    assert status("agent_runs", rid) == "failed"


# ------------------------------------------------------------------ planned stops
def test_drain_waits_then_hands_back_without_using_an_attempt(monkeypatch):
    org = new_org()
    quick, slow = claimed(org), claimed(org, "dep_scan")

    async def execute(t):
        await asyncio.sleep(0.05 if t["id"] == quick["id"] else 30)
        return "done"
    monkeypatch.setattr(worker, "execute", execute)

    async def main():
        running = {asyncio.create_task(worker.handle(t)): t for t in (quick, slow)}
        n = await worker.drain(running, 1.0)
        for task in running:
            task.cancel()
        return n
    assert asyncio.run(main()) == 1
    assert status("tasks", quick["id"]) == "done"
    r = store.q("SELECT status, attempts, worker_id FROM tasks WHERE id=?", (slow["id"],), one=True)
    assert (r["status"], r["attempts"], r["worker_id"]) == ("queued", 0, None)
    assert jobs.unfinished("dep_scan", slow["ref_id"])


def test_drain_fails_work_that_must_not_be_repeated():
    t = claimed(new_org(), "agent_run")
    assert taskqueue.release(t)
    assert status("tasks", t["id"]) == "failed" and status("agent_runs", t["ref_id"]) == "failed"


def test_a_released_lease_is_free_at_once(monkeypatch):
    assert taskqueue.acquire_lease("recovery-test")
    taskqueue.release_lease("recovery-test")
    monkeypatch.setattr(taskqueue, "WORKER_ID", "other:2")
    assert taskqueue.acquire_lease("recovery-test")


# ------------------------------------------------------------------ repair of jobs without a task
@pytest.mark.parametrize("kind", sorted(jobs.KINDS))
def test_sweep_closes_orphans_and_leaves_the_rest(kind):
    jobs.sweep()
    org = new_org()
    orphan, young, owned = job(kind, org, age=900), job(kind, org), job(kind, org, age=900)
    running_task(kind, org, owned, stale=False)
    jobs.sweep()
    assert [jobs.unfinished(kind, j) for j in (orphan, young, owned)] == [False, True, True]


def test_sweep_spares_scans_started_by_a_live_run():
    org = new_org()
    web, pt, mscan = job("scan", org, age=900), job("pentest", org, age=900), job("scan", org, age=900)
    rid = job("agent_run", org, age=900, state=json.dumps({"scans": {"web": web}, "pentest": pt}))
    mid = job("monitor_run", org, age=900, scan_id=mscan)
    running_task("agent_run", org, rid, stale=False)
    running_task("monitor_run", org, mid, stale=False)
    jobs.sweep()
    assert jobs.unfinished("scan", web) and jobs.unfinished("pentest", pt) and jobs.unfinished("scan", mscan)


def test_sweep_settles_retests_nobody_watches():
    org = new_org()
    scan = job("scan", org, status="failed", age=900)
    vid = job("code_verification", org, age=900, source="web", retest_scan_id=scan)
    jobs.sweep()
    v = verify.get(org, vid)
    assert (v["status"], v["result"]) == ("completed", "inconclusive")


def test_sweep_does_nothing_in_a_single_process(monkeypatch):
    monkeypatch.setattr(config, "ROLE", "all")
    jid = job("dep_scan", new_org(), age=900)
    assert jobs.sweep() == 0 and jobs.unfinished("dep_scan", jid)


def test_cancelling_a_queued_pentest_ends_it():
    from app import pentest
    org = new_org()
    pid = job("pentest", org, status="queued")
    taskqueue.enqueue("pentest", org, pid, {})
    assert pentest.request_cancel(org, pid) and status("pentests", pid) == "cancelled"
