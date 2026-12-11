"""What happens to a job when the worker running it is lost.

A queue task (taskqueue.tasks) and the job it runs (a row in scans, agent_runs, monitor_runs, ...) are separate records.
When a worker dies, both must reach a truthful state: a job left "running" forever blocks every later run of the same
thing, because the "already running" checks read the job's own row. KINDS declares that for every task kind, and
tests/test_job_recovery.py fails when worker.execute handles a kind that is not declared here.

  retry   the task may be run again from the start on another worker. True only for work that is safe to repeat.
          Agent runs, attack-path validations and fix jobs are not: they act on the customer's systems or spend AI
          tokens, so they fail and the user decides whether to start them again.
  reset   prepares the job for that second run (close what the dead worker had started, return its credits).
  lost    gives up: closes the job and whatever it had started, and returns the credits it was charged. Each one claims
          the job with a conditional UPDATE, so closing twice refunds once.

`sweep()` repairs jobs that are active with no task behind them: rows stuck by older releases, or by a crash between
two writes.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple

from . import db, store

log = logging.getLogger("cataphract.jobs")
LOST = "The worker running this stopped before it finished. Start it again."
ORPHAN_AFTER_S = 300   # a job row is written moments before its task: leave young rows alone
_BUSY = ("queued", "running")


def _refund(org_id: str, refs: List[str], created: Optional[float]):
    from . import entitlements
    entitlements.refund_lost(org_id, refs, created or time.time())


def _close(table: str, job_id: str, sets: str, args: Tuple, active: Tuple[str, ...] = _BUSY) -> bool:
    marks = ",".join("?" * len(active))
    return store.x(f"UPDATE {table} SET status='failed', {sets} WHERE id=? AND status IN ({marks})", (*args, job_id, *active)) > 0


# ------------------------------------------------------------------ one function per kind
def _lost_scan(job_id: str):
    doc = db.fail_scan(job_id, LOST)
    if not doc:
        return
    refs = [doc["target"]]
    v = store.q("SELECT finding_id FROM finding_verifications WHERE retest_scan_id=?", (job_id,), one=True)
    if v:
        refs = [f"retest:{v['finding_id']}"]
    _refund(doc.get("org_id") or "", refs, doc["created"])


def _lost_agent_run(job_id: str):
    r = store.q("SELECT org_id, target, state, created FROM agent_runs WHERE id=?", (job_id,), one=True)
    now = time.time()
    if not r or not _close("agent_runs", job_id, "error=?, finished=?", (LOST, now), _BUSY + ("awaiting_approval",)):
        return
    store.x("UPDATE agent_approvals SET status='expired', decided=? WHERE run_id=? AND status='pending'", (now, job_id))
    store.x("UPDATE agent_steps SET status='failed', finished=? WHERE run_id=? AND status='running'", (now, job_id))
    state = store.jload(r["state"], {}) or {}
    for sid in (state.get("scans") or {}).values():   # started by the run itself, so they have no task of their own
        db.fail_scan(sid, LOST)
    if state.get("pentest"):
        _close("pentests", state["pentest"], "error=?, finished=?", (LOST, now))
    _refund(r["org_id"], [r["target"]], r["created"])


def _lost_pentest(job_id: str):
    r = store.q("SELECT org_id, scan_id, created FROM pentests WHERE id=?", (job_id,), one=True)
    if r and _close("pentests", job_id, "error=?, finished=?", (LOST, time.time())):
        _refund(r["org_id"], [r["scan_id"]], r["created"])


def _lost_cloud(job_id: str):
    r = store.q("SELECT org_id, asset_id, created FROM cloud_assessments WHERE id=?", (job_id,), one=True)
    if r and _close("cloud_assessments", job_id, "error=?, finished=?", (LOST, time.time())):
        _refund(r["org_id"], [r["asset_id"], f"schedule:{r['asset_id']}"], r["created"])


def _drop_monitor_scan(r: Dict):
    """Close the scan a dead monitor run had started, and return its credits (a retry is charged again)."""
    doc = db.fail_scan(r["scan_id"], LOST) if r["scan_id"] else None
    if doc:
        _refund(r["org_id"], [f"monitor:{r['monitor_id']}"], doc["created"])


def _reset_monitor_run(job_id: str):
    r = store.q("SELECT org_id, monitor_id, scan_id FROM monitor_runs WHERE id=?", (job_id,), one=True)
    if r:
        _drop_monitor_scan(r)
        store.x("UPDATE monitor_runs SET status='queued', scan_id=NULL WHERE id=?", (job_id,))


def _lost_monitor_run(job_id: str):
    r = store.q("SELECT id, org_id, monitor_id, scan_id FROM monitor_runs WHERE id=?", (job_id,), one=True)
    now, summary = time.time(), {"error": LOST}
    if not r or not _close("monitor_runs", job_id, "finished=?, summary=?", (now, json.dumps(summary))):
        return
    _drop_monitor_scan(r)
    store.x("UPDATE monitors SET last_status='failed', last_run=? WHERE id=?", (now, r["monitor_id"]))
    from .monitoring import scheduler
    scheduler.alert_lost(r["org_id"], r["monitor_id"], {"id": job_id, "scan_id": r["scan_id"], "status": "failed", "summary": summary})


def _lost_asm(job_id: str):
    _close("asm_runs", job_id, "finished=?, summary=?", (time.time(), json.dumps({"error": LOST})))


def _lost_dep(job_id: str):
    _close("dep_scans", job_id, "finished=?, error=?", (time.time(), LOST))


def _lost_image(job_id: str):
    _close("image_scans", job_id, "finished=?, error=?", (time.time(), LOST))


def _lost_remediation(job_id: str):
    r = store.q("SELECT org_id, doc, status FROM jobs WHERE id=?", (job_id,), one=True)
    if not r or not _remediation_active(r["status"]):
        return
    if not store.x("UPDATE jobs SET status='failed' WHERE id=? AND status=?", (job_id, r["status"])):
        return
    doc = store.jload(r["doc"], {})
    doc["status"], doc["error"] = "failed", LOST
    store.save_job(doc)
    _refund(r["org_id"], [(doc.get("finding") or {}).get("check_id") or "finding"], doc.get("created"))


def _remediation_active(status: str) -> bool:
    from .remediation.orchestrator import TERMINAL
    return status not in TERMINAL


def _lost_analysis(job_id: str):
    from .services import analysis_service
    analysis_service.mark_lost(job_id)


def _lost_verification(job_id: str):
    from .services import verification_service
    verification_service.mark_lost(job_id)


def _lost_reasoning(job_id: str):
    from .services import reasoning_service
    reasoning_service.mark_lost(job_id)


def _reset_reasoning(job_id: str):
    store.x("UPDATE finding_reasoning SET status='queued' WHERE id=? AND status='running'", (job_id,))


# ------------------------------------------------------------------ the declaration
@dataclass(frozen=True)
class Kind:
    table: str
    retry: bool
    lost: Callable[[str], None]
    reset: Optional[Callable[[str], None]] = None
    active: Tuple[str, ...] = _BUSY
    created: str = "created"   # the column holding when the row was written
    is_active: Optional[Callable[[str], bool]] = None

    def running(self, status: Optional[str]) -> bool:
        if status is None:
            return False
        return self.is_active(status) if self.is_active else status in self.active


KINDS: Dict[str, Kind] = {
    "scan": Kind("scans", True, _lost_scan),
    "code_analysis": Kind("code_analyses", True, _lost_analysis),
    "code_verification": Kind("finding_verifications", True, _lost_verification, active=("running",)),
    "si_reasoning": Kind("finding_reasoning", True, _lost_reasoning, _reset_reasoning),
    "monitor_run": Kind("monitor_runs", True, _lost_monitor_run, _reset_monitor_run, created="started"),
    "asm_run": Kind("asm_runs", True, _lost_asm, created="started"),
    "cloud_assessment": Kind("cloud_assessments", True, _lost_cloud),
    "dep_scan": Kind("dep_scans", True, _lost_dep),
    "image_scan": Kind("image_scans", True, _lost_image),
    "agent_run": Kind("agent_runs", False, _lost_agent_run, active=_BUSY + ("awaiting_approval",)),
    "pentest": Kind("pentests", False, _lost_pentest),
    "remediation": Kind("jobs", False, _lost_remediation, is_active=_remediation_active),
}


def unfinished(kind: str, job_id: str) -> bool:
    """Is the job still open? False when it finished just before its worker died (only the task needs closing)."""
    k = KINDS.get(kind)
    r = store.q(f"SELECT status FROM {k.table} WHERE id=?", (job_id,), one=True) if k else None
    return bool(r and k.running(r["status"]))


def can_retry(kind: str) -> bool:
    return kind in KINDS and KINDS[kind].retry


def reset(kind: str, job_id: str):
    k = KINDS.get(kind)
    if k and k.reset:
        k.reset(job_id)


def lost(kind: str, job_id: str):
    if kind not in KINDS:
        log.error("task kind %s has no recovery rule; job %s may stay open", kind, job_id)
        return
    KINDS[kind].lost(job_id)


# ------------------------------------------------------------------ repair
def _children() -> Tuple[Set[str], Set[str]]:
    """Scans and pentests started inside an active monitor or agent run: no task of their own, and not orphans."""
    scans = {r["scan_id"] for r in store.q("SELECT scan_id FROM monitor_runs WHERE status IN ('queued','running') AND scan_id IS NOT NULL")}
    pentests: Set[str] = set()
    for r in store.q("SELECT state FROM agent_runs WHERE status IN ('queued','running','awaiting_approval')"):
        state = store.jload(r["state"], {}) or {}
        scans.update((state.get("scans") or {}).values())
        if state.get("pentest"):
            pentests.add(state["pentest"])
    return scans, pentests


def sweep(now: Optional[float] = None) -> int:
    """Close active jobs that no queue task will ever finish. Distributed roles only: a single process runs jobs without
    tasks and closes interrupted ones when it starts."""
    from . import taskqueue, verify
    from .remediation.orchestrator import TERMINAL
    if not taskqueue.distributed():
        return 0
    cutoff = (now or time.time()) - ORPHAN_AFTER_S
    n = 0
    # Runs before the scans they started, so a child is closed by its parent, which knows what to refund.
    for kind in sorted(KINDS, key=lambda k: k in ("scan", "pentest")):
        k = KINDS[kind]
        extra = " AND source IN ('code','dep')" if kind == "code_verification" else ""   # web retests: verify.settle_finished
        statuses, negate = (k.active, "") if not k.is_active else (tuple(sorted(TERMINAL)), "NOT ")
        where = f"j.status {negate}IN ({','.join('?' * len(statuses))})"
        rows = store.q(f"SELECT j.id, j.status FROM {k.table} j WHERE {where} AND j.{k.created} < ?{extra} AND NOT EXISTS "
                       "(SELECT 1 FROM tasks t WHERE t.ref_id=j.id AND t.kind=? AND t.status IN ('queued','running'))",
                       (*statuses, cutoff, kind))
        if rows and kind in ("scan", "pentest"):
            scans, pentests = _children()
            rows = [r for r in rows if r["id"] not in (scans if kind == "scan" else pentests)]
        for r in rows:
            log.warning("closing %s %s: active, but no worker has it", kind, r["id"])
            try:
                k.lost(r["id"])
                n += 1
            except Exception:
                log.exception("could not close %s %s", kind, r["id"])
    return n + verify.settle_finished(now)
