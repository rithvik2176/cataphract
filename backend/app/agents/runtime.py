"""Agent runtime: persisted runs, per-step execution traces, budgets, cancellation and human approval checkpoints.

Every agent action is a *step*: agent, tool, a short input description, an output summary, status, timing, retries and
a confidence where relevant. Steps are written as they happen, so a run is auditable while it executes and after.
Approvals are rows an org admin must decide; the run waits (bounded) and skips the gated work if nobody approves.
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List, Optional

from .. import store

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_runs (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, asset_id TEXT, target TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT,
  created {FLOAT} NOT NULL, started {FLOAT}, finished {FLOAT}, options TEXT NOT NULL, plan TEXT, state TEXT, report TEXT,
  error TEXT, cancel_requested INTEGER NOT NULL DEFAULT 0, credits INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_agent_runs_org ON agent_runs(org_id, created);
CREATE TABLE IF NOT EXISTS agent_steps (
  id {ID_PK}, run_id TEXT NOT NULL, seq INTEGER NOT NULL, agent TEXT NOT NULL, tool TEXT NOT NULL, input TEXT, output TEXT,
  status TEXT NOT NULL, confidence TEXT, attempts INTEGER NOT NULL DEFAULT 1, started {FLOAT} NOT NULL, finished {FLOAT});
CREATE INDEX IF NOT EXISTS ix_agent_steps_run ON agent_steps(run_id, seq);
CREATE TABLE IF NOT EXISTS agent_approvals (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, org_id TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL,
  status TEXT NOT NULL, requested {FLOAT} NOT NULL, decided_by TEXT, decided {FLOAT})
"""
APPROVAL_TIMEOUT_S = 3600


class Cancelled(Exception):
    pass


class BudgetSpent(Exception):
    pass


def init():
    from .. import db
    db.database().script(SCHEMA)


class Run:
    """In-memory handle for one executing run; all state changes are persisted immediately."""

    def __init__(self, row: Dict):
        self.id, self.org_id = row["id"], row["org_id"]
        self.target = row["target"]
        self.options: Dict = store.jload(row["options"], {})
        self.state: Dict[str, Any] = store.jload(row.get("state"), {}) or {"findings": {}, "scans": {}, "facts": {}}
        self.seq = (store.q("SELECT MAX(seq) AS m FROM agent_steps WHERE run_id=?", (self.id,), one=True) or {}).get("m") or 0
        self.deadline = time.time() + 60 * int(self.options.get("max_minutes", 30))
        self.cancel = asyncio.Event()

    # ------------------------------------------------------------ persistence
    def save_state(self):
        store.x("UPDATE agent_runs SET state=? WHERE id=?", (json.dumps(self.state, default=str), self.id))

    def set(self, **cols):
        if not cols:
            return
        sets = ", ".join(f"{k}=?" for k in cols)
        # A finished run is final: a worker that lost it (jobs.py closed it) must not reopen or overwrite it.
        store.x(f"UPDATE agent_runs SET {sets} WHERE id=? AND finished IS NULL", (*[json.dumps(v, default=str) if isinstance(v, (dict, list)) else v
                                                               for v in cols.values()], self.id))

    def check_cancel(self):
        if self.cancel.is_set():
            raise Cancelled()
        r = store.q("SELECT cancel_requested FROM agent_runs WHERE id=?", (self.id,), one=True)
        if r and r["cancel_requested"]:
            self.cancel.set()
            raise Cancelled()

    def check(self):
        """Raise if the run was cancelled or ran out of wall-clock budget."""
        if self.cancel.is_set():
            raise Cancelled()
        r = store.q("SELECT cancel_requested FROM agent_runs WHERE id=?", (self.id,), one=True)
        if r and r["cancel_requested"]:
            self.cancel.set()
            raise Cancelled()
        if time.time() > self.deadline:
            raise BudgetSpent("time budget")

    # ------------------------------------------------------------ steps
    def step(self, agent: str, tool: str, inp: str) -> int:
        self.seq += 1
        store.x("INSERT INTO agent_steps (run_id, seq, agent, tool, input, status, started) VALUES (?,?,?,?,?,?,?)",
                (self.id, self.seq, agent, tool, inp[:500], "running", time.time()))
        return self.seq

    def done(self, seq: int, output: Any, status: str = "completed", confidence: Optional[str] = None, attempts: int = 1):
        store.x("UPDATE agent_steps SET output=?, status=?, confidence=?, attempts=?, finished=? WHERE run_id=? AND seq=?",
                (json.dumps(output, default=str)[:20000], status, confidence, attempts, time.time(), self.id, seq))

    async def tool(self, agent: str, tool: str, inp: str, fn, retries: int = 1, timeout_s: Optional[float] = None):
        """Run one tool invocation as a traced step with retry and timeout. Returns fn's result or None on failure."""
        self.check()
        seq = self.step(agent, tool, inp)
        last = None
        for attempt in range(1, retries + 2):
            try:
                left = max(5.0, self.deadline - time.time())
                res = await asyncio.wait_for(fn(), timeout=min(timeout_s or left, left))
                summary = res.get("_summary", {}) if isinstance(res, dict) else {}
                self.done(seq, summary or {"ok": True}, "completed", attempts=attempt)
                return res
            except (Cancelled, BudgetSpent):
                self.done(seq, {"stopped": True}, "cancelled", attempts=attempt)
                raise
            except asyncio.TimeoutError:
                last = "timed out"
            except Exception as e:  # tools are isolated: one failure never ends the run
                last = f"{type(e).__name__}: {str(e)[:200]}"
            if attempt <= retries:
                await asyncio.sleep(1.5 * attempt)
        self.done(seq, {"error": last}, "failed", attempts=retries + 1)
        return None

    def note(self, agent: str, tool: str, inp: str, output: Any, confidence: Optional[str] = None, status: str = "completed"):
        seq = self.step(agent, tool, inp)
        self.done(seq, output, status, confidence)

    # ------------------------------------------------------------ approvals
    def request_approval(self, action: str, detail: str) -> str:
        aid = store.new_id("apr")
        store.x("INSERT INTO agent_approvals (id, run_id, org_id, action, detail, status, requested) VALUES (?,?,?,?,?,?,?)",
                (aid, self.id, self.org_id, action, detail[:1000], "pending", time.time()))
        store.audit(self.org_id, None, "agent.approval_requested", action, {"run": self.id, "approval": aid})
        return aid

    async def wait_approval(self, aid: str, timeout_s: float = APPROVAL_TIMEOUT_S) -> bool:
        self.set(status="awaiting_approval")
        began = time.time()
        end = began + timeout_s
        try:
            while time.time() < end:
                self.check_cancel()
                r = store.q("SELECT status FROM agent_approvals WHERE id=?", (aid,), one=True)
                if r and r["status"] in ("approved", "rejected"):
                    return r["status"] == "approved"
                await asyncio.sleep(2)
            store.x("UPDATE agent_approvals SET status='expired', decided=? WHERE id=? AND status='pending'", (time.time(), aid))
            return False
        finally:
            store.x("UPDATE agent_approvals SET status='expired', decided=? WHERE id=? AND status='pending'", (time.time(), aid))
            self.deadline += time.time() - began  # waiting for a human never spends the run's time budget
            self.set(status="running")


def recover():
    """In single-node mode runs execute in-process: any run still active at startup was interrupted by a restart."""
    from .. import taskqueue
    if taskqueue.distributed():
        return
    now = time.time()
    store.x("UPDATE agent_approvals SET status='expired', decided=? WHERE status='pending' AND run_id IN "
            "(SELECT id FROM agent_runs WHERE status IN ('queued','running','awaiting_approval'))", (now,))
    store.x("UPDATE agent_runs SET status='failed', error='Interrupted by a server restart; start the assessment again.', finished=? "
            "WHERE status IN ('queued','running','awaiting_approval')", (now,))


def decide(org_id: str, approval_id: str, user_id: str, approve: bool) -> bool:
    n = store.x("UPDATE agent_approvals SET status=?, decided_by=?, decided=? WHERE id=? AND org_id=? AND status='pending'",
                ("approved" if approve else "rejected", user_id, time.time(), approval_id, org_id))
    if n:
        store.audit(org_id, user_id, "agent.approval_" + ("granted" if approve else "rejected"), approval_id)
    return bool(n)


def load(org_id: str, run_id: str, steps: bool = True) -> Optional[Dict]:
    r = store.q("SELECT * FROM agent_runs WHERE id=? AND org_id=?", (run_id, org_id), one=True)
    if not r:
        return None
    out = {k: r[k] for k in ("id", "asset_id", "target", "status", "created", "started", "finished", "error", "credits")}
    for k in ("options", "plan", "state", "report"):
        out[k] = store.jload(r[k], {})
    out["options"].pop("headers", None)
    if steps:
        out["steps"] = [{**s, "output": store.jload(s["output"], {})} for s in
                        store.q("SELECT seq, agent, tool, input, output, status, confidence, attempts, started, finished "
                                "FROM agent_steps WHERE run_id=? ORDER BY seq", (run_id,))]
        out["approvals"] = store.q("SELECT id, action, detail, status, requested, decided_by, decided FROM agent_approvals "
                                   "WHERE run_id=? ORDER BY requested", (run_id,))
    return out


def list_runs(org_id: str, limit: int = 50) -> List[Dict]:
    return [{**r, "report": {k: v for k, v in (store.jload(r["report"], {}) or {}).items() if k in ("headline", "counts")}}
            for r in store.q("SELECT id, target, status, created, finished, report FROM agent_runs WHERE org_id=? "
                             "ORDER BY created DESC LIMIT ?", (org_id, limit))]
