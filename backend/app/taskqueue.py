"""Database-backed task queue for distributed deployments.

Roles (CATAPHRACT_ROLE)
  all     single process: API + workers + scheduler in-process (default; no queue used)
  api     web nodes: enqueue work, never execute it
  worker  `python -m app.worker`: claim and execute tasks; one worker holds the scheduler lease

Guarantees
  * Atomic claiming: PostgreSQL `FOR UPDATE SKIP LOCKED`; SQLite serialised `UPDATE ... RETURNING`.
  * One owner per claim: each claim has its own worker_id, and only that claim can heartbeat or finish the task. A worker
    that was replaced (it stalled, and the reaper gave the task away) is told so by its next heartbeat and changes nothing.
  * Heartbeats every 10 s; a reaper recovers tasks whose worker stopped heartbeating: run again where that is safe (max 2
    attempts), otherwise the job is closed as failed and its credits returned. jobs.py declares which, per kind.
  * Planned stops do not use up an attempt: a draining worker returns unfinished tasks with release().
  * Cancellation is a flag in the task row that the executing worker polls.
  * Payloads may contain scan credentials, so they are encrypted at rest (Fernet).
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import time
from typing import Dict, Optional

from . import config, db, jobs, store

log = logging.getLogger("cataphract.taskqueue")
SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, org_id TEXT, ref_id TEXT, payload TEXT NOT NULL,
  status TEXT NOT NULL, worker_id TEXT, attempts INTEGER NOT NULL DEFAULT 0, cancel_requested INTEGER NOT NULL DEFAULT 0,
  created {FLOAT} NOT NULL, started {FLOAT}, heartbeat {FLOAT}, finished {FLOAT}, error TEXT);
CREATE INDEX IF NOT EXISTS ix_tasks_status ON tasks(status, created);
CREATE INDEX IF NOT EXISTS ix_tasks_ref ON tasks(kind, ref_id);
CREATE TABLE IF NOT EXISTS leases (
  name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires {FLOAT} NOT NULL)
"""
HEARTBEAT_S = 10
CLAIM_LOCK_ID = 0x43415451  # "CATQ": claims take turns under this advisory lock
STALE_S = 60
MAX_ATTEMPTS = 2
WORKER_ID = f"{socket.gethostname()}:{os.getpid()}"


def distributed() -> bool:
    return config.ROLE in ("api", "worker")


def init():
    db.database().script(SCHEMA)


def _seal(payload: Dict) -> str:
    from .security import fernet
    return fernet().encrypt(json.dumps(payload).encode()).decode()


def _open(raw: str) -> Dict:
    from .security import fernet
    return json.loads(fernet().decrypt(raw.encode()).decode())


def enqueue(kind: str, org_id: Optional[str], ref_id: str, payload: Dict) -> str:
    tid = store.new_id("task")
    store.x("INSERT INTO tasks (id, kind, org_id, ref_id, payload, status, created) VALUES (?,?,?,?,?,'queued',?)",
            (tid, kind, org_id, ref_id, _seal(payload), time.time()))
    return tid


def claim(kinds=None) -> Optional[Dict]:
    now = time.time()
    d = db.database()
    me = f"{WORKER_ID}#{secrets.token_hex(4)}"
    # Fair queuing: skip organizations already at their running-task cap, and prefer the organization with the fewest
    # running tasks, then the oldest task. The count is only true if no other claim is half done, so claims take turns:
    # on PostgreSQL under a transaction-scoped advisory lock (each statement then sees every earlier claim), on SQLite
    # because the single UPDATE is atomic. Without the lock, eight idle workers put eight tasks of one organization
    # into "running" at once (benchmarks/load/queue_fairness.py).
    pick = f"""SELECT q.id FROM tasks q WHERE q.status='queued'
               AND (q.org_id IS NULL OR (SELECT COUNT(*) FROM tasks r WHERE r.status='running' AND r.org_id=q.org_id) < {int(config.MAX_TASKS_PER_ORG)})
               ORDER BY (SELECT COUNT(*) FROM tasks r WHERE r.status='running' AND r.org_id=q.org_id), q.created LIMIT 1"""
    if d.dialect == "postgres":
        with d.transaction():
            d.query("SELECT pg_advisory_xact_lock(?)", (CLAIM_LOCK_ID,))
            rows = d.query(f"""UPDATE tasks SET status='running', worker_id=?, started=?, heartbeat=?, attempts=attempts+1
                              WHERE id = ({pick} FOR UPDATE SKIP LOCKED)
                              RETURNING *""", (me, now, now))
    else:
        rows = d.query(f"""UPDATE tasks SET status='running', worker_id=?, started=?, heartbeat=?, attempts=attempts+1
                          WHERE id = ({pick}) AND status='queued'
                          RETURNING *""", (me, now, now))
    if not rows:
        return None
    t = rows[0]
    t["payload"] = _open(t["payload"])
    return t


def heartbeat(t: Dict) -> str:
    """Refresh a claimed task. Returns ok, cancel (cancellation was requested) or lost (no longer this claim's task)."""
    if not store.x("UPDATE tasks SET heartbeat=? WHERE id=? AND worker_id=? AND status='running'", (time.time(), t["id"], t["worker_id"])):
        return "lost"
    r = store.q("SELECT cancel_requested FROM tasks WHERE id=?", (t["id"],), one=True)
    return "cancel" if r and r["cancel_requested"] else "ok"


def finish(t: Dict, status: str = "done", error: Optional[str] = None) -> bool:
    """Close a claimed task. False, and nothing changes, when the claim no longer owns it."""
    return store.x("UPDATE tasks SET status=?, finished=?, error=? WHERE id=? AND worker_id=? AND status='running'",
                   (status, time.time(), (error or "")[:1000] or None, t["id"], t["worker_id"])) > 0


def _recover(t: Dict, used: int):
    """Recover a running task owned by claim t["worker_id"] (already fenced off). `used`: attempts to record."""
    mine = (t["id"], t["worker_id"])
    if not jobs.unfinished(t["kind"], t["ref_id"]) and t["kind"] in jobs.KINDS:
        store.x("UPDATE tasks SET status='done', finished=? WHERE id=? AND worker_id=? AND status='running'", (time.time(), *mine))
    elif used < MAX_ATTEMPTS and (jobs.can_retry(t["kind"]) or t["kind"] not in jobs.KINDS) and not t["cancel_requested"]:
        jobs.reset(t["kind"], t["ref_id"])   # before the task is visible to other workers
        store.x("UPDATE tasks SET status='queued', worker_id=NULL, attempts=? WHERE id=? AND worker_id=? AND status='running'", (used, *mine))
    else:
        jobs.lost(t["kind"], t["ref_id"])
        store.x("UPDATE tasks SET status='failed', finished=?, error='worker lost' WHERE id=? AND worker_id=? AND status='running'",
                (time.time(), *mine))


def release(t: Dict) -> bool:
    """Hand back a task this worker cannot finish before it stops. A planned stop does not use up an attempt."""
    t = dict(t)   # the caller's claim stays what it was: no longer the owner
    if not _fence(t, None):
        return False
    _recover(t, max(0, t["attempts"] - 1))
    return True


def _fence(t: Dict, stale_before: Optional[float]) -> bool:
    """Take the task away from its current claim, so that nothing the old worker does can change it any more."""
    me = f"recovery:{WORKER_ID}#{secrets.token_hex(4)}"
    cond, args = ("", ()) if stale_before is None else (" AND heartbeat < ?", (stale_before,))
    if not store.x(f"UPDATE tasks SET worker_id=?, heartbeat=? WHERE id=? AND worker_id=? AND status='running'{cond}",
                   (me, time.time(), t["id"], t["worker_id"], *args)):
        return False
    t["worker_id"] = me   # if this process dies now, the task goes stale again and the next reaper finishes the job
    return True


def request_cancel(kind: str, ref_id: str) -> bool:
    """Cancel a queued task immediately, or flag a running one for its worker."""
    if store.x("UPDATE tasks SET status='cancelled', finished=? WHERE kind=? AND ref_id=? AND status='queued'", (time.time(), kind, ref_id)):
        return True
    return store.x("UPDATE tasks SET cancel_requested=1 WHERE kind=? AND ref_id=? AND status='running'", (kind, ref_id)) > 0


def active(kind: str, ref_id: str) -> bool:
    return store.q("SELECT 1 AS x FROM tasks WHERE kind=? AND ref_id=? AND status IN ('queued','running')", (kind, ref_id), one=True) is not None


def reap() -> int:
    """Recover tasks whose worker stopped heartbeating."""
    cutoff = time.time() - STALE_S
    n = 0
    for t in store.q("SELECT id, kind, ref_id, worker_id, attempts, cancel_requested FROM tasks WHERE status='running' AND heartbeat < ?", (cutoff,)):
        try:
            if _fence(t, cutoff):
                _recover(t, t["attempts"])
                n += 1
        except Exception:   # one bad job must not stop the others from being recovered
            log.exception("could not recover task %s (%s)", t["id"], t["kind"])
    return n


def acquire_lease(name: str, ttl: float = 45.0) -> bool:
    """Leader election: hold `name` for ttl seconds (renew by calling again)."""
    now = time.time()
    store.x("INSERT INTO leases (name, holder, expires) VALUES (?,?,?) ON CONFLICT (name) DO NOTHING", (name, WORKER_ID, now + ttl))
    return store.x("UPDATE leases SET holder=?, expires=? WHERE name=? AND (holder=? OR expires < ?)",
                   (WORKER_ID, now + ttl, name, WORKER_ID, now)) > 0


WORKER_TTL_S = 45.0


def worker_alive():
    """Every worker announces itself, busy or idle, so monitoring can tell "no work" from "no workers"."""
    now = time.time()
    store.x("INSERT INTO leases (name, holder, expires) VALUES (?,?,?) ON CONFLICT (name) DO UPDATE SET expires=excluded.expires",
            (f"worker:{WORKER_ID}", WORKER_ID, now + WORKER_TTL_S))
    store.x("DELETE FROM leases WHERE name LIKE 'worker:%' AND expires < ?", (now - 86400,))   # long-gone workers


def worker_gone():
    store.x("DELETE FROM leases WHERE name=?", (f"worker:{WORKER_ID}",))


def live_workers() -> int:
    return store.q("SELECT COUNT(*) AS n FROM leases WHERE name LIKE 'worker:%' AND expires > ?", (time.time(),), one=True)["n"]


def release_lease(name: str):
    """Give the lease up at once, so another worker takes over without waiting for it to expire."""
    store.x("DELETE FROM leases WHERE name=? AND holder=?", (name, WORKER_ID))


def stats() -> Dict:
    rows = store.q("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")
    workers = store.q("SELECT DISTINCT worker_id FROM tasks WHERE status='running' AND heartbeat > ?", (time.time() - STALE_S,))
    return {"by_status": {r["status"]: r["n"] for r in rows}, "active_workers": sorted({w["worker_id"].split("#")[0] for w in workers if not w["worker_id"].startswith("recovery:")})}
