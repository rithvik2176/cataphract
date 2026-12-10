"""Database-backed task queue for distributed deployments.

Roles (CATAPHRACT_ROLE)
  all     single process: API + workers + scheduler in-process (default; no queue used)
  api     web nodes: enqueue work, never execute it
  worker  `python -m app.worker`: claim and execute tasks; one worker holds the scheduler lease

Guarantees
  * Atomic claiming: PostgreSQL `FOR UPDATE SKIP LOCKED`; SQLite serialised `UPDATE ... RETURNING`.
  * Heartbeats every 10 s; a reaper requeues tasks whose worker stopped heartbeating (max 2 attempts).
  * Cancellation is a flag in the task row that the executing worker polls.
  * Payloads may contain scan credentials, so they are encrypted at rest (Fernet).
"""
from __future__ import annotations

import json
import os
import socket
import time
from typing import Dict, Optional

from . import config, db, store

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
    # Fair queuing: skip organizations already at their running-task cap, and prefer the organization with the fewest
    # running tasks, then the oldest task. (Two workers claiming at the same instant can exceed the cap by one.)
    pick = f"""SELECT q.id FROM tasks q WHERE q.status='queued'
               AND (q.org_id IS NULL OR (SELECT COUNT(*) FROM tasks r WHERE r.status='running' AND r.org_id=q.org_id) < {int(config.MAX_TASKS_PER_ORG)})
               ORDER BY (SELECT COUNT(*) FROM tasks r WHERE r.status='running' AND r.org_id=q.org_id), q.created LIMIT 1"""
    if d.dialect == "postgres":
        rows = d.query(f"""UPDATE tasks SET status='running', worker_id=?, started=?, heartbeat=?, attempts=attempts+1
                          WHERE id = ({pick} FOR UPDATE SKIP LOCKED)
                          RETURNING *""", (WORKER_ID, now, now))
    else:
        rows = d.query(f"""UPDATE tasks SET status='running', worker_id=?, started=?, heartbeat=?, attempts=attempts+1
                          WHERE id = ({pick}) AND status='queued'
                          RETURNING *""", (WORKER_ID, now, now))
    if not rows:
        return None
    t = rows[0]
    t["payload"] = _open(t["payload"])
    return t


def heartbeat(task_id: str) -> bool:
    """Refresh the heartbeat; returns True when cancellation was requested."""
    store.x("UPDATE tasks SET heartbeat=? WHERE id=? AND worker_id=?", (time.time(), task_id, WORKER_ID))
    r = store.q("SELECT cancel_requested FROM tasks WHERE id=?", (task_id,), one=True)
    return bool(r and r["cancel_requested"])


def finish(task_id: str, status: str = "done", error: Optional[str] = None):
    store.x("UPDATE tasks SET status=?, finished=?, error=? WHERE id=?", (status, time.time(), (error or "")[:1000] or None, task_id))


def request_cancel(kind: str, ref_id: str) -> bool:
    """Cancel a queued task immediately, or flag a running one for its worker."""
    if store.x("UPDATE tasks SET status='cancelled', finished=? WHERE kind=? AND ref_id=? AND status='queued'", (time.time(), kind, ref_id)):
        return True
    return store.x("UPDATE tasks SET cancel_requested=1 WHERE kind=? AND ref_id=? AND status='running'", (kind, ref_id)) > 0


def active(kind: str, ref_id: str) -> bool:
    return store.q("SELECT 1 AS x FROM tasks WHERE kind=? AND ref_id=? AND status IN ('queued','running')", (kind, ref_id), one=True) is not None


def reap() -> int:
    """Requeue (or fail) tasks whose worker stopped heartbeating."""
    cutoff = time.time() - STALE_S
    n = 0
    for t in store.q("SELECT id, kind, ref_id, attempts FROM tasks WHERE status='running' AND heartbeat < ?", (cutoff,)):
        if t["attempts"] < MAX_ATTEMPTS:
            n += store.x("UPDATE tasks SET status='queued', worker_id=NULL WHERE id=? AND status='running' AND heartbeat < ?", (t["id"], cutoff))
        else:
            n += store.x("UPDATE tasks SET status='failed', finished=?, error='worker lost' WHERE id=? AND status='running'", (time.time(), t["id"]))
            if t["kind"] == "scan":
                db.mark_interrupted([t["ref_id"]])
            elif t["kind"] == "code_analysis":
                from .services import analysis_service
                analysis_service.mark_lost(t["ref_id"])
            elif t["kind"] == "si_reasoning":
                from .services import reasoning_service
                reasoning_service.mark_lost(t["ref_id"])
            elif t["kind"] == "code_verification":
                from .services import verification_service
                verification_service.mark_lost(t["ref_id"])
    return n


def acquire_lease(name: str, ttl: float = 45.0) -> bool:
    """Leader election: hold `name` for ttl seconds (renew by calling again)."""
    now = time.time()
    store.x("INSERT INTO leases (name, holder, expires) VALUES (?,?,?) ON CONFLICT (name) DO NOTHING", (name, WORKER_ID, now + ttl))
    return store.x("UPDATE leases SET holder=?, expires=? WHERE name=? AND (holder=? OR expires < ?)",
                   (WORKER_ID, now + ttl, name, WORKER_ID, now)) > 0


def stats() -> Dict:
    rows = store.q("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")
    workers = store.q("SELECT DISTINCT worker_id FROM tasks WHERE status='running' AND heartbeat > ?", (time.time() - STALE_S,))
    return {"by_status": {r["status"]: r["n"] for r in rows}, "active_workers": [w["worker_id"] for w in workers]}
