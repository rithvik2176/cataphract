"""Database adapter: SQLite (default, single node) or PostgreSQL (CATAPHRACT_DATABASE_URL).

All application SQL is written in one portable dialect:
  * `?` placeholders (translated to %s for PostgreSQL)
  * upserts via `INSERT ... ON CONFLICT (...) DO UPDATE SET col = excluded.col`
    (supported by SQLite >= 3.24 and PostgreSQL)
  * DDL type tokens {ID_PK} {BYTES} {FLOAT} rendered per dialect
Rows are always returned as plain dicts.
"""
from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Sequence

from . import config


class Database:
    def __init__(self, url: str = ""):
        self.url = url
        self.dialect = "postgres" if url.startswith(("postgres://", "postgresql://")) else "sqlite"
        self._lock = threading.RLock()
        self._tx = threading.local()   # .conn while this thread is inside transaction()
        if self.dialect == "postgres":
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
            self.pool = ConnectionPool(url, min_size=1, max_size=int(config.DB_POOL_SIZE), open=True,
                                       kwargs={"autocommit": True, "row_factory": dict_row})
        else:
            config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=5000")

    # ------------------------------------------------------------ SQL translation
    def sql(self, q: str) -> str:
        if self.dialect == "postgres":
            return q.replace("%", "%%").replace("?", "%s")
        return q

    def ddl(self, q: str) -> str:
        if self.dialect == "postgres":
            return q.replace("{ID_PK}", "BIGSERIAL PRIMARY KEY").replace("{BYTES}", "BYTEA").replace("{FLOAT}", "DOUBLE PRECISION")
        return q.replace("{ID_PK}", "INTEGER PRIMARY KEY AUTOINCREMENT").replace("{BYTES}", "BLOB").replace("{FLOAT}", "REAL")

    # ------------------------------------------------------------ execution
    @contextlib.contextmanager
    def transaction(self):
        """Everything this thread runs inside the block commits together, or not at all when it raises. Nested blocks
        join the outer one. Never await inside: the transaction belongs to the thread, not to the task."""
        if getattr(self._tx, "conn", None) is not None:
            yield
            return
        if self.dialect == "postgres":
            with self.pool.connection() as c, c.transaction():
                self._tx.conn = c
                try:
                    yield
                finally:
                    self._tx.conn = None
            return
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            self._tx.conn = self.conn
            try:
                yield
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise
            finally:
                self._tx.conn = None

    def _pg(self):
        """This thread's transaction, or a connection of its own for one statement."""
        c = getattr(self._tx, "conn", None)
        return contextlib.nullcontext(c) if c is not None else self.pool.connection()

    def _commit(self):
        if getattr(self._tx, "conn", None) is None:
            self.conn.commit()

    def query(self, q: str, args: Sequence[Any] = ()) -> List[Dict]:
        if self.dialect == "postgres":
            with self._pg() as c:
                cur = c.execute(self.sql(q), tuple(args))
                rows = cur.fetchall() if cur.description else []
            return [dict(r) for r in rows]
        with self._lock:
            rows = self.conn.execute(q, tuple(args)).fetchall()
        return [dict(r) for r in rows]

    def execute(self, q: str, args: Sequence[Any] = ()) -> int:
        if self.dialect == "postgres":
            with self._pg() as c:
                return c.execute(self.sql(q), tuple(args)).rowcount
        with self._lock:
            cur = self.conn.execute(q, tuple(args))
            self._commit()
            return cur.rowcount

    def executemany(self, q: str, rows: Sequence[Sequence[Any]]) -> None:
        """Run one statement for many parameter rows in a single transaction."""
        rows = [tuple(r) for r in rows]
        if not rows:
            return
        if self.dialect == "postgres":
            with self._pg() as c:
                with c.transaction():
                    with c.cursor() as cur:
                        cur.executemany(self.sql(q), rows)
            return
        with self._lock:
            try:
                self.conn.executemany(q, rows)
                self._commit()
            except Exception:
                if getattr(self._tx, "conn", None) is None:
                    self.conn.rollback()
                raise

    def script(self, ddl: str):
        for stmt in [s.strip() for s in self.ddl(ddl).split(";") if s.strip()]:
            if self.dialect == "postgres":
                with self.pool.connection() as c:
                    c.execute(stmt)
            else:
                with self._lock:
                    self.conn.execute(stmt)
                    self.conn.commit()

    def columns(self, table: str) -> set:
        if self.dialect == "postgres":
            return {r["column_name"] for r in self.query(
                "SELECT column_name FROM information_schema.columns WHERE table_name = ?", (table,))}
        return {r["name"] for r in self.query(f"PRAGMA table_info({table})")}

    def add_column(self, table: str, coldef: str):
        name = coldef.split()[0]
        if name not in self.columns(table):
            self.execute(self.ddl(f"ALTER TABLE {table} ADD COLUMN {coldef}"))

    def ping(self) -> bool:
        return bool(self.query("SELECT 1 AS ok"))

    def close(self):
        if self.dialect == "postgres":
            self.pool.close()
        else:
            self.conn.close()


_db: Optional[Database] = None
_init_lock = threading.Lock()


def database() -> Database:
    global _db
    with _init_lock:
        if _db is None:
            _db = Database(config.DATABASE_URL)
            _db.script("""CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY, target TEXT, status TEXT, created {FLOAT}, finished {FLOAT},
                summary TEXT, doc TEXT, org_id TEXT)""")
            _db.add_column("scans", "org_id TEXT")
            _db.add_column("scans", "asset_id TEXT")
            _db.add_column("scans", "division TEXT")
    return _db


def db() -> Database:  # backwards-compatible accessor
    return database()


# ------------------------------------------------------------------ scans
def save(doc: Dict):
    database().execute(
        """INSERT INTO scans (id, target, status, created, finished, summary, doc, org_id, asset_id, division) VALUES (?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT (id) DO UPDATE SET target=excluded.target, status=excluded.status, finished=excluded.finished,
           summary=excluded.summary, doc=excluded.doc, org_id=excluded.org_id, asset_id=excluded.asset_id, division=excluded.division""",
        (doc["id"], doc["target"], doc["status"], doc["created"], doc.get("finished"),
         json.dumps(doc.get("summary") or {}), json.dumps(doc), doc.get("org_id"), doc.get("asset_id"), doc.get("division")))


def get(scan_id: str, org_id: str) -> Optional[Dict]:
    rows = database().query("SELECT doc FROM scans WHERE id=? AND org_id=?", (scan_id, org_id))
    return json.loads(rows[0]["doc"]) if rows else None


def list_scans(org_id: str, limit: int = 200) -> List[Dict]:
    rows = database().query("SELECT id, target, status, created, finished, summary, division FROM scans WHERE org_id=? ORDER BY created DESC LIMIT ?",
                            (org_id, limit))
    return [{"id": r["id"], "target": r["target"], "status": r["status"], "created": r["created"], "division": r["division"],
             "finished": r["finished"], "summary": json.loads(r["summary"] or "{}")} for r in rows]


def delete(scan_id: str, org_id: str) -> bool:
    return database().execute("DELETE FROM scans WHERE id=? AND org_id=?", (scan_id, org_id)) > 0


def fail_scan(scan_id: str, error: str) -> Optional[Dict[str, Any]]:
    """Close one scan whose worker is gone. Returns its document, or None when it had already ended."""
    r = database().query("SELECT doc FROM scans WHERE id=? AND status IN ('queued','running')", (scan_id,))
    if not r:
        return None
    d = json.loads(r[0]["doc"])
    d.update(status="failed", phase="failed", error=error, finished=time.time())
    n = database().execute("UPDATE scans SET status='failed', finished=?, doc=? WHERE id=? AND status IN ('queued','running')",
                           (d["finished"], json.dumps(d), scan_id))
    return d if n else None


def mark_interrupted(only_ids: Optional[List[str]] = None):
    """Mark scans that were running when their process died as failed."""
    rows = database().query("SELECT id, doc FROM scans WHERE status IN ('queued','running')")
    for r in rows:
        if only_ids is not None and r["id"] not in only_ids:
            continue
        d = json.loads(r["doc"])
        d["status"] = "failed"
        d["error"] = "Scan interrupted (worker stopped)"
        database().execute("UPDATE scans SET status='failed', doc=? WHERE id=?", (json.dumps(d), r["id"]))
