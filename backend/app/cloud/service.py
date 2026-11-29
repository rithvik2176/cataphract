"""Cloud assessment lifecycle: start (queued or in-process), run, persist, compare with the previous assessment."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Dict, List, Optional

from .. import store
from . import aws, checks, graph

log = logging.getLogger("cataphract.cloud")
SCHEMA = """
CREATE TABLE IF NOT EXISTS cloud_assessments (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, asset_id TEXT NOT NULL, status TEXT NOT NULL, categories TEXT NOT NULL,
  created {FLOAT} NOT NULL, started {FLOAT}, finished {FLOAT}, error TEXT, summary TEXT, doc TEXT, created_by TEXT);
CREATE INDEX IF NOT EXISTS ix_cloud_asset ON cloud_assessments(org_id, asset_id, created)
"""
_running: set = set()
SEV = ("critical", "high", "medium", "low", "info")


def init():
    from .. import db
    db.database().script(SCHEMA)


def running(asset_id: str) -> bool:
    from .. import taskqueue
    if taskqueue.distributed():
        return store.q("SELECT 1 AS x FROM cloud_assessments WHERE asset_id=? AND status IN ('queued','running')", (asset_id,), one=True) is not None
    return asset_id in _running


def start(org_id: str, asset: Dict, categories: List[str], user_id: Optional[str]) -> Optional[str]:
    from .. import taskqueue
    if running(asset["id"]):
        return None
    aid = store.new_id("cla")
    store.x("INSERT INTO cloud_assessments (id, org_id, asset_id, status, categories, created, created_by) VALUES (?,?,?,?,?,?,?)",
            (aid, org_id, asset["id"], "queued", json.dumps(categories), time.time(), user_id))
    if taskqueue.distributed():
        taskqueue.enqueue("cloud_assessment", org_id, aid, {"asset_id": asset["id"]})
    else:
        _running.add(asset["id"])
        asyncio.get_running_loop().create_task(run(org_id, aid))
    return aid


async def run(org_id: str, aid: str):
    row = store.q("SELECT * FROM cloud_assessments WHERE id=? AND org_id=?", (aid, org_id), one=True)
    if not row:
        return
    _running.add(row["asset_id"])
    try:
        await asyncio.to_thread(_run_sync, org_id, row)
    finally:
        _running.discard(row["asset_id"])


def _run_sync(org_id: str, row: Dict):
    from .. import assets
    aid, cats = row["id"], json.loads(row["categories"])
    lines: List[str] = []
    store.x("UPDATE cloud_assessments SET status='running', started=? WHERE id=?", (time.time(), aid))
    try:
        asset = assets.get(org_id, row["asset_id"])
        if not asset or asset["archived"]:
            raise aws.CloudError("The cloud account was removed")
        meta = asset["meta"]
        regions = aws.validate_regions(meta.get("regions"))
        session = aws.assume(meta["role_arn"], aws.external_id(org_id), regions[0])
        inv = checks.collect(session, regions, log=lines.append)
        if inv.get("account_id") and inv["account_id"] != meta.get("account_id"):
            raise aws.CloudError("The role now resolves to a different AWS account than the one registered")
        findings = checks.evaluate(inv, [c for c in cats if c in ("posture", "iam")])
        paths = graph.build(inv, findings) if "attack_paths" in cats else []
        prev = previous(org_id, row["asset_id"], aid)
        prev_fps = {f["fingerprint"] for f in (prev or {}).get("doc", {}).get("findings", [])}
        cur_fps = {f["fingerprint"] for f in findings}
        gaps = {k: v for k, v in inv["coverage"].items() if v != "ok"}
        summary = {"severity_counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEV}, "findings": len(findings),
                   "attack_paths": len(paths), "critical_paths": sum(1 for p in paths if p["severity"] == "critical"),
                   "resources": checks.counts(inv), "coverage_gaps": len(gaps), "regions": regions,
                   "changes": {"new": len(cur_fps - prev_fps), "fixed": len(prev_fps - cur_fps)} if prev else None}
        doc = {"findings": findings, "paths": paths, "inventory": checks.strip_inventory(inv), "coverage": inv["coverage"],
               "coverage_gaps": gaps, "log": lines[-200:], "account_id": inv.get("account_id"), "categories": cats,
               "new_fingerprints": sorted(cur_fps - prev_fps) if prev else [], "fixed_fingerprints": sorted(prev_fps - cur_fps) if prev else []}
        store.x("UPDATE cloud_assessments SET status='completed', finished=?, summary=?, doc=? WHERE id=?",
                (time.time(), json.dumps(summary), json.dumps(doc, default=str), aid))
        store.audit(org_id, row.get("created_by"), "cloud.assessment_completed", asset["origin"],
                    {"assessment": aid, "findings": len(findings), "paths": len(paths)})
    except aws.CloudError as e:
        store.x("UPDATE cloud_assessments SET status='failed', finished=?, error=?, doc=? WHERE id=?",
                (time.time(), str(e)[:500], json.dumps({"log": lines[-200:]}), aid))
    except Exception as e:  # pragma: no cover - never leave an assessment running
        log.exception("cloud assessment failed")
        store.x("UPDATE cloud_assessments SET status='failed', finished=?, error=? WHERE id=?",
                (time.time(), f"Internal error ({type(e).__name__})", aid))


def _row(r: Dict, full: bool) -> Dict:
    out = {k: r[k] for k in ("id", "asset_id", "status", "created", "started", "finished", "error")}
    out["categories"] = store.jload(r["categories"], [])
    out["summary"] = store.jload(r["summary"], {})
    if full:
        out["doc"] = store.jload(r["doc"], {})
    return out


def get(org_id: str, aid: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM cloud_assessments WHERE id=? AND org_id=?", (aid, org_id), one=True)
    return _row(r, True) if r else None


def list_for(org_id: str, asset_id: Optional[str] = None, limit: int = 50) -> List[Dict]:
    sql, args = "SELECT * FROM cloud_assessments WHERE org_id=?", [org_id]
    if asset_id:
        sql += " AND asset_id=?"
        args.append(asset_id)
    return [_row(r, False) for r in store.q(sql + " ORDER BY created DESC LIMIT ?", (*args, limit))]


def previous(org_id: str, asset_id: str, before_id: str) -> Optional[Dict]:
    r = store.q("""SELECT * FROM cloud_assessments WHERE org_id=? AND asset_id=? AND status='completed' AND id<>?
                   ORDER BY finished DESC LIMIT 1""", (org_id, asset_id, before_id), one=True)
    return _row(r, True) if r else None
