"""Fix verification on the live target.

A retest re-runs only the check family that produced a finding (its OWASP module, or the API scan for API findings)
against the original target with the original scan's settings, then looks for the finding's *stable fingerprint*
(check | path | parameter) in the new results:
  fixed               the module completed and the fingerprint is gone
  still_reproducible  the fingerprint is present again (as confirmed or potential)
  inconclusive        the module did not complete (budget, error, cancellation) or the target was unreachable
The original scan, its evidence and the remediation job are never modified; every verification is its own record
linked to the finding, the retest scan and (optionally) the remediation job. A "fixed" result also closes the
finding in any monitor that tracks it.
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Dict, List, Optional

from fastapi import HTTPException

from . import coverage, db, store

SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_verifications (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, scan_id TEXT NOT NULL, finding_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
  job_id TEXT, retest_scan_id TEXT, status TEXT NOT NULL, result TEXT, detail TEXT, created {FLOAT} NOT NULL, finished {FLOAT},
  created_by TEXT);
CREATE INDEX IF NOT EXISTS ix_verif_finding ON finding_verifications(org_id, fingerprint, created)
"""
POLL_S = 3
MAX_WAIT_S = 3600


def init():
    db.database().script(SCHEMA)


def _finding(doc: Dict, finding_id: str) -> Optional[Dict]:
    return next((f for f in doc.get("findings") or [] if f.get("id") == finding_id), None)


def retest_config(doc: Dict, finding: Dict):
    """The original scan's configuration narrowed to the finding's check family (credentials come from the caller)."""
    from .models import ScanConfig
    cfg = dict(doc.get("config") or {})
    cfg.pop("custom_headers", None)
    cfg.pop("login", None)   # its password is redacted in stored configs
    # Stored configs are redacted: identity headers read "[redacted]". Never replay them.
    cfg.pop("identities", None)
    cfg.pop("role_rules", None)
    if str(finding.get("check_id", "")).startswith("SIM-"):
        # Simulation findings are proven by comparing several test identities; a single-session module retest
        # cannot reproduce them and would wrongly report them fixed.
        raise HTTPException(400, "Attack-simulation findings are verified by re-running a scan of this asset with the "
                                 "same test identities (config.identities).")
    if (finding.get("evidence") or {}).get("identity"):
        raise HTTPException(400, "This finding was found signed in as a test identity, on a page the scan's own session does not reach; "
                                 "verify it by re-running a scan of this asset with the same test identities.")
    if doc.get("kind") == "api":
        raise HTTPException(400, "API findings are verified by re-running the API scan with its specification and identities; "
                                 "start a new API scan of this asset.")
    if doc.get("kind") == "llm":
        raise HTTPException(400, "AI findings are verified by re-running the AI assessment with its endpoint configuration.")
    if coverage.tool_of(finding.get("check_id")):
        # The module of the same category never reports these, so it finishing without them would read as "fixed".
        raise HTTPException(400, "This finding came from a supplementary tool (Nuclei or the browser) and cannot be retested in "
                                 "isolation; run a new scan of this asset instead.")
    mod = finding.get("owasp")
    if mod not in ("A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"):
        raise HTTPException(400, "This finding came from a supplementary tool and cannot be retested in isolation")
    cfg.update(modules=[mod], api=None, llm=None)
    return ScanConfig.model_validate(cfg)


def start(org_id: str, user_id: str, scan_id: str, finding_id: str, headers: Dict[str, str], job_id: Optional[str] = None) -> Dict:
    from . import assets, entitlements
    from .orchestrator import get_manager
    from .scan_gate import plan_scan
    doc = db.get(scan_id, org_id)
    if not doc:
        raise HTTPException(404, "Scan not found")
    f = _finding(doc, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if f.get("status") not in ("confirmed", "potential"):
        raise HTTPException(400, "Only confirmed or potential findings can be retested")
    if store.q("SELECT 1 AS x FROM finding_verifications WHERE org_id=? AND fingerprint=? AND status IN ('queued','running')",
               (org_id, f["fingerprint"]), one=True):
        raise HTTPException(409, "A retest of this finding is already running")
    cfg = retest_config(doc, f)
    if headers:
        object.__setattr__(cfg, "custom_headers", headers)
    profile = "authenticated" if headers else ("basic" if f["owasp"] in ("A02", "A03", "A04", "A06", "A08") else "advanced")
    plan = plan_scan(org_id, cfg, profile)
    if f["owasp"] not in cfg.modules:   # the plan downgraded the profile below what the finding needs
        raise HTTPException(402, "Your plan's scan depth no longer includes the check that found this issue.")
    asset = assets.resolve_for_scan(org_id, user_id, plan["asset_kind"], doc["target"], plan["op"])
    charged = entitlements.spend(org_id, plan["op"], ref=f"retest:{finding_id}", user_id=user_id)
    vid = store.new_id("ver")
    scan = get_manager().start(doc["target"], cfg, org_id, user_id, meta={"asset_id": asset["id"], "division": "web",
                                                                         "profile": plan["profile"], "credits": charged,
                                                                         "features": plan.get("features"),
                                                                         "retest_of": {"scan": scan_id, "finding": finding_id}})
    entitlements.count_scan(org_id, "web")
    store.x("""INSERT INTO finding_verifications (id, org_id, scan_id, finding_id, fingerprint, job_id, retest_scan_id, status, created, created_by)
               VALUES (?,?,?,?,?,?,?,?,?,?)""", (vid, org_id, scan_id, finding_id, f["fingerprint"], job_id, scan.id, "running", time.time(), user_id))
    store.audit(org_id, user_id, "finding.retest_started", f.get("check_id", ""), {"verification": vid, "scan": scan.id, "job": job_id})
    asyncio.get_running_loop().create_task(watch(org_id, vid))
    return get(org_id, vid)


def judge(original: Dict, retest: Dict) -> Dict:
    """Pure decision: is the original finding still reproducible in the retest scan?"""
    fp, mod = original["fingerprint"], original.get("owasp")
    m = next((x for x in retest.get("modules") or [] if x.get("id") == mod), {})
    again = next((x for x in retest.get("findings") or [] if x.get("fingerprint") == fp and x.get("status") in ("confirmed", "potential")), None)
    if retest.get("status") != "completed":
        return {"result": "inconclusive", "detail": f"Retest scan {retest.get('status')}: {retest.get('error') or 'did not complete'}"}
    if again:
        return {"result": "still_reproducible", "detail": f"The same issue was found again ({again['status']}).",
                "evidence": again.get("evidence"), "retest_finding": again.get("id")}
    if m.get("status") != "completed":
        return {"result": "inconclusive", "detail": f"The {mod} checks did not complete ({m.get('status')}: {m.get('error') or 'n/a'})."}
    return {"result": "fixed", "detail": f"The {mod} checks completed against the live target and the issue was not found."}


async def watch(org_id: str, vid: str):
    """Wait (by polling the database, so it works whether the scan runs here or on a worker) and record the verdict."""
    v = store.q("SELECT * FROM finding_verifications WHERE id=? AND org_id=?", (vid, org_id), one=True)
    end = time.time() + MAX_WAIT_S
    retest = None
    while time.time() < end:
        retest = db.get(v["retest_scan_id"], org_id)
        if retest and retest.get("status") in ("completed", "failed", "cancelled"):
            break
        await asyncio.sleep(POLL_S)
    _settle(v, retest)


def _settle(v: Dict, retest: Optional[Dict]):
    original = _finding(db.get(v["scan_id"], v["org_id"]) or {}, v["finding_id"]) or {"fingerprint": v["fingerprint"]}
    finish(v["org_id"], v["id"], judge(original, retest or {"status": "timeout"}))


def settle_finished(now: Optional[float] = None) -> int:
    """Record the verdict of retests nobody is watching any more. watch() runs on the web node that started the retest;
    if that node restarted, the retest would stay "running" and block every later retest of the same finding."""
    now, n = now or time.time(), 0
    for v in store.q("SELECT * FROM finding_verifications WHERE status='running' AND retest_scan_id IS NOT NULL AND created < ?", (now - 60,)):
        retest = db.get(v["retest_scan_id"], v["org_id"])
        ended = retest and retest.get("status") in ("completed", "failed", "cancelled")
        if ended or not retest or v["created"] < now - MAX_WAIT_S - 60:
            _settle(v, retest if ended else None)
            n += 1
    return n


def finish(org_id: str, vid: str, verdict: Dict):
    v = store.q("SELECT * FROM finding_verifications WHERE id=? AND org_id=?", (vid, org_id), one=True)
    if not store.x("UPDATE finding_verifications SET status='completed', result=?, detail=?, finished=? WHERE id=? AND status='running'",
                   (verdict["result"], json.dumps(verdict, default=str)[:20000], time.time(), vid)):
        return  # already recorded
    if verdict["result"] == "fixed":   # close it in every monitor that tracks this finding
        store.x("UPDATE finding_state SET status='fixed', fixed_at=? WHERE org_id=? AND fingerprint=? AND status='open'",
                (time.time(), org_id, v["fingerprint"]))
        if v.get("finding_index_id"):  # started from the CLI: close it in the finding index too
            store.x("UPDATE findings SET status='fixed', fixed_at=? WHERE id=? AND org_id=? AND status='open'",
                    (time.time(), v["finding_index_id"], org_id))
    store.audit(org_id, v["created_by"], f"finding.retest_{verdict['result']}", v["fingerprint"],
                {"verification": vid, "job": v["job_id"], "retest_scan": v["retest_scan_id"]})


def _out(r: Dict) -> Dict:
    return {**{k: r[k] for k in ("id", "scan_id", "finding_id", "fingerprint", "job_id", "retest_scan_id", "status", "result",
                                  "created", "finished")}, "detail": store.jload(r["detail"], {})}


def get(org_id: str, vid: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM finding_verifications WHERE id=? AND org_id=?", (vid, org_id), one=True)
    return _out(r) if r else None


def history(org_id: str, fingerprint: str) -> List[Dict]:
    return [_out(r) for r in store.q("SELECT * FROM finding_verifications WHERE org_id=? AND fingerprint=? ORDER BY created DESC LIMIT 50",
                                     (org_id, fingerprint))]


def recover():
    """Retests watched in-process and interrupted by a restart are re-watched (their scans may have finished)."""
    for r in store.q("SELECT id, org_id FROM finding_verifications WHERE status='running' AND retest_scan_id IS NOT NULL"):
        try:
            asyncio.get_running_loop().create_task(watch(r["org_id"], r["id"]))
        except RuntimeError:
            break
