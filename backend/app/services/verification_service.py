"""Independent verification of fixes (PHASE4_CLI_DESIGN.md, phase E; fixes P9).

Web findings: the existing live retest (verify.py). Code and dependency findings: the code as it is now (an uploaded
snapshot, or the project's server-side clone) is re-analysed, and, when the sandbox runner is configured and the
upload is the whole project, the fix's generated regression test is run there. Verdicts:

  fixed               the finding's file is gone, or re-analysis no longer reports it (same fingerprint, or the same
                      rule a few lines away), and the regression test (if run) passes
  still_reproducible  re-analysis reports it again, or the regression test fails
  inconclusive        the evidence cannot decide: the analysis failed, a taint finding was checked on a partial upload
                      (its data flow can cross files), or a dependency's new version cannot be compared

Every verification is its own record in finding_verifications (shared with web retests). A `fixed` verdict closes the
finding in the index; nothing else changes it.
"""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
import time
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import HTTPException

from .. import background, config, security, snapshots, store
from .remediation_service import audit_via

log = logging.getLogger("cataphract.verification")
NEAR_LINES = 15


def start(p: security.Principal, finding: Dict, snapshot_id: Optional[str], ip: str = "") -> Dict:
    from .. import verify
    if p.auth_method == "api_key":
        raise HTTPException(403, "Organization API keys can read verifications but not start them")
    if finding["source"] == "web":
        d = finding.get("detail") or {}
        if not finding.get("last_ref") or not d.get("id"):
            raise HTTPException(409, "This web finding has no scan to retest")
        v = verify.start(p.org_id, p.user_id, finding["last_ref"], d["id"], {}, None)
        store.x("UPDATE finding_verifications SET source='web', finding_index_id=?, via=? WHERE id=?",
                (finding["id"], audit_via(p)["via"], v["id"]))
        return get(p.org_id, v["id"])
    from ..repos import providers
    repo = providers.load_repo(p.org_id, finding.get("project") or "")
    if not repo:
        raise HTTPException(404, "Project not found")
    snap = None
    if snapshot_id:
        snap = snapshots.load(p.org_id, snapshot_id)
        if not snap or snap["repo_id"] != repo["id"]:
            raise HTTPException(404, "Snapshot not found")
        if snap["deleted"] or not store.x("UPDATE snapshots SET used=1 WHERE id=? AND org_id=? AND used=0", (snap["id"], p.org_id)):
            raise HTTPException(409, "This snapshot was already used; upload a new one")
    elif repo["provider"] == "cli":
        raise HTTPException(412, "This project has no server-side clone: upload the current code to verify (`cataphract verify`)")
    vid = store.new_id("ver")
    store.x("""INSERT INTO finding_verifications (id, org_id, scan_id, finding_id, fingerprint, status, created, created_by, source,
               finding_index_id, snapshot_id, via) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (vid, p.org_id, "", finding["id"], (finding.get("detail") or {}).get("fingerprint") or finding["id"], "running", time.time(),
             p.user_id, finding["source"], finding["id"], snap["id"] if snap else None, audit_via(p)["via"]))
    store.audit(p.org_id, p.user_id, "verification.started", repo["full_name"],
                {"verification": vid, "finding": finding["id"], "snapshot": snap["id"] if snap else None, **audit_via(p)}, ip)
    return get(p.org_id, vid)


def dispatch(org_id: str, vid: str):
    """Call on the event loop: queued for a worker (role api), or started here (role all)."""
    from .. import taskqueue
    if taskqueue.distributed():
        taskqueue.enqueue("code_verification", org_id, vid, {})
    else:
        background.spawn(run(org_id, vid))


async def run(org_id: str, vid: str) -> str:
    v = store.q("SELECT * FROM finding_verifications WHERE id=? AND org_id=?", (vid, org_id), one=True)
    if not v or v["status"] != "running":
        return "done"
    snap = snapshots.load(org_id, v["snapshot_id"]) if v["snapshot_id"] else None
    try:
        verdict = await asyncio.to_thread(_verify, org_id, v, snap)
    except Exception as e:  # a verification that could not run decides nothing
        log.exception("verification %s failed", vid)
        verdict = {"result": "inconclusive", "detail": f"The verification could not run ({type(e).__name__})."}
    finally:
        if snap:
            await asyncio.to_thread(snapshots.delete, snap, "verification finished")
    finish(org_id, v, verdict)
    return "done"


def _verify(org_id: str, v: Dict, snap: Optional[Dict]) -> Dict:
    from ..codeintel import engine
    row = store.q("SELECT * FROM findings WHERE id=? AND org_id=?", (v["finding_index_id"], org_id), one=True)
    if not row:
        return {"result": "inconclusive", "detail": "The finding no longer exists in the index."}
    detail = store.jload(row["detail"], {}) or {}
    work = config.WORK_DIR / org_id / f"verify-{v['id']}"
    shutil.rmtree(work, ignore_errors=True)
    try:
        if snap:
            snapshots.extract(snap, work)
            scope = snap["scope"]
        else:
            from ..repos import providers
            repo = providers.load_repo(org_id, row["repo_id"])
            return _judge_branch(org_id, row, detail, engine.analyze_branch(repo, {"history": False}) if repo else None)
        if row["source"] == "dep":
            return _judge_dep(work, detail)
        return _judge_code(work, row, detail, scope, engine.analyze_tree(work, {"history": False}))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _matches(findings: List[Dict], detail: Dict) -> Optional[Dict]:
    fp, rule, file, line = detail.get("fingerprint"), detail.get("rule") or detail.get("check_id"), detail.get("file"), int(detail.get("line") or 0)
    for f in findings:
        if f.get("fingerprint") == fp:
            return f
    for f in findings:  # the code moved: same rule in the same file, a few lines away
        if f.get("file") == file and (f.get("rule") or f.get("check_id")) == rule and abs(int(f.get("line") or 0) - line) <= NEAR_LINES:
            return f
    return None


def _judge_code(root: Path, row: Dict, detail: Dict, scope: str, intel: Dict) -> Dict:
    file = detail.get("file")
    findings = (intel.get("code_findings") or {}).get("findings") or []
    if not (root / file).is_file():
        if scope != "full":
            return {"result": "inconclusive", "detail": f"{file} was not uploaded, so it was not checked."}
        return {"result": "fixed", "detail": f"{file} is no longer in the project."}
    again = _matches(findings, detail)
    if again:
        return {"result": "still_reproducible", "detail": f"Re-analysis still reports it at {again['file']}:{again.get('line')}.",
                "match": {k: again.get(k) for k in ("file", "line", "title", "fingerprint")}}
    engines = set(detail.get("engines") or [detail.get("engine")])
    if "taint" in engines and scope != "full":
        return {"result": "inconclusive", "detail": "This finding's data flow can span files; only the whole project (consent 'full') "
                                                    "can show it is gone."}
    test = _regression_test(root, row, scope)
    if test and test.get("ran"):
        cases = test.get("cases") or {}
        if "error" in cases.values() or not cases:
            return {"result": "fixed", "detail": "Re-analysis no longer reports it. The fix's regression test could not run in the sandbox "
                                                 "(it proves nothing either way).", "regression_test": _brief(test)}
        if not test.get("ok"):
            return {"result": "still_reproducible", "detail": "The fix's regression test fails in the sandbox.", "regression_test": _brief(test)}
        return {"result": "fixed", "detail": "Re-analysis no longer reports it, and the fix's regression test passes in the sandbox.",
                "regression_test": _brief(test)}
    return {"result": "fixed", "detail": f"Re-analysis of {file} no longer reports it." + ("" if scope == "full" else
            " (Only that file was uploaded.)")}


def _regression_test(root: Path, row: Dict, scope: str) -> Optional[Dict]:
    """The generated regression test of the latest job for this finding, run on the sandbox runner when it is in the
    uploaded project. Only the runner: verification never runs customer code anywhere else."""
    from ..remediation import testing
    if scope != "full" or testing.sandbox_mode() != "runner":
        return None
    for r in store.q("SELECT doc FROM jobs WHERE org_id=? ORDER BY created DESC LIMIT 200", (row["org_id"],)):
        d = store.jload(r["doc"], {}) or {}
        gen = ((d.get("tests") or {}).get("generated") or {}).get("path")
        if (d.get("finding") or {}).get("index_id") == row["id"] and gen and (root / gen).is_file():
            return testing.run_tests(root, "pytest", [gen])
    return None


def _brief(t: Dict) -> Dict:
    return {k: t.get(k) for k in ("ran", "ok", "mode", "summary", "runtime")}


def _judge_dep(root: Path, detail: Dict) -> Dict:
    from ..intel import sca
    ev = detail.get("evidence") or {}
    manifest = ev.get("file") or detail.get("url")
    name = (detail.get("parameter") or "").rsplit("@", 1)[0]
    fixed = ev.get("fixed_version")
    if not (root / manifest).is_file():
        return {"result": "inconclusive", "detail": f"{manifest} was not uploaded."}
    deps = [d for d in sca.collect(root)["deps"] if d.get("file") == manifest and d.get("name", "").lower() == name.lower()]
    if not deps:
        return {"result": "fixed", "detail": f"{name} is no longer declared in {manifest}."}
    current = deps[0].get("version") or ""
    if fixed and current and sca._vkey(current) >= sca._vkey(fixed):
        return {"result": "fixed", "detail": f"{name} is now {current}, at or above the fixed version {fixed}."}
    if fixed:
        return {"result": "still_reproducible", "detail": f"{name} is still {current}, below the fixed version {fixed}."}
    return {"result": "inconclusive", "detail": f"{name} is {current}; no fixed version is known to compare with."}


def _judge_branch(org_id: str, row: Dict, detail: Dict, intel: Optional[Dict]) -> Dict:
    if not intel:
        return {"result": "inconclusive", "detail": "The project's repository is not available."}
    findings = (intel.get("code_findings") or {}).get("findings") or []
    again = _matches(findings, detail)
    if again:
        return {"result": "still_reproducible", "detail": f"The configured branch ({intel.get('branch')}) still has it at "
                                                          f"{again['file']}:{again.get('line')}."}
    return {"result": "fixed", "detail": f"Re-analysis of the configured branch ({intel.get('branch')} at "
                                         f"{(intel.get('commit') or '')[:10]}) no longer reports it."}


def finish(org_id: str, v: Dict, verdict: Dict):
    store.x("UPDATE finding_verifications SET status='completed', result=?, detail=?, finished=? WHERE id=?",
            (verdict["result"], json.dumps(verdict, default=str)[:20000], time.time(), v["id"]))
    if verdict["result"] == "fixed" and v.get("finding_index_id"):
        store.x("UPDATE findings SET status='fixed', fixed_at=? WHERE id=? AND org_id=? AND status='open'",
                (time.time(), v["finding_index_id"], org_id))
    store.audit(org_id, v["created_by"], "verification.completed", v["finding_index_id"] or v["fingerprint"],
                {"verification": v["id"], "result": verdict["result"], "via": v.get("via")})


def get(org_id: str, vid: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM finding_verifications WHERE id=? AND org_id=?", ((vid or "")[:40], org_id), one=True)
    if not r:
        return None
    return {"id": r["id"], "finding": r["finding_index_id"] or r["finding_id"], "source": r["source"] or "web", "status": r["status"],
            "result": r["result"], "detail": store.jload(r["detail"], {}), "retest_scan_id": r["retest_scan_id"], "job_id": r["job_id"],
            "created": r["created"], "finished": r["finished"]}


def mark_lost(vid: str):
    """The task queue gave up on this verification (its worker stopped twice)."""
    v = store.q("SELECT * FROM finding_verifications WHERE id=? AND status='running'", (vid,), one=True)
    if v:
        finish(v["org_id"], v, {"result": "inconclusive", "detail": "The worker running this verification stopped."})
        snap = snapshots.load(v["org_id"], v["snapshot_id"]) if v["snapshot_id"] else None
        if snap and not snap["deleted"]:
            snapshots.delete(snap, "verification lost")


def recover():
    """Single-process mode: code verifications interrupted by a restart decide nothing."""
    for r in store.q("SELECT id, org_id, snapshot_id FROM finding_verifications WHERE status='running' AND source IN ('code','dep')"):
        store.x("UPDATE finding_verifications SET status='completed', result='inconclusive', detail=?, finished=? WHERE id=?",
                (json.dumps({"result": "inconclusive", "detail": "Interrupted by a server restart."}), time.time(), r["id"]))
        snap = snapshots.load(r["org_id"], r["snapshot_id"]) if r["snapshot_id"] else None
        if snap and not snap["deleted"]:
            snapshots.delete(snap, "verification interrupted")
