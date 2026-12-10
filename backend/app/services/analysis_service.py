"""Code analysis orchestration: CLI snapshots and server-side clones, on workers through the task queue.

  start()  API node: checks (scope, plan, snapshot ownership and single use) and records a `code_analyses` row.
  dispatch() then enqueues a `code_analysis` task (CATAPHRACT_ROLE=api) or starts it in-process (role all); it must be
           called on the event loop, so async handlers call start() in a thread and dispatch() themselves.
  run()    worker: prepares the source (extract the snapshot, or check out the configured branch), runs
           codeintel.engine.analyze_tree, restricts the result to the changed files when the scope asks for it, indexes
           the findings, and deletes the snapshot.

A snapshot-based analysis never touches repositories.intel (the console's view of the configured branch); a
server-side analysis updates it exactly as the console's Analyze button does (store_repo_intel).
"""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
import time
from typing import Dict, List, Optional

from fastapi import HTTPException

from .. import background, config, entitlements, findings_index, security, snapshots, store
from . import findings_service

log = logging.getLogger("cataphract.analysis")
SCHEMA = """
CREATE TABLE IF NOT EXISTS code_analyses (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, repo_id TEXT NOT NULL, snapshot_id TEXT, ref TEXT, commit_sha TEXT, branch TEXT,
  scope TEXT NOT NULL, changed_files TEXT, status TEXT NOT NULL, error TEXT, summary TEXT, result TEXT,
  created_by TEXT, via TEXT, created {FLOAT} NOT NULL, started {FLOAT}, finished {FLOAT});
CREATE INDEX IF NOT EXISTS ix_code_analyses_repo ON code_analyses(org_id, repo_id, created)
"""
MAX_CHANGED = 20_000


def options_for(org_id: str, previous: Optional[Dict] = None, worktree: bool = True) -> Dict:
    deep = entitlements.has(org_id, "web.sast_deep")
    from . import reasoning_service
    return {"history": deep and worktree, "custom_rules": findings_service.code_rules(org_id) if deep else [], "previous": previous,
            "assess": True, "model_extensions": reasoning_service.model_for(org_id)}


def _store_assessments(org_id: str, assessments, indexed: Dict, origin: str, repo_id: Optional[str] = None) -> None:
    """SI-S3: persist the engine's assessments for the findings just indexed; SI-S5: then correlate the repository with
    its linked assets and rebuild its attack graph. Never fails the analysis."""
    from . import assessment_service, graph_service
    assessment_service.persist_safe(org_id, assessments, {fp: r["id"] for fp, r in (indexed or {}).items() if r.get("id")}, origin)
    if assessments and repo_id:
        graph_service.refresh_safe(org_id, repo_id)


def previous_intel(org_id: str, repo_id: str) -> Optional[Dict]:
    row = store.q("SELECT intel FROM repositories WHERE id=? AND org_id=?", (repo_id, org_id), one=True)
    return (store.jload(row["intel"], {}) or {}).get("code_findings") if row and row["intel"] else None


def store_repo_intel(org_id: str, repo: Dict, intel: Dict, origin: str) -> Dict:
    """Index, plan-gate and store a server-side analysis of the repository's configured branch (console and CLI)."""
    cf = intel.get("code_findings") or {}
    assessments = cf.pop("assessments", None)
    complete = (intel.get("branch") or "") == (repo.get("default_branch") or "")
    try:
        indexed = findings_index.ingest_code(org_id, repo["id"], cf.get("findings") or [], intel.get("commit") or "", origin, complete)
        _store_assessments(org_id, assessments, indexed, origin, repo["id"])
    except Exception:  # the index is derived data; never lose the analysis over it
        log.exception("indexing analysis of %s failed", repo["id"])
    if not entitlements.has(org_id, "web.iac_scan"):   # plan gate: the scan ran with the analysis, the results are withheld
        intel["iac"] = {"files": 0, "by_kind": {}, "findings": [], "counts": {}, "not_in_plan": True}
    findings_service.gate_code_findings(org_id, intel)
    store.x("UPDATE repositories SET intel=? WHERE id=?", (json.dumps(intel), repo["id"]))
    return intel


# ------------------------------------------------------------------ start (API node)
def _clean_paths(paths: Optional[List[str]]) -> Optional[List[str]]:
    if paths is None:
        return None
    if len(paths) > MAX_CHANGED:
        raise HTTPException(400, f"At most {MAX_CHANGED} changed files")
    out = []
    for p in paths:
        try:
            out.append(snapshots.check_name(p))
        except snapshots.SnapshotError:
            raise HTTPException(400, f"Invalid changed-file path: {str(p)[:200]}")
    return sorted(set(out))


def start(p: security.Principal, repo: Dict, snapshot_id: Optional[str], ref: Optional[str], changed_files: Optional[List[str]],
          ip: str) -> Dict:
    from .remediation_service import audit_via
    entitlements.require(p.org_id, "web.sast")
    if bool(snapshot_id) == bool(ref):
        raise HTTPException(400, "Give exactly one of snapshot_id or ref")
    changed = _clean_paths(changed_files)
    snap = None
    if snapshot_id:
        snap = snapshots.load(p.org_id, snapshot_id)
        if not snap or snap["repo_id"] != repo["id"]:
            raise HTTPException(404, "Snapshot not found")
        if snap["deleted"]:
            raise HTTPException(410, "This snapshot was already analysed and deleted; upload a new one")
        # Single use: a snapshot is analysed once, then deleted.
        if not store.x("UPDATE snapshots SET used=1 WHERE id=? AND org_id=? AND used=0", (snap["id"], p.org_id)):
            raise HTTPException(409, "This snapshot is already being analysed")
        scope, branch, commit = snap["scope"], snap["branch"], snap["head_commit"]
    else:
        if ref != "default":
            raise HTTPException(400, "ref must be 'default' (the project's configured branch)")
        if repo["provider"] == "cli":
            raise HTTPException(400, "This project has no server-side clone; upload a snapshot with `cataphract scan`")
        if store.q("SELECT 1 AS x FROM code_analyses WHERE org_id=? AND repo_id=? AND ref IS NOT NULL AND status IN ('queued','running')",
                   (p.org_id, repo["id"]), one=True):
            raise HTTPException(409, "An analysis of this repository's branch is already running")
        scope, branch, commit = "full", repo.get("branch") or repo.get("default_branch"), None
    aid = store.new_id("ana")
    via = audit_via(p)
    store.x("""INSERT INTO code_analyses (id, org_id, repo_id, snapshot_id, ref, commit_sha, branch, scope, changed_files, status,
               created_by, via, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (aid, p.org_id, repo["id"], snap["id"] if snap else None, ref, commit, branch, scope,
             json.dumps(changed) if changed is not None else None, "queued", p.user_id, via["via"], time.time()))
    store.audit(p.org_id, p.user_id, "analysis.started", repo["full_name"],
                {**via, "analysis": aid, "scope": scope, "snapshot": snap["id"] if snap else None, "ref": ref}, ip)
    return load(p.org_id, aid)


def dispatch(org_id: str, aid: str):
    """Hand a recorded analysis to a worker. Call from the event loop: in single-process mode it starts a task there."""
    from .. import taskqueue
    if taskqueue.distributed():
        taskqueue.enqueue("code_analysis", org_id, aid, {})
    else:
        background.spawn(run(org_id, aid))


def mark_lost(aid: str):
    """The task queue gave up on this analysis (its worker stopped twice): fail it and delete its snapshot."""
    row = store.q("SELECT org_id, snapshot_id FROM code_analyses WHERE id=? AND status IN ('queued','running')", (aid,), one=True)
    if not row:
        return
    store.x("UPDATE code_analyses SET status='failed', error='worker lost', finished=? WHERE id=?", (time.time(), aid))
    snap = snapshots.load(row["org_id"], row["snapshot_id"]) if row["snapshot_id"] else None
    if snap and not snap["deleted"]:
        snapshots.delete(snap, "analysis lost")


def recover():
    """Single-process mode: analyses that were running when the process stopped cannot finish. Their snapshots are
    deleted now rather than at the 7-day expiry: nothing will ever read them."""
    stuck = store.q("SELECT id, org_id, snapshot_id FROM code_analyses WHERE status IN ('queued','running')")
    store.x("UPDATE code_analyses SET status='failed', error='interrupted (server restarted)', finished=? WHERE status IN ('queued','running')",
            (time.time(),))
    for a in stuck:
        snap = snapshots.load(a["org_id"], a["snapshot_id"]) if a["snapshot_id"] else None
        if snap and not snap["deleted"]:
            snapshots.delete(snap, "analysis interrupted")


# ------------------------------------------------------------------ run (worker)
async def run(org_id: str, aid: str) -> str:
    row = store.q("SELECT * FROM code_analyses WHERE id=? AND org_id=?", (aid, org_id), one=True)
    if not row or row["status"] not in ("queued", "running"):
        return "done"
    store.x("UPDATE code_analyses SET status='running', started=? WHERE id=?", (time.time(), aid))
    from ..repos import providers
    repo = providers.load_repo(org_id, row["repo_id"])
    snap = snapshots.load(org_id, row["snapshot_id"]) if row["snapshot_id"] else None
    try:
        if not repo:
            raise RuntimeError("the project was deleted")
        result = await asyncio.to_thread(_analyze, org_id, repo, row, snap)
        summary = result.pop("_summary")
        store.x("UPDATE code_analyses SET status='completed', finished=?, commit_sha=COALESCE(?, commit_sha), summary=?, result=? WHERE id=?",
                (time.time(), result.get("commit"), json.dumps(summary), json.dumps(result, default=str), aid))
        store.audit(org_id, row["created_by"], "analysis.completed", repo["full_name"],
                    {"via": row["via"], "analysis": aid, "findings": summary.get("total"), "new": summary.get("new")})
        return "done"
    except Exception as e:
        from ..repos import gitops
        msg = str(e) if isinstance(e, (providers.ProviderError, gitops.GitError, snapshots.SnapshotError)) else f"{type(e).__name__}"
        log.exception("analysis %s failed", aid)
        store.x("UPDATE code_analyses SET status='failed', finished=?, error=? WHERE id=?", (time.time(), msg[:500], aid))
        return "failed"
    finally:
        if snap:
            await asyncio.to_thread(snapshots.delete, snap)


def _analyze(org_id: str, repo: Dict, row: Dict, snap: Optional[Dict]) -> Dict:
    from ..codeintel import engine
    changed = store.jload(row["changed_files"], None) if row["changed_files"] else None
    if snap is None:  # server-side clone of the configured branch, exactly as the console analyses it
        intel = engine.analyze_branch(repo, options_for(org_id, previous_intel(org_id, repo["id"])))
        cf = intel.get("code_findings") or {}
        findings = cf.get("findings") or []
        store_repo_intel(org_id, repo, intel, row["id"])
        return _result(findings, cf, "full", intel.get("commit"), intel.get("branch"), None, None)
    work = config.WORK_DIR / org_id / f"snap-{row['id']}"
    shutil.rmtree(work, ignore_errors=True)
    try:
        files = snapshots.extract(snap, work)
        opts = {**options_for(org_id, worktree=False), "tree_complete": snap["scope"] == "full"}   # partial uploads never prove absence
        intel = engine.analyze_tree(work, opts, commit=snap["head_commit"], branch=snap["branch"])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    cf = intel.get("code_findings") or {}
    assessments = cf.pop("assessments", None)
    findings = cf.get("findings") or []
    if changed is not None:
        wanted = set(changed)
        findings = [f for f in findings if f.get("file") in wanted]
    complete = snap["scope"] == "full" and changed is None and bool(snap["branch"]) and snap["branch"] == repo.get("default_branch")
    indexed = findings_index.ingest_code(org_id, repo["id"], findings, snap["head_commit"] or "", row["id"], complete)
    _store_assessments(org_id, assessments, indexed, row["id"], repo["id"])
    limited = snap["scope"] != "full"
    return _result(findings, cf, snap["scope"], snap["head_commit"], snap["branch"], len(files), limited)


def _result(findings: List[Dict], cf: Dict, scope: str, commit, branch, files: Optional[int], limited: Optional[bool]) -> Dict:
    from ..codeintel.code_findings import summarize
    s = summarize(findings)
    s["new"] = sum(1 for f in findings if f.get("baseline") in ("new", "reopened"))
    return {"findings": findings, "scope": scope, "commit": commit, "branch": branch, "files_analyzed": files,
            "limited_to_uploaded_files": bool(limited), "engines": cf.get("engines"), "errors": cf.get("errors") or [],
            "duration_s": cf.get("duration_s"), "_summary": s}


# ------------------------------------------------------------------ read
def load(org_id: str, aid: str) -> Dict:
    row = store.q("SELECT * FROM code_analyses WHERE id=? AND org_id=?", ((aid or "")[:40], org_id), one=True)
    if not row:
        raise HTTPException(404, "Analysis not found")
    return public(row)


def public(row: Dict) -> Dict:
    out = {"id": row["id"], "project": row["repo_id"], "status": row["status"], "scope": row["scope"], "snapshot": row["snapshot_id"],
           "ref": row["ref"], "commit": row["commit_sha"], "branch": row["branch"], "error": row["error"], "created": row["created"],
           "started": row["started"], "finished": row["finished"], "summary": store.jload(row["summary"], None)}
    if row["status"] == "completed":
        res = store.jload(row["result"], {}) or {}
        visible, notes = findings_service.gate_list(row["org_id"], res.get("findings") or [])
        res["findings"] = visible
        res.update(notes)
        if notes:
            from ..codeintel.code_findings import summarize
            s = summarize(visible)
            s["new"] = sum(1 for f in visible if f.get("baseline") in ("new", "reopened"))
            out["summary"] = s
        out["result"] = res
    return out
