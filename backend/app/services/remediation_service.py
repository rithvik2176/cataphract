"""Remediation rules shared by the console routes (/api/remediation) and the CLI routes (/api/v1).

Every check that decides whether a principal may start, approve or discard a fix lives here, so the two API surfaces
cannot drift apart. The functions raise HTTPException because both callers are HTTP handlers; nothing here reads the
request beyond the principal and the client address.
"""
from __future__ import annotations

import hashlib
import time
from typing import Dict, Optional
from urllib.parse import urlsplit

from fastapi import HTTPException

from .. import entitlements, security, store
from ..remediation import llm
from ..remediation.orchestrator import get_jobs
from ..repos import gitops, providers
from ..repos import policy as repo_policy


def public(doc: Dict) -> Dict:
    return {k: v for k, v in doc.items() if k != "org_id"}


def _web_finding(org_id: str, scan_id: str, finding_id: str) -> Dict:
    from ..main import scan_doc
    scan = scan_doc(org_id, scan_id)
    finding = next((f for f in scan.get("findings", []) if f["id"] == finding_id), None)
    if not finding:
        raise HTTPException(404, "Finding not found")
    if not finding.get("fingerprint"):
        finding["fingerprint"] = hashlib.sha1(
            f"{finding['check_id']}|{urlsplit(finding.get('url') or '').path}|{finding.get('parameter')}".encode()).hexdigest()[:16]
    return finding


def start(p: security.Principal, scan_id: str, finding_id: str, repo_id: str, branch: Optional[str], ip: str = "") -> Dict:
    """Start a remediation job for a web-scan finding. Order matters: cheap authorization checks before any spend."""
    if not p.can("member"):
        raise HTTPException(403, "Requires member role")
    finding = _web_finding(p.org_id, scan_id, finding_id)
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    if repo["provider"] == "cli":
        raise HTTPException(400, "This project was created from the CLI and has no server-side clone to fix yet")
    pol = repo_policy.get(repo)
    if pol.get("mode") == "suggestion":
        raise HTTPException(403, "This repository's policy is suggestion-only: use the remediation guidance instead of a fix job")
    if not repo_policy.role_allows(p.role, pol["run_min_role"]):
        raise HTTPException(403, f"This repository's policy requires the {pol['run_min_role']} role to start remediation")
    branch = branch or repo.get("branch") or repo.get("default_branch")
    if not branch or branch.startswith("-") or ".." in branch:
        raise HTTPException(400, "Invalid branch")
    entitlements.require(p.org_id, "web.remediation_assisted")
    settings = store.org_settings(p.org_id)
    use_llm = (bool(settings.get("llm_enabled")) and llm.credentials_present() and entitlements.has(p.org_id, "web.remediation_ai")
               and pol["allow_llm"])
    charged = entitlements.spend(p.org_id, "remediation_agent", ref=finding["check_id"], user_id=p.user_id)
    try:
        doc = get_jobs().create(p.org_id, p, repo, scan_id, finding, branch, use_llm)
    except Exception:
        entitlements.refund(p.org_id, "remediation_agent", charged, ref=finding["check_id"])
        raise
    store.audit(p.org_id, p.user_id, "remediation.start", repo["full_name"],
                {"job": doc["id"], "finding": finding["check_id"], "llm": use_llm, **audit_via(p)}, ip)
    return doc


def load(p: security.Principal, job_id: str) -> Dict:
    live = get_jobs().running.get(job_id)
    if live and live["org_id"] == p.org_id:
        return live
    d = store.get_job(p.org_id, job_id)
    if not d:
        raise HTTPException(404, "Job not found")
    return d


def start_finding(p: security.Principal, finding: Dict, snapshot_id: Optional[str], mode: str, ip: str = "") -> Dict:
    """Start an investigation or a fix for a code or dependency finding from the finding index. `finding` is
    findings_service.get() output (already tenancy-scoped and plan-gated). The source is the uploaded snapshot when one
    is given (required for CLI projects, which have no server-side clone), else the repository's server-side clone."""
    from .. import snapshots
    if mode not in ("fix", "investigate"):
        raise HTTPException(400, "mode must be fix or investigate")
    if not p.can("member"):
        raise HTTPException(403, "Requires member role")
    if finding["source"] not in ("code", "dep"):
        raise HTTPException(400, "Fixes for web-scan findings start from the console, where you choose the repository")
    repo = providers.load_repo(p.org_id, finding.get("project") or "")
    if not repo:
        raise HTTPException(404, "Project not found")
    pol = repo_policy.get(repo)
    if mode == "fix" and pol.get("mode") == "suggestion":
        raise HTTPException(403, "This repository's policy is suggestion-only: use `cataphract investigate` for guidance")
    if not repo_policy.role_allows(p.role, pol["run_min_role"]):
        raise HTTPException(403, f"This repository's policy requires the {pol['run_min_role']} role to start remediation")
    source: Dict = {"kind": "clone"}
    if snapshot_id:
        snap = snapshots.load(p.org_id, snapshot_id)
        if not snap or snap["repo_id"] != repo["id"]:
            raise HTTPException(404, "Snapshot not found")
        if snap["scope"] != "full":
            raise HTTPException(400, "A fix needs the whole project: upload a full snapshot (consent 'full')")
        if snap["deleted"] or not store.x("UPDATE snapshots SET used=1 WHERE id=? AND org_id=? AND used=0", (snap["id"], p.org_id)):
            raise HTTPException(409, "This snapshot was already used; upload a new one")
        source = {"kind": "snapshot", "snapshot_id": snap["id"]}
    elif repo["provider"] == "cli":
        raise HTTPException(412, "This project has no server-side clone. The CLI uploads the whole project for a fix, which "
                                 "needs consent 'full': an admin can run `cataphract project init --consent full`.")
    entitlements.require(p.org_id, "web.remediation_assisted")
    d = finding.get("detail") or {}
    norm = {**d, "source": finding["source"], "index_id": finding["id"], "id": finding["id"], "title": finding["title"],
            "severity": finding["severity"], "check_id": finding.get("check_id") or d.get("check_id"),
            "file": (finding.get("location") or {}).get("file") or d.get("file"),
            "line": (finding.get("location") or {}).get("line") or d.get("line")}
    settings = store.org_settings(p.org_id)
    use_llm = (mode == "fix" and bool(settings.get("llm_enabled")) and llm.credentials_present()
               and entitlements.has(p.org_id, "web.remediation_ai") and pol["allow_llm"])
    branch = repo.get("branch") or repo.get("default_branch") or "main"
    charged = entitlements.spend(p.org_id, "remediation_agent", ref=norm.get("check_id") or "finding", user_id=p.user_id)
    try:
        doc = get_jobs().create(p.org_id, p, repo, None, norm, branch, use_llm, mode=mode, source=source)
    except Exception:
        entitlements.refund(p.org_id, "remediation_agent", charged, ref=norm.get("check_id") or "finding")
        raise
    store.audit(p.org_id, p.user_id, "finding.investigated" if mode == "investigate" else "remediation.start", repo["full_name"],
                {"job": doc["id"], "finding": finding["id"], "source": source["kind"], "llm": use_llm, **audit_via(p)}, ip)
    return doc


def _record_approval(p: Optional[security.Principal], doc: Dict, decision: str, base_commit: Optional[str], ip: str,
                     event: str) -> None:
    via = audit_via(p) if p else {"via": "policy"}
    store.x("""INSERT INTO remediation_approvals (id, org_id, job_id, tier, decision, decided_by, via, device_id, base_commit, created)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (store.new_id("apr"), doc["org_id"], doc["id"], (doc.get("tier") or {}).get("tier"), decision,
             p.user_id if p else "policy", via["via"], via.get("device"), base_commit, time.time()))
    store.audit(doc["org_id"], p.user_id if p else None, event, doc.get("repo_name") or "",
                {"job": doc["id"], "tier": (doc.get("tier") or {}).get("tier"), "reasons": (doc.get("tier") or {}).get("reasons"), **via}, ip)


def approve(p: security.Principal, job_id: str, draft: bool = True, ip: str = "", publish: bool = True,
            base_commit: Optional[str] = None) -> Dict:
    """Human approval of a verified patch. The tier decides whether a human may approve at all; then the job is
    published per the repository's delivery policy (console), or marked approved for an apply grant (CLI, or any job
    on uploaded code, which has no branch to publish)."""
    if p.auth_method == "api_key":
        raise HTTPException(403, "Organization API keys cannot approve fixes")
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    if p.auth_method == "cli" and (store.org_settings(p.org_id).get("cli_approvals") or "allowed") == "console_only":
        raise HTTPException(403, "Your organization approves fixes only in the console (Remediation → the job → Approve)")
    doc = load(p, job_id)
    repo = providers.load_repo(p.org_id, doc["repo_id"])
    pol = repo_policy.get(repo) if repo else repo_policy.DEFAULT
    if not repo_policy.role_allows(p.role, pol["approve_min_role"]):
        raise HTTPException(403, f"This repository's policy requires the {pol['approve_min_role']} role to approve fixes")
    tier = (doc.get("tier") or {}).get("tier") or "medium"  # jobs from before tiers existed count as medium
    decision = doc.get("decision") or ("recommend" if tier == "high" else "approval")
    if tier == "high" or decision == "recommend":
        raise HTTPException(403, "This fix is recommendation-only (high risk or a suggestion-only policy): no patch can be approved")
    if doc["status"] != "ready":
        raise HTTPException(409, f"Job is {doc['status']}; only verified patches awaiting approval can be approved")
    if base_commit and doc.get("base_commit") and not doc["base_commit"].startswith(base_commit) and not base_commit.startswith(doc["base_commit"]):
        raise HTTPException(409, f"The fix was made for commit {doc['base_commit'][:12]}, not {base_commit[:12]}; run the fix again")
    doc["approved_by"] = p.email
    _record_approval(p, doc, "approved", base_commit, ip, "remediation.approved")
    snapshot_source = (doc.get("source") or {}).get("kind") == "snapshot"
    if snapshot_source or not publish:
        doc["status"] = doc["phase"] = "approved"
        doc["outcome"] = f"Approved by {p.email}. The patch can be applied with an apply grant (`cataphract fix --job {doc['id']}`)."
        doc.setdefault("events", []).append({"t": time.time(), "agent": "orchestrator", "level": "info",
                                             "msg": f"Approved by {p.email}; the patch can now be applied with an apply grant."})
        store.save_job(doc)
        return doc
    try:
        doc = get_jobs().publish(doc, draft)
    except (providers.ProviderError, gitops.GitError, RuntimeError) as e:
        doc.setdefault("events", []).append({"t": time.time(), "agent": "orchestrator", "msg": f"Publish failed: {e}", "level": "error"})
        store.save_job(doc)
        raise HTTPException(502, f"Publishing failed: {e}")
    store.audit(p.org_id, p.user_id, "remediation.publish", doc["repo_name"], {"job": job_id, "pr": doc.get("pr_url"), **audit_via(p)}, ip)
    return doc


def apply_grant(p: security.Principal, job_id: str, ip: str = "") -> Dict:
    """The patch, handed to a CLI to apply in the developer's checkout, only once the server's decision allows it:
    approved by a human, or low risk under an autonomous policy. Every grant is recorded."""
    if p.auth_method == "api_key":
        raise HTTPException(403, "Organization API keys cannot apply fixes")
    doc = load(p, job_id)
    diff = (doc.get("patch") or {}).get("diff") or ""
    if not diff:
        raise HTTPException(409, "This job has no patch to apply" + (" (recommendation only)" if doc["status"] == "recommendation_only" else ""))
    auto = doc["status"] == "ready" and doc.get("decision") == "auto"
    if not (auto or doc["status"] in ("approved", "published")):
        raise HTTPException(409, "This fix needs approval before it can be applied (`cataphract fix <id> --approve`)")
    if auto and not store.q("SELECT 1 AS x FROM remediation_approvals WHERE org_id=? AND job_id=?", (p.org_id, job_id), one=True):
        _record_approval(None, doc, "auto_approved", doc.get("base_commit"), ip, "remediation.auto_approved")
    sha = hashlib.sha256(diff.encode()).hexdigest()
    via = audit_via(p)
    gid = store.new_id("grant")
    store.x("""INSERT INTO apply_grants (id, org_id, job_id, user_id, device_id, via, diff_sha256, base_commit, created)
               VALUES (?,?,?,?,?,?,?,?,?)""", (gid, p.org_id, job_id, p.user_id, via.get("device"), via["via"], sha, doc.get("base_commit"), time.time()))
    store.audit(p.org_id, p.user_id, "remediation.apply_granted", doc.get("repo_name") or "", {"job": job_id, "grant": gid, **via}, ip)
    return {"grant_id": gid, "job": job_id, "diff": diff, "sha256": sha, "base_commit": doc.get("base_commit"),
            "files": (doc.get("patch") or {}).get("files") or []}


def report_applied(p: security.Principal, job_id: str, grant_id: str, result: str, head_commit: Optional[str], ip: str = "") -> Dict:
    if result not in ("applied", "failed", "reverted"):
        raise HTTPException(400, "result must be applied, failed or reverted")
    doc = load(p, job_id)
    g = store.q("SELECT * FROM apply_grants WHERE id=? AND org_id=? AND job_id=?", ((grant_id or "")[:40], p.org_id, job_id), one=True)
    if not g:
        raise HTTPException(404, "Grant not found")
    store.x("UPDATE apply_grants SET reported=?, result=?, head_commit=? WHERE id=?", (time.time(), result, (head_commit or "")[:64] or None, g["id"]))
    doc.setdefault("local_applications", []).append({"grant": g["id"], "result": result, "by": p.email, "t": time.time(),
                                                     "head_commit": head_commit, **audit_via(p)})
    store.save_job(doc)
    event = {"applied": "remediation.applied_locally", "reverted": "remediation.reverted_locally", "failed": "remediation.apply_failed"}[result]
    store.audit(p.org_id, p.user_id, event, doc.get("repo_name") or "", {"job": job_id, "grant": g["id"], "head": head_commit, **audit_via(p)}, ip)
    return {"ok": True, "result": result}


def public_v1(doc: Dict) -> Dict:
    """The CLI's view of a job: decision, tier and evidence, without the worktree internals. The diff itself is served
    separately (GET .../patch) so listing a job never ships code."""
    an, patch, tests = doc.get("analysis") or {}, doc.get("patch") or {}, doc.get("tests") or {}
    prim = an.get("primary") or {}
    post = tests.get("post") or {}
    return {"id": doc["id"], "status": doc["status"], "phase": doc.get("phase"), "mode": doc.get("mode", "fix"),
            "source": (doc.get("source") or {}).get("kind", "clone"), "project": doc.get("repo_id"), "project_name": doc.get("repo_name"),
            "finding": {k: (doc.get("finding") or {}).get(k) for k in ("index_id", "title", "severity", "check_id", "file", "line")},
            "tier": doc.get("tier"), "decision": doc.get("decision"), "base_commit": doc.get("base_commit"),
            "analysis": {"classification": an.get("classification"), "explanation": an.get("explanation"), "vclass": an.get("vclass_label"),
                         "primary": {k: prim.get(k) for k in ("file", "line", "sink", "function")} if prim else None,
                         "steps": [{k: s.get(k) for k in ("file", "line", "note", "code")} for s in prim.get("steps") or []][:25],
                         "route": prim.get("route"), "related": [{k: r.get(k) for k in ("file", "line", "reason")} for r in an.get("related") or []][:20],
                         "investigation": an.get("investigation")},
            "recommendation": doc.get("recommendation"),
            "patch": {"files": patch.get("files"), "strategy": patch.get("strategy"), "notes": patch.get("notes"),
                      "diffstat": patch.get("diffstat"), "available": bool(patch.get("diff"))} if patch else None,
            "tests": {"post": {k: post.get(k) for k in ("ran", "ok", "mode", "summary", "reason")} if post else None,
                      "fix_verified": tests.get("fix_verified"), "static": tests.get("static")} if tests else None,
            "review": (doc.get("review") or {}).get("verdict"), "regression": (doc.get("regression") or {}).get("verdict"),
            "outcome": doc.get("outcome"), "error": doc.get("error"), "pr_url": doc.get("pr_url"), "approved_by": doc.get("approved_by"),
            "created": doc.get("created"), "finished": doc.get("finished"), "local_applications": doc.get("local_applications") or []}


def discard(p: security.Principal, job_id: str, ip: str = "") -> Dict:
    if not p.can("member"):
        raise HTTPException(403, "Requires member role")
    doc = load(p, job_id)
    if doc["status"] not in ("ready", "approved"):
        raise HTTPException(409, "Only patches awaiting approval can be discarded")
    get_jobs().discard(doc)
    store.save_job(doc)
    store.audit(p.org_id, p.user_id, "remediation.discard", doc["repo_name"], {"job": job_id, **audit_via(p)}, ip)
    return doc


def audit_via(p: security.Principal) -> Dict:
    """Which credential performed an action, for the audit trail (console session, CLI device or org API key)."""
    if p.auth_method == "api_key":
        return {"via": "api_key"}
    if p.auth_method == "cli":
        return {"via": "cli", "device": getattr(p, "device_id", None)}
    return {"via": "console"}
