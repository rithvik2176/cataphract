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


def approve(p: security.Principal, job_id: str, draft: bool = True, ip: str = "") -> Dict:
    """Human approval of a verified patch, then publication per the repository's delivery policy."""
    if p.auth_method == "api_key":
        raise HTTPException(403, "Organization API keys cannot approve fixes")
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    doc = load(p, job_id)
    repo = providers.load_repo(p.org_id, doc["repo_id"])
    pol = repo_policy.get(repo) if repo else repo_policy.DEFAULT
    if not repo_policy.role_allows(p.role, pol["approve_min_role"]):
        raise HTTPException(403, f"This repository's policy requires the {pol['approve_min_role']} role to approve fixes")
    if doc["status"] != "ready":
        raise HTTPException(409, f"Job is {doc['status']}; only verified patches awaiting approval can be published")
    doc["approved_by"] = p.email
    try:
        doc = get_jobs().publish(doc, draft)
    except (providers.ProviderError, gitops.GitError, RuntimeError) as e:
        doc.setdefault("events", []).append({"t": time.time(), "agent": "orchestrator", "msg": f"Publish failed: {e}", "level": "error"})
        store.save_job(doc)
        raise HTTPException(502, f"Publishing failed: {e}")
    store.audit(p.org_id, p.user_id, "remediation.publish", doc["repo_name"], {"job": job_id, "pr": doc.get("pr_url"), **audit_via(p)}, ip)
    return doc


def discard(p: security.Principal, job_id: str, ip: str = "") -> Dict:
    if not p.can("member"):
        raise HTTPException(403, "Requires member role")
    doc = load(p, job_id)
    if doc["status"] not in ("ready",):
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
