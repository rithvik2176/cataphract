"""Remediation endpoints."""
from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import entitlements, security, store
from .repos import gitops, providers
from .remediation import agents, llm, mapping
from .repos import policy as repo_policy
from .remediation.orchestrator import get_jobs

router = APIRouter(prefix="/api/remediation")

PUBLIC_DOC_DROP = {"org_id"}


def _public(doc):
    return {k: v for k, v in doc.items() if k not in PUBLIC_DOC_DROP}


@router.get("/agents")
def agent_catalog(request: Request):
    p = security.require(request)
    s = store.org_settings(p.org_id)
    from .codeintel.engine import semgrep_available
    from .codeintel.polyglot import treesitter_available
    from .remediation.testing import sandbox_mode
    return {"agents": agents.catalog(), "llm": {"org_enabled": bool(s.get("llm_enabled")), "credentials": llm.credentials_present(),
                                                "model": __import__("app.config", fromlist=["x"]).LLM_MODEL},
            "tooling": {"semgrep": semgrep_available(), "treesitter": treesitter_available(), "test_sandbox": sandbox_mode()}}


class StartJob(BaseModel):
    scan_id: str = Field(max_length=64)
    finding_id: str = Field(max_length=64)
    repo_id: str = Field(max_length=64)
    branch: Optional[str] = Field(None, max_length=200)


@router.post("/jobs", status_code=201)
async def start_job(body: StartJob, request: Request):
    p = security.require(request, "member")
    from .main import scan_doc
    scan = scan_doc(p.org_id, body.scan_id)
    finding = next((f for f in scan.get("findings", []) if f["id"] == body.finding_id), None)
    if not finding:
        raise HTTPException(404, "Finding not found")
    if not finding.get("fingerprint"):
        import hashlib
        from urllib.parse import urlsplit
        finding["fingerprint"] = hashlib.sha1(f"{finding['check_id']}|{urlsplit(finding.get('url') or '').path}|{finding.get('parameter')}".encode()).hexdigest()[:16]
    repo = providers.load_repo(p.org_id, body.repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    pol = repo_policy.get(repo)
    if pol.get("mode") == "suggestion":
        raise HTTPException(403, "This repository's policy is suggestion-only: use the remediation guidance instead of a fix job")
    if not repo_policy.role_allows(p.role, pol["run_min_role"]):
        raise HTTPException(403, f"This repository's policy requires the {pol['run_min_role']} role to start remediation")
    branch = body.branch or repo.get("branch") or repo.get("default_branch")
    if not branch or branch.startswith("-") or ".." in branch:
        raise HTTPException(400, "Invalid branch")
    entitlements.require(p.org_id, "web.remediation_assisted")
    settings = store.org_settings(p.org_id)
    use_llm = (bool(settings.get("llm_enabled")) and llm.credentials_present() and entitlements.has(p.org_id, "web.remediation_ai")
               and pol["allow_llm"])
    charged = entitlements.spend(p.org_id, "remediation_agent", ref=finding["check_id"], user_id=p.user_id)
    try:
        doc = get_jobs().create(p.org_id, p, repo, body.scan_id, finding, branch, use_llm)
    except Exception:
        entitlements.refund(p.org_id, "remediation_agent", charged, ref=finding["check_id"])
        raise
    store.audit(p.org_id, p.user_id, "remediation.start", repo["full_name"],
                {"job": doc["id"], "finding": finding["check_id"], "llm": use_llm}, security.client_ip(request))
    return _public(doc)


@router.get("/jobs")
def list_jobs(request: Request):
    p = security.require(request)
    return store.list_jobs(p.org_id)


def _job(p, job_id):
    live = get_jobs().running.get(job_id)
    if live and live["org_id"] == p.org_id:
        return live
    d = store.get_job(p.org_id, job_id)
    if not d:
        raise HTTPException(404, "Job not found")
    return d


@router.get("/jobs/{job_id}")
def get_job(job_id: str, request: Request):
    p = security.require(request)
    return _public(_job(p, job_id))


class Approve(BaseModel):
    draft: bool = True


@router.post("/jobs/{job_id}/approve")
async def approve(job_id: str, body: Approve, request: Request):
    p = security.require(request, "admin")
    doc = _job(p, job_id)
    repo = providers.load_repo(p.org_id, doc["repo_id"])
    pol = repo_policy.get(repo) if repo else repo_policy.DEFAULT
    if not repo_policy.role_allows(p.role, pol["approve_min_role"]):
        raise HTTPException(403, f"This repository's policy requires the {pol['approve_min_role']} role to approve fixes")
    if doc["status"] != "ready":
        raise HTTPException(409, f"Job is {doc['status']}; only verified patches awaiting approval can be published")
    doc["approved_by"] = p.email
    try:
        doc = await asyncio.to_thread(get_jobs().publish, doc, body.draft)
    except (providers.ProviderError, gitops.GitError, RuntimeError) as e:
        doc.setdefault("events", []).append({"t": __import__("time").time(), "agent": "orchestrator", "msg": f"Publish failed: {e}", "level": "error"})
        store.save_job(doc)
        raise HTTPException(502, f"Publishing failed: {e}")
    store.audit(p.org_id, p.user_id, "remediation.publish", doc["repo_name"], {"job": job_id, "pr": doc.get("pr_url")}, security.client_ip(request))
    return _public(doc)


@router.get("/jobs/{job_id}/patch.diff")
def job_patch(job_id: str, request: Request):
    """The verified patch as a unified diff (how patch-only repositories receive fixes)."""
    from fastapi.responses import PlainTextResponse
    p = security.require(request)
    doc = _job(p, job_id)
    diff = (doc.get("patch") or {}).get("diff")
    if not diff or doc["status"] not in ("ready", "published"):
        raise HTTPException(404, "No verified patch for this job")
    return PlainTextResponse(diff, media_type="text/x-diff",
                             headers={"Content-Disposition": f'attachment; filename="{job_id}.diff"'})


@router.post("/jobs/{job_id}/discard")
async def discard(job_id: str, request: Request):
    p = security.require(request, "member")
    doc = _job(p, job_id)
    if doc["status"] not in ("ready",):
        raise HTTPException(409, "Only patches awaiting approval can be discarded")
    await asyncio.to_thread(get_jobs().discard, doc)
    store.save_job(doc)
    store.audit(p.org_id, p.user_id, "remediation.discard", doc["repo_name"], {"job": job_id}, security.client_ip(request))
    return _public(doc)


@router.get("/suggest")
def suggest_repos(request: Request, url: str):
    """Repositories associated with the finding's host (pre-selects the repo in the UI)."""
    p = security.require(request)
    host = providers.host_of(url)
    repos = [providers.public_repo(r) for r in store.q("SELECT * FROM repositories WHERE org_id=?", (p.org_id,))]
    return {"repos": sorted(repos, key=lambda r: host not in (r["targets"] or []))}
