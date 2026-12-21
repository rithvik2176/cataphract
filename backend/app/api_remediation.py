"""Remediation endpoints."""
from __future__ import annotations

import asyncio
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import security, store
from .repos import providers
from .remediation import agents, llm
from .services import remediation_service

router = APIRouter(prefix="/api/remediation")

_public = remediation_service.public


@router.get("/agents")
def agent_catalog(request: Request):
    p = security.require(request)
    s = store.org_settings(p.org_id)
    from .codeintel.engine import semgrep_available
    from .codeintel.polyglot import treesitter_available
    from .remediation.testing import sandbox_mode
    return {"agents": agents.catalog(), "llm": {"org_enabled": llm.org_allows(s), "credentials": llm.credentials_present(),
                                                "model": __import__("app.config", fromlist=["x"]).LLM_MODEL,
                                                "recipient": llm.recipient()},
            "tooling": {"semgrep": semgrep_available(), "treesitter": treesitter_available(), "test_sandbox": sandbox_mode()}}


class StartJob(BaseModel):
    scan_id: str = Field(max_length=64)
    finding_id: str = Field(max_length=64)
    repo_id: str = Field(max_length=64)
    branch: Optional[str] = Field(None, max_length=200)


@router.post("/jobs", status_code=201)
async def start_job(body: StartJob, request: Request):
    p = security.require(request, "member")
    doc = remediation_service.start(p, body.scan_id, body.finding_id, body.repo_id, body.branch, security.client_ip(request))
    return _public(doc)


@router.get("/jobs")
def list_jobs(request: Request):
    p = security.require(request)
    return store.list_jobs(p.org_id)


@router.get("/jobs/{job_id}")
def get_job(job_id: str, request: Request):
    p = security.require(request)
    return _public(remediation_service.load(p, job_id))


class Approve(BaseModel):
    draft: bool = True


@router.post("/jobs/{job_id}/approve")
async def approve(job_id: str, body: Approve, request: Request):
    p = security.require(request, "admin")
    doc = await asyncio.to_thread(remediation_service.approve, p, job_id, body.draft, security.client_ip(request))
    return _public(doc)


@router.get("/jobs/{job_id}/patch.diff")
def job_patch(job_id: str, request: Request):
    """The verified patch as a unified diff (how patch-only repositories receive fixes)."""
    from fastapi.responses import PlainTextResponse
    p = security.require(request)
    doc = remediation_service.load(p, job_id)
    diff = (doc.get("patch") or {}).get("diff")
    if not diff or doc["status"] not in ("ready", "published"):
        raise HTTPException(404, "No verified patch for this job")
    return PlainTextResponse(diff, media_type="text/x-diff",
                             headers={"Content-Disposition": f'attachment; filename="{job_id}.diff"'})


@router.post("/jobs/{job_id}/discard")
async def discard(job_id: str, request: Request):
    p = security.require(request, "member")
    doc = await asyncio.to_thread(remediation_service.discard, p, job_id, security.client_ip(request))
    return _public(doc)


@router.get("/suggest")
def suggest_repos(request: Request, url: str):
    """Repositories associated with the finding's host (pre-selects the repo in the UI)."""
    p = security.require(request)
    host = providers.host_of(url)
    repos = [providers.public_repo(r) for r in store.q("SELECT * FROM repositories WHERE org_id=?", (p.org_id,))]
    return {"repos": sorted(repos, key=lambda r: host not in (r["targets"] or []))}
