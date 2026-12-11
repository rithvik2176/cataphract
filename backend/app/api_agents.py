"""Autonomous assessments (agent runs): start, observe the trace, approve checkpoints, cancel."""
from __future__ import annotations

import json
import time
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import assets, entitlements, security, store
from .agents import logic, runtime, workflow
from .models import _clean_headers
from .net import TargetError, normalize_target, validate_url

router = APIRouter(prefix="/api")
HI_FLAGS = ("allow_token_forgery", "allow_command_execution", "allow_cloud_credential_access")


class IdentityIn(BaseModel):
    name: str = Field(max_length=60)
    role: str = Field("user", max_length=30)
    headers: Dict[str, str] = Field(default_factory=dict)


class AgentRunIn(BaseModel):
    target: str = Field(max_length=2048)
    authorized: bool = False
    headers: Dict[str, str] = Field(default_factory=dict)              # test session for the main identity
    identities: List[IdentityIn] = Field(default_factory=list, max_length=5)
    api_spec_url: Optional[str] = Field(None, max_length=2048)
    workflows: List[Dict] = Field(default_factory=list, max_length=5)
    allow_writes: bool = False
    allow_token_forgery: bool = False
    allow_command_execution: bool = False
    allow_cloud_credential_access: bool = False
    max_minutes: int = Field(30, ge=5, le=120)
    max_requests: int = Field(3000, ge=200, le=10000)


@router.get("/agents")
def agents_catalog(request: Request):
    security.require(request)
    return [{"id": k, "name": n, "description": d} for k, n, d in workflow.AGENTS]


@router.post("/agent-runs", status_code=201)
async def start_run(body: AgentRunIn, request: Request):
    p = security.require(request, "member")
    if not body.authorized:
        raise HTTPException(400, "Confirm you own or are authorized to test this target.")
    entitlements.require(p.org_id, "web.autonomous_pentest")
    hi = [k for k in HI_FLAGS if getattr(body, k)]
    if hi:
        entitlements.require(p.org_id, "web.pentest_high_impact")
    try:
        url = normalize_target(body.target)
        await validate_url(url)
        if body.api_spec_url:
            await validate_url(body.api_spec_url)
        wfs = logic.validate_workflows(body.workflows, url)
    except TargetError as e:
        raise HTTPException(400, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    if body.workflows and not body.allow_writes:
        raise HTTPException(400, "Workflows send requests that change data: enable write tests (they still need an admin's approval).")
    headers = _clean_headers(body.headers)
    asset = assets.resolve_for_scan(p.org_id, p.user_id, "website", url)
    if store.q("SELECT 1 AS x FROM agent_runs WHERE org_id=? AND asset_id=? AND status IN ('queued','running','awaiting_approval')",
               (p.org_id, asset["id"]), one=True):
        raise HTTPException(409, "An autonomous assessment of this asset is already running")
    entitlements.check_scan_quota(p.org_id, "web")
    from .browser import available as browser_ok
    from .tools import nuclei
    tools = [t for t, ok in (("nuclei", nuclei.available() and entitlements.has(p.org_id, "web.nuclei")),
                             ("browser", browser_ok() and entitlements.has(p.org_id, "web.browser_testing"))) if ok]
    charged = entitlements.spend(p.org_id, "autonomous_pentest", ref=url, user_id=p.user_id)
    rid = store.new_id("run")
    opts = {"max_minutes": body.max_minutes, "max_requests": body.max_requests, "allow_writes": body.allow_writes,
            "workflows": wfs, "api_spec_url": body.api_spec_url, "has_session": bool(headers), "tools": tools,
            "identities_meta": [{"name": i.name, "role": i.role} for i in body.identities], **{k: True for k in hi}}
    if headers:  # session material is encrypted at rest and never returned by the API
        opts["headers_cred"] = security.put_secret(p.org_id, "agent_session", json.dumps(headers), {"run": rid})
    if body.identities:
        opts["identities_cred"] = security.put_secret(p.org_id, "agent_identities", json.dumps(
            {i.name: _clean_headers(i.headers) for i in body.identities}), {"run": rid})
    store.x("""INSERT INTO agent_runs (id, org_id, asset_id, target, status, created_by, created, options, credits)
               VALUES (?,?,?,?,?,?,?,?,?)""", (rid, p.org_id, asset["id"], url, "queued", p.user_id, time.time(), json.dumps(opts), charged))
    try:
        workflow.start(p.org_id, rid)
    except Exception:
        entitlements.refund(p.org_id, "autonomous_pentest", charged, ref=url)
        store.x("UPDATE agent_runs SET status='failed', error='could not start' WHERE id=?", (rid,))
        raise
    entitlements.count_scan(p.org_id, "web")
    store.audit(p.org_id, p.user_id, "agent.run_started", url, {"run": rid, "credits": charged, "high_impact": hi,
                                                                 "writes": body.allow_writes, "authorized_attestation": True},
                security.client_ip(request))
    return {"id": rid, "status": "queued", "credits_charged": charged, "tools": tools}


@router.get("/agent-runs")
def runs(request: Request):
    p = security.require(request)
    return runtime.list_runs(p.org_id)


@router.get("/agent-runs/{run_id}")
def run_detail(run_id: str, request: Request):
    p = security.require(request)
    r = runtime.load(p.org_id, run_id)
    if not r:
        raise HTTPException(404, "Run not found")
    r["options"].pop("headers_cred", None)
    r["options"].pop("identities_cred", None)
    return r


@router.post("/agent-runs/{run_id}/cancel")
def cancel(run_id: str, request: Request):
    p = security.require(request, "member")
    if not store.q("SELECT 1 AS x FROM agent_runs WHERE id=? AND org_id=?", (run_id, p.org_id), one=True):
        raise HTTPException(404, "Agent run not found")
    if not workflow.request_cancel(p.org_id, run_id):
        raise HTTPException(409, "The run is not active")
    store.audit(p.org_id, p.user_id, "agent.run_cancel", run_id, ip=security.client_ip(request))
    return {"ok": True}


class DecisionIn(BaseModel):
    approve: bool


@router.post("/agent-runs/{run_id}/approvals/{approval_id}")
def decide(run_id: str, approval_id: str, body: DecisionIn, request: Request):
    p = security.require(request, "admin")
    if not store.q("SELECT 1 AS x FROM agent_approvals WHERE id=? AND run_id=? AND org_id=?", (approval_id, run_id, p.org_id), one=True):
        raise HTTPException(404, "Approval not found")
    if not runtime.decide(p.org_id, approval_id, p.user_id, body.approve):
        raise HTTPException(409, "Already decided")
    return {"ok": True, "approved": body.approve}
