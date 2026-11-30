"""Cloud Security division API (AWS): connection setup, accounts, read-only assessments, attack paths."""
from __future__ import annotations

import asyncio
import json
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import assets, config, entitlements, security, store
from .cloud import aws, service

router = APIRouter(prefix="/api/cloud")


@router.get("/setup")
def setup(request: Request):
    """Everything the customer needs to create the read-only role: external ID, trust policy, CloudFormation."""
    p = security.require(request)
    return {"provider": "aws", "external_id": aws.external_id(p.org_id), "principal_arn": config.AWS_PRINCIPAL_ARN or None,
            "configured": bool(config.AWS_PRINCIPAL_ARN),
            "managed_policies": ["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"],
            "trust_policy": aws.trust_policy(p.org_id), "cloudformation": aws.cloudformation_template(p.org_id),
            "read_only": "Cataphract refuses every AWS API call that is not a read, and never reads secret values or object contents."}


class AccountIn(BaseModel):
    name: str = Field("", max_length=120)
    role_arn: str = Field(max_length=600)
    regions: List[str] = Field(default_factory=lambda: list(aws.DEFAULT_REGIONS), max_length=20)
    business_importance: str = Field("high", max_length=10)
    authorized: bool = False


@router.get("/accounts")
def accounts(request: Request):
    p = security.require(request)
    out = []
    for a in assets.list_assets(p.org_id, "cloud"):
        last = service.list_for(p.org_id, a["id"], 1)
        out.append({**a, "last_assessment": last[0] if last else None})
    return out


@router.post("/accounts", status_code=201)
async def connect(body: AccountIn, request: Request):
    p = security.require(request, "admin")
    if not body.authorized:
        raise HTTPException(400, "Confirm you own or are authorized to assess this AWS account.")
    entitlements.require(p.org_id, "cloud.posture_basic")
    try:
        regions = aws.validate_regions(body.regions)
        acct = aws.validate_role_arn(body.role_arn)
        ident = await asyncio.to_thread(aws.verify, body.role_arn.strip(), aws.external_id(p.org_id))
    except aws.CloudError as e:
        raise HTTPException(400, str(e))
    a = assets.register(p.org_id, p.user_id, "cloud_account", body.name or f"AWS {acct}", f"aws:{acct}", body.business_importance,
                        meta={"provider": "aws", "account_id": acct, "role_arn": body.role_arn.strip(), "regions": regions,
                              "session_arn": ident.get("arn")})
    store.audit(p.org_id, p.user_id, "cloud.account_connected", f"aws:{acct}", {"asset_id": a["id"], "regions": regions},
                security.client_ip(request))
    return a


class AccountPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    regions: Optional[List[str]] = Field(None, max_length=20)


@router.put("/accounts/{asset_id}")
def update_account(asset_id: str, body: AccountPatch, request: Request):
    p = security.require(request, "admin")
    a = assets.get(p.org_id, asset_id)
    if not a or a["division"] != "cloud" or a["archived"]:
        raise HTTPException(404, "Cloud account not found")
    meta = dict(a["meta"])
    if body.regions is not None:
        try:
            meta["regions"] = aws.validate_regions(body.regions)
        except aws.CloudError as e:
            raise HTTPException(400, str(e))
        import json
        store.x("UPDATE assets SET meta=? WHERE id=? AND org_id=?", (json.dumps(meta), asset_id, p.org_id))
    return assets.update(p.org_id, asset_id, body.name, None)


class ScheduleIn(BaseModel):
    interval_minutes: Optional[int] = Field(None, ge=15, le=43200)   # null turns the schedule off
    channel_ids: List[str] = Field(default_factory=list, max_length=20)
    min_severity: str = Field("high", max_length=10)


@router.put("/accounts/{asset_id}/schedule")
def schedule(asset_id: str, body: ScheduleIn, request: Request):
    p = security.require(request, "admin")
    a = assets.get(p.org_id, asset_id)
    if not a or a["division"] != "cloud" or a["archived"]:
        raise HTTPException(404, "Cloud account not found")
    if body.min_severity not in ("critical", "high", "medium", "low", "info"):
        raise HTTPException(400, "min_severity must be critical, high, medium, low or info")
    if body.interval_minutes:
        entitlements.require(p.org_id, "cloud.scheduled_monitoring")
        lim = entitlements.limit(p.org_id, "cloud", "monitor_min_interval_minutes")
        if lim is not None and body.interval_minutes < lim:
            raise HTTPException(402, f"Your plan's shortest cloud assessment interval is {int(lim)} minutes.")
    for cid in body.channel_ids:
        if not store.q("SELECT 1 AS x FROM alert_channels WHERE id=? AND org_id=?", (cid, p.org_id), one=True):
            raise HTTPException(400, f"Unknown alert channel {cid}")
    service.set_schedule(p.org_id, a, body.interval_minutes, body.channel_ids, body.min_severity)
    store.audit(p.org_id, p.user_id, "cloud.schedule_set", a["origin"], {"interval_minutes": body.interval_minutes},
                security.client_ip(request))
    return assets.get(p.org_id, asset_id)


@router.post("/accounts/{asset_id}/assess", status_code=202)
async def assess(asset_id: str, request: Request):
    p = security.require(request, "member")
    a = assets.get(p.org_id, asset_id)
    if not a or a["division"] != "cloud" or a["archived"]:
        raise HTTPException(404, "Cloud account not found")
    entitlements.require(p.org_id, "cloud.posture_basic")
    cats = ["posture"] + [c for cap, c in (("cloud.iam_analysis", "iam"), ("cloud.attack_paths", "attack_paths"))
                          if entitlements.has(p.org_id, cap)]
    entitlements.check_scan_quota(p.org_id, "cloud")
    running = store.q("SELECT COUNT(*) AS n FROM cloud_assessments WHERE org_id=? AND status IN ('queued','running')", (p.org_id,), one=True)["n"]
    entitlements.check_limit(p.org_id, "cloud", "concurrent_scans", running)
    charged = entitlements.spend(p.org_id, "cloud_assessment", ref=asset_id, user_id=p.user_id)
    aid = service.start(p.org_id, a, cats, p.user_id)
    if not aid:
        entitlements.refund(p.org_id, "cloud_assessment", charged, ref=asset_id)
        raise HTTPException(409, "An assessment of this account is already running")
    entitlements.count_scan(p.org_id, "cloud")
    store.audit(p.org_id, p.user_id, "cloud.assessment_started", a["origin"], {"assessment": aid, "categories": cats, "credits": charged},
                security.client_ip(request))
    return {"id": aid, "status": "queued", "categories": cats, "credits_charged": charged}


@router.get("/assessments")
def assessments(request: Request, asset_id: Optional[str] = None):
    p = security.require(request)
    cutoff = entitlements.history_cutoff(p.org_id, "cloud")
    return [a for a in service.list_for(p.org_id, asset_id) if cutoff is None or a["created"] >= cutoff]


@router.get("/assessments/{aid}")
def assessment(aid: str, request: Request):
    p = security.require(request)
    a = service.get(p.org_id, aid)
    if not a:
        raise HTTPException(404, "Assessment not found")
    entitlements.check_history(p.org_id, "cloud", a["created"])
    return a


@router.get("/assessments/{aid}/changeset.sh")
def changeset(aid: str, request: Request):
    """Every proposed fix of an assessment as one reviewable shell script. Nothing in it has been run, and every command
    is commented out: an engineer uncomments what they accept after review (Cataphract never changes cloud resources)."""
    from fastapi.responses import PlainTextResponse
    p = security.require(request)
    a = service.get(p.org_id, aid)
    if not a or a["status"] != "completed":
        raise HTTPException(404, "Completed assessment not found")
    entitlements.check_history(p.org_id, "cloud", a["created"])
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    lines = ["#!/usr/bin/env bash", f"# Cataphract proposed changes for AWS account {a['doc'].get('account_id', '')} (assessment {aid})",
             "# REVIEW BEFORE RUNNING. Every command is commented out on purpose; uncomment the ones you accept.",
             "# Cataphract has not run any of these and never modifies cloud resources.", "set -euo pipefail", ""]
    n = 0
    for f in sorted(a["doc"].get("findings", []), key=lambda f: sev.get(f["severity"], 9)):
        fix = f.get("fix") or {}
        if not (fix.get("cli") or fix.get("policy")):
            continue
        n += 1
        lines += [f"# [{f['severity'].upper()}] {f['title']}", f"#   resource: {f['resource']}", f"#   why: {f['description']}"]
        if fix.get("cli"):
            lines.append("# " + fix["cli"].replace("\n", " "))
        if fix.get("policy"):
            lines.append("#   proposed policy document (apply with the matching update-* command after review):")
            lines += ["#   " + ln for ln in json.dumps(fix["policy"], indent=2).splitlines()]
        lines.append("")
    lines.append(f"# {n} proposed change(s).")
    store.audit(p.org_id, p.user_id, "cloud.changeset_downloaded", aid)
    return PlainTextResponse("\n".join(lines) + "\n", headers={"Content-Disposition": f'attachment; filename="cataphract-{aid}-changes.sh"'})
