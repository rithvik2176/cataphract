"""Ticketing API: connect GitHub Issues / Jira / Linear, create tickets from findings, read ticket status."""
from __future__ import annotations

from typing import Dict

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import db, entitlements, security, store, ticketing

router = APIRouter(prefix="/api")


class ConnectIn(BaseModel):
    provider: str = Field(max_length=10)
    name: str = Field("", max_length=80)
    config: Dict[str, str] = Field(default_factory=dict)
    token: str = Field(max_length=500)


@router.get("/ticketing/integrations")
def integrations(request: Request):
    p = security.require(request)
    return ticketing.list_integrations(p.org_id)


@router.post("/ticketing/integrations", status_code=201)
async def connect(body: ConnectIn, request: Request):
    p = security.require(request, "admin")
    entitlements.require(p.org_id, "platform.ticketing")
    try:
        out = await ticketing.connect(p.org_id, body.provider, body.name, body.config, body.token.strip())
    except ticketing.TicketError as e:
        raise HTTPException(400, str(e))
    store.audit(p.org_id, p.user_id, "ticketing.connect", body.provider, {"integration": out["id"]}, security.client_ip(request))
    return out


@router.delete("/ticketing/integrations/{iid}")
def disconnect(iid: str, request: Request):
    p = security.require(request, "admin")
    if not ticketing.delete_integration(p.org_id, iid):
        raise HTTPException(404, "Ticketing integration not found")
    store.audit(p.org_id, p.user_id, "ticketing.disconnect", iid, ip=security.client_ip(request))
    return {"ok": True}


class TicketIn(BaseModel):
    integration_id: str = Field(max_length=40)
    scan_id: str = Field(max_length=40)
    finding_id: str = Field(max_length=40)


@router.post("/tickets", status_code=201)
async def create_ticket(body: TicketIn, request: Request):
    p = security.require(request, "member")
    entitlements.require(p.org_id, "platform.ticketing")
    scan = db.get(body.scan_id, p.org_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    f = next((x for x in scan.get("findings") or [] if x.get("id") == body.finding_id), None)
    if not f:
        raise HTTPException(404, "Finding not found")
    if f.get("fingerprint") and store.q("SELECT 1 AS x FROM finding_tickets WHERE org_id=? AND integration_id=? AND fingerprint=? AND status<>'done'",
                                        (p.org_id, body.integration_id, f["fingerprint"]), one=True):
        raise HTTPException(409, "An open ticket already exists for this finding in that tracker")
    try:
        t = await ticketing.create(p.org_id, body.integration_id, scan, f)
    except ticketing.TicketError as e:
        raise HTTPException(502, str(e))
    store.audit(p.org_id, p.user_id, "ticket.create", t["url"], {"finding": f.get("check_id"), "provider": t["provider"]},
                security.client_ip(request))
    return t


@router.get("/findings/{fingerprint}/tickets")
def finding_tickets(fingerprint: str, request: Request):
    p = security.require(request)
    return ticketing.for_finding(p.org_id, fingerprint[:40])
