"""Agency, white-label branding and executive report endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import agency, entitlements, security, store

router = APIRouter(prefix="/api")


class ClientIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


@router.get("/agency/clients")
def list_clients(request: Request):
    p = security.require(request, "admin")
    entitlements.require(p.org_id, "platform.agency")
    return agency.clients(p.org_id, p.user_id)


@router.post("/agency/clients", status_code=201)
def create_client(body: ClientIn, request: Request):
    p = security.require(request, "admin")
    return agency.create_client(p.org_id, p.user_id, body.name)


class BrandingIn(BaseModel):
    name: str = Field(max_length=80)
    color: str = Field("", max_length=7)
    footer: str = Field("", max_length=300)


@router.get("/org/branding")
def get_branding(request: Request):
    p = security.require(request)
    return {"own": (store.org_settings(p.org_id) or {}).get("branding"), "effective": agency.brand_for(p.org_id),
            "agency": agency.agency_of(p.org_id)}


@router.put("/org/branding")
def put_branding(body: BrandingIn, request: Request):
    p = security.require(request, "admin")
    entitlements.require(p.org_id, "platform.white_label")
    b = agency.validate_branding(body.model_dump())
    settings = store.org_settings(p.org_id)
    settings["branding"] = b
    store.set_org_settings(p.org_id, settings)
    store.audit(p.org_id, p.user_id, "org.branding", b["name"], ip=security.client_ip(request))
    return b


@router.get("/reports/executive")
def executive(request: Request, fmt: str = "json"):
    p = security.require(request)
    entitlements.require(p.org_id, "platform.executive_reports")
    r = agency.executive(p.org_id, p.org_name)
    if fmt == "html":
        return HTMLResponse(agency.executive_html(r), headers={"Content-Disposition": 'attachment; filename="executive-summary.html"'})
    return r
