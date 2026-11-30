"""Unified asset inventory API (websites, APIs, AI applications; cloud accounts when the Cloud division ships)."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import assets, security
from .net import TargetError, normalize_target, validate_url

router = APIRouter(prefix="/api")


class AssetIn(BaseModel):
    kind: str = Field(max_length=20)
    name: str = Field("", max_length=120)
    target: str = Field(max_length=2048)
    business_importance: str = Field("medium", max_length=10)
    authorized: bool = False


class AssetPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    business_importance: Optional[str] = Field(None, max_length=10)


@router.get("/assets")
def list_assets(request: Request, division: Optional[str] = None, archived: bool = False):
    p = security.require(request)
    return assets.list_assets(p.org_id, division, archived)


@router.post("/assets", status_code=201)
async def create_asset(body: AssetIn, request: Request):
    p = security.require(request, "member")
    if not body.authorized:
        raise HTTPException(400, "Confirm you own or are authorized to test this asset.")
    if body.kind == "cloud_account":
        raise HTTPException(400, "Connect cloud accounts with POST /api/cloud/accounts (role ARN + external ID).")
    try:
        url = normalize_target(body.target)
        await validate_url(url)
    except TargetError as e:
        raise HTTPException(400, str(e))
    return assets.register(p.org_id, p.user_id, body.kind, body.name, url, body.business_importance)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: str, request: Request):
    p = security.require(request)
    a = assets.get(p.org_id, asset_id)
    if not a:
        raise HTTPException(404, "Asset not found")
    return {**a, "scans": assets.history(p.org_id, asset_id)}


@router.put("/assets/{asset_id}")
def update_asset(asset_id: str, body: AssetPatch, request: Request):
    p = security.require(request, "member")
    return assets.update(p.org_id, asset_id, body.name, body.business_importance)


@router.delete("/assets/{asset_id}")
def archive_asset(asset_id: str, request: Request):
    p = security.require(request, "admin")
    assets.archive(p.org_id, asset_id, p.user_id)
    return {"ok": True}


@router.get("/graph")
def attack_graph(request: Request):
    """Unified graph of assets, weaknesses, cloud resources and attack paths. Cross-domain links need
    platform.cross_domain_paths (Professional and above)."""
    from . import entitlements, graph
    p = security.require(request)
    return graph.build(p.org_id, cross_domain=entitlements.has(p.org_id, "platform.cross_domain_paths"))


@router.get("/posture")
def posture_score(request: Request):
    """Organization security posture (see posture.py for the documented formula)."""
    from . import posture
    p = security.require(request)
    return posture.compute(p.org_id)


@router.get("/compliance/{framework}")
def compliance_report(framework: str, request: Request, fmt: str = "json"):
    """Technical evidence mapped to a framework's controls (Professional+). Evidence, not certification."""
    from fastapi.responses import HTMLResponse
    from . import compliance, entitlements
    p = security.require(request)
    entitlements.require(p.org_id, "platform.compliance")
    try:
        r = compliance.report(p.org_id, framework)
    except KeyError:
        raise HTTPException(404, "Unknown framework")
    if fmt == "html":
        return HTMLResponse(compliance.to_html(r, p.org_name), headers={"Content-Disposition": f'attachment; filename="evidence-{framework}.html"'})
    return r


@router.get("/scan-profiles")
def scan_profiles(request: Request):
    """What each web scan profile tests and whether the org's plan includes it (for the New scan form)."""
    from . import catalog, entitlements
    p = security.require(request)
    caps = set(entitlements.entitlements(p.org_id)["capabilities"])
    costs = catalog.current()["credit_costs"]
    return [{"id": k, **v, "included": v["capability"] in caps, "credits": costs[v["op"]]} for k, v in assets.PROFILES.items()]
