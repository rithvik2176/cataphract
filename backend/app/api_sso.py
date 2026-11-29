"""SSO endpoints: sign-in start/callback and per-org OIDC configuration."""
from __future__ import annotations

import re
from typing import List, Optional
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from . import config, security, sso, store
from .api_auth import _set_cookie

router = APIRouter(prefix="/api")
callback_router = APIRouter()


class StartIn(BaseModel):
    email: str = Field(max_length=254)


@router.post("/auth/sso/start")
async def sso_start(body: StartIn, request: Request):
    email = body.email.strip().lower()
    if not security.EMAIL_RX.match(email):
        raise HTTPException(400, "Enter your work e-mail address")
    if not security.ip_throttle.check("sso:" + security.client_ip(request)):
        raise HTTPException(429, "Too many attempts")
    org_id = sso.org_for_email(email)
    if not org_id:
        raise HTTPException(404, "Single sign-on is not configured for this e-mail domain")
    try:
        url, binding = await sso.start(org_id, email)
    except sso.SsoError as e:
        raise HTTPException(502, str(e))
    resp = JSONResponse({"url": url})
    # Lax so it is sent on the IdP's top-level redirect back to us; scoped to the callback path.
    resp.set_cookie(sso.BINDING_COOKIE, binding, httponly=True, samesite="lax", max_age=600, path="/auth/sso",
                    secure=config.PRODUCTION or request.url.scheme == "https")
    return resp


@callback_router.get("/auth/sso/callback")
async def sso_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    ip = security.client_ip(request)

    def fail(msg: str):
        r = RedirectResponse("/?sso_error=" + quote(msg[:200]), 302)
        r.delete_cookie(sso.BINDING_COOKIE, path="/auth/sso")
        return r
    if error:
        return fail(f"Identity provider returned: {error[:80]}")
    if not code or not state:
        return fail("Missing authorization response")
    try:
        org_id, claims = await sso.finish(code, state, request.cookies.get(sso.BINDING_COOKIE, ""))
        uid = sso.provision(org_id, claims, ip)
    except sso.SsoError as e:
        store.audit(None, None, "sso.login_failed", str(e)[:200], ip=ip)
        return fail(str(e))
    store.audit(org_id, uid, "sso.login", claims["email"], {"sub": claims.get("sub")}, ip)
    r = RedirectResponse("/#/", 302)
    r.delete_cookie(sso.BINDING_COOKIE, path="/auth/sso")
    _set_cookie(r, request, security.create_session(uid, org_id, ip, request.headers.get("user-agent", ""), f"sso:{org_id}"))
    return r


# ---------------------------------------------------------------- configuration
class SsoConfigIn(BaseModel):
    enabled: bool = False
    issuer: str = Field("", max_length=500)
    client_id: str = Field("", max_length=300)
    client_secret: Optional[str] = Field(None, max_length=1000)  # write-only; omit to keep the stored one
    domains: List[str] = Field(default_factory=list, max_length=20)
    default_role: str = "viewer"
    enforce: bool = False


def _public(s: dict) -> dict:
    return {k: v for k, v in (s or {}).items() if k != "credential_id"} | {"has_secret": bool((s or {}).get("credential_id")),
                                                                            "callback_url": sso.callback_url()}


@router.get("/org/sso")
def get_sso(request: Request):
    p = security.require(request, "admin")
    return _public(store.org_settings(p.org_id).get("sso") or {})


@router.put("/org/sso")
async def put_sso(body: SsoConfigIn, request: Request):
    p = security.require(request, "admin")
    settings = store.org_settings(p.org_id)
    cur = settings.get("sso") or {}
    if body.enabled:
        from . import entitlements
        entitlements.require(p.org_id, "platform.sso")
    if body.default_role not in ("viewer", "member"):
        raise HTTPException(400, "Default role for provisioned users must be viewer or member")
    domains = sorted({d.strip().lower() for d in body.domains if d.strip()})
    for d in domains:
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", d):
            raise HTTPException(400, f"Invalid domain {d}")
        verified = store.q("SELECT 1 AS x FROM asm_domains WHERE org_id=? AND domain=? AND verified=1", (p.org_id, d), one=True)
        dev_ok = config.ALLOW_PRIVATE and d.endswith(".test")
        if not verified and not dev_ok:
            raise HTTPException(400, f"Verify ownership of {d} first (Attack surface → Add domain → Verify). "
                                     "This stops one organization from capturing another's users.")
        for o in store.q("SELECT id, settings FROM orgs WHERE id != ?", (p.org_id,)):
            other = (store.jload(o["settings"], {}) or {}).get("sso") or {}
            if other.get("enabled") and d in other.get("domains", []):
                raise HTTPException(409, f"{d} is already used for SSO by another organization")
    new = {"enabled": body.enabled, "issuer": body.issuer.strip().rstrip("/"), "client_id": body.client_id.strip(), "domains": domains,
           "default_role": body.default_role, "enforce": body.enforce, "credential_id": cur.get("credential_id")}
    if body.client_secret:
        if cur.get("credential_id"):
            security.delete_secret(p.org_id, cur["credential_id"])
        new["credential_id"] = security.put_secret(p.org_id, "oidc_client_secret", body.client_secret)
    if body.enabled:
        if not (new["issuer"] and new["client_id"] and new["credential_id"] and domains):
            raise HTTPException(400, "Issuer, client ID, client secret and at least one verified domain are required to enable SSO")
        try:
            await sso.discover(new["issuer"])
        except sso.SsoError as e:
            raise HTTPException(400, f"Issuer check failed: {e}")
    if body.enforce and not body.enabled:
        raise HTTPException(400, "Enable SSO before enforcing it")
    settings["sso"] = new
    store.set_org_settings(p.org_id, settings)
    store.audit(p.org_id, p.user_id, "sso.config", new["issuer"], {k: v for k, v in new.items() if k != "credential_id"}, security.client_ip(request))
    return _public(new)
