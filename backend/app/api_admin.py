"""Platform administration (operators of a hosted Cataphract, not customer org admins).

Access requires a signed-in account whose e-mail is listed in CATAPHRACT_PLATFORM_ADMINS. Nothing inside the
application can grant that, and every other account gets 404 so the surface is not even discoverable. Every
change is written to the audit log of the affected organization (or the platform log, org_id NULL).
"""
from __future__ import annotations

import time
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import billing, catalog, config, db, entitlements, security, store

router = APIRouter(prefix="/api/admin")


def require_admin(request: Request) -> security.Principal:
    p = getattr(request.state, "principal", None)
    if p is None or p.email.lower() not in config.PLATFORM_ADMINS:
        raise HTTPException(404, "Not found")
    return p


@router.get("/whoami")
def whoami(request: Request):
    p = require_admin(request)
    return {"platform_admin": True, "email": p.email}


@router.get("/overview")
def overview(request: Request):
    require_admin(request)
    now = time.time()
    subs = {r["status"]: r["n"] for r in store.q("SELECT status, COUNT(*) AS n FROM subscriptions GROUP BY status")}
    orgs = store.q("SELECT COUNT(*) AS n FROM orgs", one=True)["n"]
    month = entitlements.month()
    from .browser import available as browser_available
    from .remediation.llm import credentials_present
    return {
        "orgs": orgs, "users": store.q("SELECT COUNT(*) AS n FROM users", one=True)["n"],
        "subscriptions": {"free": max(0, orgs - sum(v for k, v in subs.items() if k != "free")), **{k: v for k, v in subs.items() if k != "free"}},
        "scans": {r["status"]: r["n"] for r in db.database().query(
            "SELECT status, COUNT(*) AS n FROM scans WHERE created>=? GROUP BY status", (now - 86400,))},
        "tasks": {r["status"]: r["n"] for r in store.q("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")},
        "credits_used_this_month": store.q("SELECT COALESCE(SUM(used),0) AS n FROM credit_usage WHERE period=?", (month,), one=True)["n"],
        "integrations": {
            "billing_enabled": config.BILLING,
            "stripe": bool(config.STRIPE_SECRET_KEY), "stripe_webhook": bool(config.STRIPE_WEBHOOK_SECRET),
            "stripe_plans": sorted(config.STRIPE_PRICES), "smtp": bool(config.SMTP_HOST),
            "github_app": bool(config.GITHUB_APP_ID), "llm": credentials_present(), "threat_intel": config.INTEL_ENABLED,
            "razorpay": bool(config.RAZORPAY_KEY_ID and config.RAZORPAY_KEY_SECRET), "razorpay_webhook": bool(config.RAZORPAY_WEBHOOK_SECRET),
            "razorpay_plans": sorted(config.RAZORPAY_PLANS), "aws_principal": bool(config.AWS_PRINCIPAL_ARN),
            "nuclei": bool(config.NUCLEI_BIN), "browser_testing": browser_available(),
            "nvd": config.NVD_ENABLED, "platform_admins": len(config.PLATFORM_ADMINS),
        },
        "catalog_version": catalog.version(),
    }


@router.get("/orgs")
def orgs(request: Request, q: str = "", limit: int = 100):
    require_admin(request)
    rows = store.q("SELECT id, name, created FROM orgs WHERE name LIKE ? OR id=? ORDER BY created DESC LIMIT ?",
                   (f"%{q[:60]}%", q[:60], max(1, min(limit, 500))))
    out = []
    for r in rows:
        s = entitlements.subscription(r["id"])
        out.append({**r, "plan": s["plan"], "status": s["status"], "members": store.q(
            "SELECT COUNT(*) AS n FROM memberships WHERE org_id=?", (r["id"],), one=True)["n"], "credits": entitlements.credits(r["id"])})
    return out


@router.get("/orgs/{org_id}")
def org_detail(org_id: str, request: Request):
    require_admin(request)
    o = store.q("SELECT id, name, created FROM orgs WHERE id=?", (org_id,), one=True)
    if not o:
        raise HTTPException(404, "Organization not found")
    return {**o, "billing": billing.summary(org_id), "ledger": entitlements.ledger(org_id, 50),
            "members": store.q("SELECT u.email, m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.org_id=?", (org_id,)),
            "failed_scans": db.database().query("SELECT id, target, created FROM scans WHERE org_id=? AND status='failed' "
                                                "ORDER BY created DESC LIMIT 20", (org_id,))}


class SubscriptionIn(BaseModel):
    plan: str = Field(max_length=60)
    status: str = Field("active", max_length=20)
    period_end: Optional[float] = None
    seats: Optional[int] = Field(None, ge=1, le=100000)
    limit_overrides: Dict[str, Dict[str, Optional[float]]] = Field(default_factory=dict)
    extra_capabilities: List[str] = Field(default_factory=list, max_length=20)
    note: str = Field("", max_length=200)


@router.put("/orgs/{org_id}/subscription")
def set_subscription(org_id: str, body: SubscriptionIn, request: Request):
    """Manual (invoice / enterprise contract) subscription. Provider-managed subscriptions should change through
    the payment provider; this is the operator override, and it is audited."""
    p = require_admin(request)
    if not store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org_id,), one=True):
        raise HTTPException(404, "Organization not found")
    if body.plan != "free" and body.plan not in catalog.plan_keys():
        raise HTTPException(400, "Unknown plan")
    if body.status not in ("free", "active", "past_due", "canceled"):
        raise HTTPException(400, "status must be free, active, past_due or canceled")
    for div, ov in body.limit_overrides.items():
        if div not in catalog.DIVISIONS or any(k not in catalog.LIMITS for k in ov):
            raise HTTPException(400, "limit_overrides must map divisions to known limit keys")
    for c in body.extra_capabilities:
        if catalog.CAPABILITIES.get(c, {}).get("division") != "platform":
            raise HTTPException(400, f"extra_capabilities may only add platform capabilities ({c})")
    meta = {"limit_overrides": body.limit_overrides, "extra_capabilities": body.extra_capabilities, "note": body.note,
            "set_by": p.email}
    if body.seats:
        meta["seats"] = body.seats
    entitlements.set_subscription(org_id, body.plan, "free" if body.plan == "free" else body.status, period_end=body.period_end,
                                  provider="manual", meta=meta)
    store.audit(org_id, p.user_id, "admin.subscription_set", body.plan, {"status": body.status, "by": p.email, "note": body.note},
                security.client_ip(request))
    return billing.summary(org_id)


class CreditGrantIn(BaseModel):
    amount: int = Field(ge=1, le=1_000_000)
    reason: str = Field(max_length=120)


@router.post("/orgs/{org_id}/credits")
def grant_credits(org_id: str, body: CreditGrantIn, request: Request):
    p = require_admin(request)
    if not store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org_id,), one=True):
        raise HTTPException(404, "Organization not found")
    entitlements.grant(org_id, body.amount, "admin_grant", p.user_id, body.reason)
    store.audit(org_id, p.user_id, "admin.credits_granted", str(body.amount), {"reason": body.reason, "by": p.email},
                security.client_ip(request))
    return entitlements.credits(org_id)


@router.get("/catalog")
def get_catalog(request: Request):
    require_admin(request)
    return {"current": catalog.current(), "version": catalog.version(), "defaults": catalog.DEFAULT_CATALOG,
            "capabilities": catalog.CAPABILITIES, "limits": catalog.LIMITS, "operations": catalog.OPERATIONS,
            "history": catalog.history()}


class CatalogIn(BaseModel):
    doc: Dict
    note: str = Field("", max_length=200)


@router.put("/catalog")
def put_catalog(body: CatalogIn, request: Request):
    p = require_admin(request)
    try:
        v = catalog.save(body.doc, p.user_id, body.note)
    except catalog.CatalogError as e:
        raise HTTPException(422, str(e))
    store.audit(None, p.user_id, "admin.catalog_saved", f"v{v}", {"note": body.note, "by": p.email}, security.client_ip(request))
    return {"version": v}


@router.get("/jobs")
def jobs(request: Request, status: str = "failed", limit: int = 100):
    require_admin(request)
    if status not in ("queued", "running", "failed", "done", "cancelled"):
        raise HTTPException(400, "bad status")
    rows = store.q("SELECT id, kind, org_id, ref_id, status, attempts, created, finished, error FROM tasks WHERE status=? "
                   "ORDER BY created DESC LIMIT ?", (status, max(1, min(limit, 500))))
    scans = db.database().query("SELECT id, org_id, target, status, created FROM scans WHERE status=? ORDER BY created DESC LIMIT ?",
                                (status, max(1, min(limit, 500)))) if status in ("failed", "running", "queued") else []
    return {"tasks": rows, "scans": scans}


@router.get("/contact-requests")
def contact_requests(request: Request, limit: int = 100):
    require_admin(request)
    return store.q("SELECT id, name, email, company, topic, message, created, handled FROM contact_requests ORDER BY created DESC LIMIT ?",
                   (max(1, min(limit, 500)),))


@router.get("/billing-events")
def billing_events(request: Request, limit: int = 100):
    require_admin(request)
    return store.q("SELECT id, org_id, type, provider, outcome, received FROM billing_events ORDER BY received DESC LIMIT ?",
                   (max(1, min(limit, 500)),))

