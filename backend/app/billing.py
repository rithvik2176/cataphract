"""Plans, quotas, usage metering and Stripe billing hooks.

Billing is OFF by default (self-hosted: every org gets the unlimited plan). With
CATAPHRACT_BILLING=1 new orgs start on the free plan and limits are enforced (HTTP 402).

Stripe: Checkout sessions are created server-side (CATAPHRACT_STRIPE_SECRET_KEY); the plan only
changes when a *signature-verified* webhook (CATAPHRACT_STRIPE_WEBHOOK_SECRET) confirms payment.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from datetime import datetime, timezone
from typing import Dict, Optional
from urllib.parse import urlencode

import httpx
from fastapi import HTTPException

from . import config, store

UNLIMITED = None
PLANS: Dict[str, Dict] = {
    "free": {"name": "Free", "price_usd": 0, "limits": {"scans_per_month": 20, "remediation_jobs_per_month": 5, "monitors": 1,
                                                        "repositories": 1, "asm_domains": 1, "seats": 3},
             "features": {"sso": False, "api_scans": True, "llm_scans": False, "llm_remediation": False}},
    "team": {"name": "Team", "price_usd": 499, "limits": {"scans_per_month": 500, "remediation_jobs_per_month": 200, "monitors": 25,
                                                          "repositories": 25, "asm_domains": 10, "seats": 25},
             "features": {"sso": False, "api_scans": True, "llm_scans": True, "llm_remediation": True}},
    "enterprise": {"name": "Enterprise", "price_usd": None, "limits": {k: UNLIMITED for k in ("scans_per_month", "remediation_jobs_per_month", "monitors",
                                                                                              "repositories", "asm_domains", "seats")},
                   "features": {"sso": True, "api_scans": True, "llm_scans": True, "llm_remediation": True}},
    "unlimited": {"name": "Self-hosted", "price_usd": None, "limits": {k: UNLIMITED for k in ("scans_per_month", "remediation_jobs_per_month", "monitors",
                                                                                              "repositories", "asm_domains", "seats")},
                  "features": {"sso": True, "api_scans": True, "llm_scans": True, "llm_remediation": True}},
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS usage (
  org_id TEXT NOT NULL, metric TEXT NOT NULL, period TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, metric, period));
CREATE TABLE IF NOT EXISTS billing_events (
  id TEXT PRIMARY KEY, org_id TEXT, type TEXT NOT NULL, received {FLOAT} NOT NULL)
"""


def init():
    from . import db
    db.database().script(SCHEMA)


def period(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), tz=timezone.utc).strftime("%Y-%m")


def plan_of(org_id: str) -> str:
    if not config.BILLING:
        return "unlimited"
    return store.org_settings(org_id).get("plan") or "free"


def plan(org_id: str) -> Dict:
    return PLANS[plan_of(org_id)]


# ------------------------------------------------------------------ metering
def usage(org_id: str, metric: str) -> int:
    r = store.q("SELECT count FROM usage WHERE org_id=? AND metric=? AND period=?", (org_id, metric, period()), one=True)
    return r["count"] if r else 0


def meter(org_id: str, metric: str, n: int = 1):
    store.x("""INSERT INTO usage (org_id, metric, period, count) VALUES (?,?,?,?)
               ON CONFLICT (org_id, metric, period) DO UPDATE SET count = usage.count + excluded.count""",
            (org_id, metric, period(), n))


COUNTERS = {  # limits on current totals rather than monthly usage
    "monitors": "SELECT COUNT(*) AS n FROM monitors WHERE org_id=?",
    "repositories": "SELECT COUNT(*) AS n FROM repositories WHERE org_id=?",
    "asm_domains": "SELECT COUNT(*) AS n FROM asm_domains WHERE org_id=?",
    "seats": "SELECT COUNT(*) AS n FROM memberships WHERE org_id=?",
}
MONTHLY = {"scans_per_month": "scans", "remediation_jobs_per_month": "remediation_jobs"}


def current(org_id: str, limit_key: str) -> int:
    if limit_key in MONTHLY:
        return usage(org_id, MONTHLY[limit_key])
    return store.q(COUNTERS[limit_key], (org_id,), one=True)["n"]


def check(org_id: str, limit_key: str, adding: int = 1):
    """Raise 402 if adding would exceed the org's plan limit."""
    p = plan(org_id)
    lim = p["limits"].get(limit_key)
    if lim is UNLIMITED:
        return
    used = current(org_id, limit_key)
    if used + adding > lim:
        raise HTTPException(402, f"{p['name']} plan limit reached: {limit_key.replace('_', ' ')} ({used}/{lim}). Upgrade in Settings → Plan & usage.")


def require_feature(org_id: str, feature: str):
    p = plan(org_id)
    if not p["features"].get(feature):
        raise HTTPException(402, f"{feature.replace('_', ' ').upper() if feature == 'sso' else feature.replace('_', ' ').capitalize()} "
                                 f"is not included in the {p['name']} plan. Upgrade in Settings → Plan & usage.")


def summary(org_id: str) -> Dict:
    key = plan_of(org_id)
    p = PLANS[key]
    return {"billing_enabled": config.BILLING, "plan": key, "plan_name": p["name"], "features": p["features"], "period": period(),
            "limits": {k: {"limit": v, "used": current(org_id, k)} for k, v in p["limits"].items()},
            "plans": {k: {"name": v["name"], "price_usd": v["price_usd"], "limits": v["limits"], "features": v["features"]}
                      for k, v in PLANS.items() if k != "unlimited"},
            "checkout_available": bool(config.STRIPE_SECRET_KEY and config.STRIPE_PRICES),
            "portal_available": bool(config.STRIPE_SECRET_KEY and store.org_settings(org_id).get("stripe_customer"))}


# ------------------------------------------------------------------ Stripe
async def create_checkout(org_id: str, plan_key: str, email: str) -> str:
    price = config.STRIPE_PRICES.get(plan_key)
    if not (config.STRIPE_SECRET_KEY and price):
        raise HTTPException(400, "Online checkout is not configured for this plan")
    base = config.PUBLIC_URL.rstrip("/")
    form = {"mode": "subscription", "line_items[0][price]": price, "line_items[0][quantity]": "1", "client_reference_id": org_id,
            "customer_email": email, "metadata[org_id]": org_id, "metadata[plan]": plan_key,
            "subscription_data[metadata][org_id]": org_id, "subscription_data[metadata][plan]": plan_key,
            "success_url": f"{base}/#/settings?billing=success", "cancel_url": f"{base}/#/settings?billing=cancelled"}
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(f"{config.STRIPE_API}/v1/checkout/sessions", content=urlencode(form),
                         headers={"Authorization": f"Bearer {config.STRIPE_SECRET_KEY}", "Content-Type": "application/x-www-form-urlencoded"})
    if r.status_code >= 400:
        raise HTTPException(502, "Payment provider error")
    return r.json()["url"]


async def create_portal(org_id: str) -> str:
    """Stripe customer portal session: the owner manages payment methods, invoices and cancellation at Stripe."""
    customer = store.org_settings(org_id).get("stripe_customer")
    if not (config.STRIPE_SECRET_KEY and customer):
        raise HTTPException(400, "No Stripe subscription is linked to this organization yet")
    form = {"customer": customer, "return_url": f"{config.PUBLIC_URL.rstrip('/')}/#/settings"}
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post(f"{config.STRIPE_API}/v1/billing_portal/sessions", content=urlencode(form),
                         headers={"Authorization": f"Bearer {config.STRIPE_SECRET_KEY}", "Content-Type": "application/x-www-form-urlencoded"})
    if r.status_code >= 400:
        raise HTTPException(502, "Payment provider error")
    url = r.json().get("url", "")
    if not url.startswith("https://") and not url.startswith(config.STRIPE_API):
        raise HTTPException(502, "Payment provider returned an unexpected portal URL")
    return url


def verify_stripe_signature(payload: bytes, header: str, secret: str, tolerance: int = 300, now: Optional[float] = None) -> bool:
    """Stripe-Signature: t=<ts>,v1=<hex hmac-sha256(secret, "<ts>.<payload>")>[,v1=...]"""
    try:
        parts = [p.split("=", 1) for p in header.split(",")]
        ts = int(next(v for k, v in parts if k == "t"))
        sigs = [v for k, v in parts if k == "v1"]
    except (StopIteration, ValueError):
        return False
    if abs((now or time.time()) - ts) > tolerance:
        return False
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, s) for s in sigs)


def handle_event(event: Dict) -> str:
    """Apply a verified Stripe event idempotently. Returns a short outcome string."""
    eid = event.get("id", "")
    if store.q("SELECT 1 AS x FROM billing_events WHERE id=?", (eid,), one=True):
        return "duplicate"
    obj = (event.get("data") or {}).get("object") or {}
    meta = obj.get("metadata") or {}
    org_id = meta.get("org_id") or obj.get("client_reference_id")
    outcome = "ignored"
    if org_id and store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org_id,), one=True):
        settings = store.org_settings(org_id)
        lapsed = event.get("type") == "customer.subscription.updated" and obj.get("status") in ("canceled", "unpaid", "incomplete_expired")
        if event.get("type") == "customer.subscription.deleted" or lapsed:
            settings["plan"] = "free"
            outcome = "plan=free"
        elif event.get("type") in ("checkout.session.completed", "customer.subscription.updated") and meta.get("plan") in ("team", "enterprise"):
            status = obj.get("status", "active")
            if event["type"] == "checkout.session.completed" and obj.get("payment_status") not in ("paid", "no_payment_required"):
                outcome = "unpaid"
            elif status in ("active", "trialing", "complete"):
                settings.update(plan=meta["plan"], stripe_customer=obj.get("customer") or settings.get("stripe_customer"))
                outcome = f"plan={meta['plan']}"
        elif event.get("type") == "invoice.payment_failed":
            store.audit(org_id, None, "billing.payment_failed", str(obj.get("id", ""))[:80], {"attempt": obj.get("attempt_count")})
            outcome = "payment_failed"
        if outcome.startswith("plan="):
            store.set_org_settings(org_id, settings)
            store.audit(org_id, None, "billing.plan_changed", outcome, {"event": event.get("type"), "id": eid})
    store.x("INSERT INTO billing_events (id, org_id, type, received) VALUES (?,?,?,?)", (eid, org_id, event.get("type", ""), time.time()))
    return outcome
