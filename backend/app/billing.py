"""Payments: usage counters, Stripe Checkout / customer portal and verified, idempotent webhook handling.

Plans, prices, limits and capabilities are NOT defined here: they come from the product catalog (catalog.py) and
are enforced by entitlements.py. This module only moves an organization between catalog plans when a payment
provider *confirms*, through a signature-verified webhook, that a payment succeeded or a subscription changed.
Frontend "payment success" redirects never change entitlements.

Billing is OFF by default (self-hosted: every capability, no limits). CATAPHRACT_BILLING=1 turns on plans.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import time
from datetime import datetime, timezone
from typing import Callable, Dict, Optional
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import HTTPException

from . import catalog, config, db, entitlements, store

log = logging.getLogger("cataphract.billing")

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage (
  org_id TEXT NOT NULL, metric TEXT NOT NULL, period TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, metric, period));
CREATE TABLE IF NOT EXISTS billing_events (
  id TEXT PRIMARY KEY, org_id TEXT, type TEXT NOT NULL, received {FLOAT} NOT NULL)
"""


def init():
    db.database().script(SCHEMA)
    db.database().add_column("billing_events", "provider TEXT")
    db.database().add_column("billing_events", "outcome TEXT")


def period(ts: Optional[float] = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), tz=timezone.utc).strftime("%Y-%m")


def plan_of(org_id: str) -> str:
    """The org's effective plan key: 'unlimited' (self-hosted), 'free', 'trial', a bundle key or 'division:tier'."""
    if entitlements.self_hosted():
        return "unlimited"
    return entitlements.subscription(org_id)["plan"]


# ------------------------------------------------------------------ metering (generic counters)
def usage(org_id: str, metric: str) -> int:
    r = store.q("SELECT count FROM usage WHERE org_id=? AND metric=? AND period=?", (org_id, metric, period()), one=True)
    return r["count"] if r else 0


def meter(org_id: str, metric: str, n: int = 1):
    store.x("""INSERT INTO usage (org_id, metric, period, count) VALUES (?,?,?,?)
               ON CONFLICT (org_id, metric, period) DO UPDATE SET count = usage.count + excluded.count""",
            (org_id, metric, period(), n))


def summary(org_id: str) -> Dict:
    s = entitlements.summary(org_id)
    sub = entitlements.subscription(org_id) if not s["self_hosted"] else {}
    s.update(billing_enabled=config.BILLING, plan_name=catalog.plan_name(s["plan"]),
             checkout_available=bool(config.STRIPE_SECRET_KEY and config.STRIPE_PRICES),
             razorpay_available=bool(config.RAZORPAY_KEY_ID and config.RAZORPAY_KEY_SECRET and config.RAZORPAY_PLANS),
             razorpay_plans=sorted(config.RAZORPAY_PLANS),
             addons_available=bool(config.RAZORPAY_KEY_ID and config.RAZORPAY_KEY_SECRET),
             provider=sub.get("provider"),
             checkout_plans=sorted(config.STRIPE_PRICES),
             portal_available=bool(config.STRIPE_SECRET_KEY and (sub.get("customer_ref") or store.org_settings(org_id).get("stripe_customer"))))
    return s


async def call_provider(url: str, *, client: Optional[httpx.AsyncClient] = None, **kw) -> Dict:
    """POST to a payment provider. Not retried: the provider may have acted before the connection broke, and a second
    request could create a second subscription or payment link. The customer gets a clear message and can try again."""
    own = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        r = await client.post(url, **kw)
        if r.status_code < 400:
            body = r.json()
            if isinstance(body, dict):
                return body
        log.warning("payment provider answered %s to %s", r.status_code, urlsplit(url).path)
    except (httpx.HTTPError, ValueError) as e:
        log.warning("payment provider request to %s failed: %s", urlsplit(url).path, type(e).__name__)
    finally:
        if own:
            await client.aclose()
    raise HTTPException(502, "The payment provider could not be reached or refused the request. Nothing changed in Cataphract; please try again.")


# ------------------------------------------------------------------ Stripe
STRIPE_VERSION = "2025-06-30.basil"   # the version these requests are written for; webhooks use the version set on the endpoint


async def _stripe(path: str, form: Dict) -> Dict:
    return await call_provider(f"{config.STRIPE_API}{path}", content=urlencode(form), headers={
        "Authorization": f"Bearer {config.STRIPE_SECRET_KEY}", "Content-Type": "application/x-www-form-urlencoded", "Stripe-Version": STRIPE_VERSION})


async def create_checkout(org_id: str, plan_key: str, email: str) -> str:
    if plan_key not in catalog.plan_keys():
        raise HTTPException(400, "Unknown plan")
    price = config.STRIPE_PRICES.get(plan_key)
    if not (config.STRIPE_SECRET_KEY and price):
        raise HTTPException(400, "Online checkout is not configured for this plan")
    base = config.PUBLIC_URL.rstrip("/")
    form = {"mode": "subscription", "line_items[0][price]": price, "line_items[0][quantity]": "1", "client_reference_id": org_id,
            "customer_email": email, "metadata[org_id]": org_id, "metadata[plan]": plan_key,
            "subscription_data[metadata][org_id]": org_id, "subscription_data[metadata][plan]": plan_key,
            "success_url": f"{base}/#/settings?billing=success", "cancel_url": f"{base}/#/settings?billing=cancelled"}
    url = (await _stripe("/v1/checkout/sessions", form)).get("url")
    if not url:
        raise HTTPException(502, "Payment provider returned no checkout page")
    return url


async def create_portal(org_id: str) -> str:
    """Stripe customer portal session: the owner manages payment methods, invoices and cancellation at Stripe."""
    sub = entitlements.subscription(org_id)
    customer = sub.get("customer_ref") if sub.get("provider") == "stripe" else None
    customer = customer or store.org_settings(org_id).get("stripe_customer")
    if not (config.STRIPE_SECRET_KEY and customer):
        raise HTTPException(400, "No Stripe subscription is linked to this organization yet")
    form = {"customer": customer, "return_url": f"{config.PUBLIC_URL.rstrip('/')}/#/settings"}
    url = (await _stripe("/v1/billing_portal/sessions", form)).get("url") or ""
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


_LEGACY_PLAN = {"team": "business", "enterprise": "enterprise_unified"}  # Phase-2 Stripe metadata


def apply_once(eid: str, etype: str, provider: str, org_id: Optional[str], apply: Callable[[], str]) -> str:
    """Record an event and apply its effect in one transaction, so it takes effect exactly once.

    Providers deliver at least once, and may deliver the same event twice at the same moment. The event's row is written
    first: a second delivery waits for it and then finds it taken. If anything fails the row goes too, the webhook answers
    with an error and the provider's next delivery starts clean. The organization's row is locked as well, so two
    different events for one organization are applied one after the other, never from the same starting state."""
    with db.database().transaction():
        if not store.x("INSERT INTO billing_events (id, org_id, type, received, provider, outcome) VALUES (?,?,?,?,?,?) ON CONFLICT (id) DO NOTHING",
                       (eid, org_id, etype, time.time(), provider, "processing")):
            return "duplicate"
        known = bool(org_id) and store.x("UPDATE orgs SET name=name WHERE id=?", (org_id,)) > 0
        outcome = apply() if known else "ignored"
        store.x("UPDATE billing_events SET outcome=? WHERE id=?", (outcome, eid))
    return outcome


def stale(org_id: str, created: Optional[float]) -> bool:
    """True if a newer provider event already updated this org: delayed events never roll state backwards."""
    if not created:
        return False
    last = (entitlements.subscription(org_id).get("meta") or {}).get("last_event_at") or 0
    return created < last


def apply_change(org_id: str, *, plan: Optional[str], status: str, provider: str, created: Optional[float],
                 period_end: Optional[float] = None, provider_ref: Optional[str] = None, customer_ref: Optional[str] = None,
                 cancel_at_period_end: bool = False) -> str:
    """Move an org to a provider-confirmed subscription state. Shared by every payment provider."""
    cur = entitlements.subscription(org_id)
    meta = {**(cur.get("meta") or {}), "last_event_at": created or time.time()}
    if status == "free":
        entitlements.set_subscription(org_id, "free", "free", provider=provider, meta=meta,
                                      customer_ref=customer_ref)
        outcome = "plan=free"
    else:
        plan = plan or cur.get("plan")
        if plan not in catalog.plan_keys():
            return "unknown_plan"
        entitlements.set_subscription(org_id, plan, status, period_end=period_end, provider=provider, provider_ref=provider_ref,
                                      customer_ref=customer_ref, cancel_at_period_end=cancel_at_period_end, meta=meta)
        outcome = f"plan={plan}" if status == "active" else f"{status}:{plan}"
    store.audit(org_id, None, "billing.subscription_changed", outcome, {"provider": provider, "status": status})
    return outcome


def _subscription_of(obj: Dict) -> Dict:
    """An invoice's subscription details. Stripe moved them from `subscription_details` to `parent.subscription_details`,
    and which one arrives depends on the API version set on the webhook endpoint, so both are read."""
    parent = obj.get("parent") or {}
    return parent.get("subscription_details") or obj.get("subscription_details") or {}


def _period_end(obj: Dict) -> Optional[float]:
    """When the paid period ends: on the subscription itself, or on its items in newer API versions."""
    ends = [i.get("current_period_end") for i in ((obj.get("items") or {}).get("data") or []) if i.get("current_period_end")]
    return obj.get("current_period_end") or (max(ends) if ends else None)


def handle_event(event: Dict) -> str:
    """Apply a signature-verified Stripe event exactly once. Returns a short outcome string."""
    eid = str(event.get("id", ""))[:200]
    if not eid:
        return "ignored"
    etype = event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    meta = obj.get("metadata") or {}
    if not meta.get("org_id"):
        meta = {**(_subscription_of(obj).get("metadata") or {}), **meta}
    org_id = meta.get("org_id") or obj.get("client_reference_id")
    plan = _LEGACY_PLAN.get(meta.get("plan"), meta.get("plan"))
    created = event.get("created")
    return apply_once(eid, etype, "stripe", org_id, lambda: _apply(eid, etype, obj, org_id, plan, created))


def _apply(eid: str, etype: str, obj: Dict, org_id: str, plan: Optional[str], created: Optional[float]) -> str:
    # Money first: a payment belongs in the history even when a newer event already moved the plan.
    if etype == "invoice.paid":
        store.x("""INSERT INTO billing_payments (id, org_id, provider, kind, amount, currency, status, ref, invoice_url, description, created)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (id) DO NOTHING""",
                (str(obj.get("id") or eid), org_id, "stripe", "subscription", int(obj.get("amount_paid") or 0),
                 str(obj.get("currency") or "").upper(), "captured", str(obj.get("subscription") or _subscription_of(obj).get("subscription") or ""),
                 obj.get("hosted_invoice_url") if str(obj.get("hosted_invoice_url") or "").startswith("https://") else None,
                 catalog.plan_name(plan or ""), time.time()))
        return "invoice_recorded"
    late = stale(org_id, created)
    if etype == "invoice.payment_failed":
        store.audit(org_id, None, "billing.payment_failed", str(obj.get("id", ""))[:80], {"attempt": obj.get("attempt_count")})
        cur = entitlements.subscription(org_id)
        if cur["status"] == "active" and not late:
            apply_change(org_id, plan=cur["plan"], status="past_due", provider="stripe", created=created,
                         period_end=cur.get("period_end") or time.time(), customer_ref=cur.get("customer_ref"))
        return "payment_failed"
    if late:
        return "stale"
    st = obj.get("status")
    if etype == "customer.subscription.deleted" or (etype == "customer.subscription.updated" and st in ("canceled", "unpaid", "incomplete_expired")):
        return apply_change(org_id, plan=None, status="free", provider="stripe", created=created)
    if etype == "checkout.session.completed":
        if obj.get("payment_status") not in ("paid", "no_payment_required"):
            return "unpaid"
        return apply_change(org_id, plan=plan, status="active", provider="stripe", created=created,
                            provider_ref=obj.get("subscription"), customer_ref=obj.get("customer"))
    if etype == "customer.subscription.updated" and st in ("active", "trialing"):
        ending = bool(obj.get("cancel_at_period_end"))
        return apply_change(org_id, plan=plan, status="canceled" if ending else "active", provider="stripe", created=created,
                            period_end=_period_end(obj), provider_ref=obj.get("id"), customer_ref=obj.get("customer"), cancel_at_period_end=ending)
    if etype == "customer.subscription.updated" and st == "past_due":
        return apply_change(org_id, plan=plan, status="past_due", provider="stripe", created=created,
                            period_end=_period_end(obj) or time.time(), customer_ref=obj.get("customer"))
    return "ignored"
