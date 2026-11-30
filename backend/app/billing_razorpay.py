"""Razorpay (India): subscriptions, one-time add-on purchases, verified webhooks, payment history.

Flows use Razorpay-hosted pages (the subscription's short_url and Payment Links), so the app never handles card
data and its CSP never has to allow third-party checkout scripts. Nothing on the client side changes entitlements:
only a webhook whose X-Razorpay-Signature (HMAC-SHA256 of the raw body with the webhook secret) verifies, applied
exactly once per event id, and never rolling state back when it arrives late (billing.stale).

Configuration: CATAPHRACT_RAZORPAY_KEY_ID / _KEY_SECRET (API, Basic auth), CATAPHRACT_RAZORPAY_WEBHOOK_SECRET,
CATAPHRACT_RAZORPAY_PLANS (JSON: catalog plan key -> Razorpay plan_id). Use test-mode keys (rzp_test_...) for sandbox.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Dict, List, Optional

import httpx
from fastapi import HTTPException

from . import billing, catalog, config, entitlements, store

SCHEMA = """
CREATE TABLE IF NOT EXISTS billing_payments (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, provider TEXT NOT NULL, kind TEXT NOT NULL, amount INTEGER NOT NULL,
  currency TEXT NOT NULL, status TEXT NOT NULL, ref TEXT, invoice_url TEXT, description TEXT, created {FLOAT} NOT NULL);
CREATE INDEX IF NOT EXISTS ix_payments_org ON billing_payments(org_id, created)
"""


def init():
    from . import db
    db.database().script(SCHEMA)


def configured() -> bool:
    return bool(config.RAZORPAY_KEY_ID and config.RAZORPAY_KEY_SECRET)


def _auth():
    return (config.RAZORPAY_KEY_ID, config.RAZORPAY_KEY_SECRET)


async def _post(path: str, body: Dict, client: Optional[httpx.AsyncClient] = None) -> Dict:
    own = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        r = await client.post(f"{config.RAZORPAY_API}{path}", json=body, auth=_auth())
    finally:
        if own:
            await client.aclose()
    if r.status_code >= 400:
        raise HTTPException(502, "Payment provider error")
    return r.json()


def _hosted(url: str) -> str:
    if not url.startswith("https://") or not url.split("/")[2].endswith(("razorpay.com", "rzp.io")):
        raise HTTPException(502, "Payment provider returned an unexpected URL")
    return url


async def subscribe(org_id: str, plan_key: str, email: str, client=None) -> Dict:
    if plan_key not in catalog.plan_keys():
        raise HTTPException(400, "Unknown plan")
    plan_id = config.RAZORPAY_PLANS.get(plan_key)
    if not (configured() and plan_id):
        raise HTTPException(400, "Razorpay checkout is not configured for this plan")
    sub = await _post("/subscriptions", {"plan_id": plan_id, "total_count": 120, "customer_notify": 1, "quantity": 1,
                                        "notes": {"org_id": org_id, "plan": plan_key, "email": email[:120]}}, client)
    meta = {**(entitlements.subscription(org_id).get("meta") or {}), "razorpay_pending": sub.get("id")}
    store.x("UPDATE subscriptions SET meta=? WHERE org_id=?", (json.dumps(meta), org_id))
    return {"url": _hosted(sub.get("short_url", "")), "subscription_id": sub.get("id")}


async def cancel(org_id: str, client=None) -> Dict:
    """Ask Razorpay to cancel at the end of the paid cycle; entitlements change when its webhook arrives."""
    s = entitlements.subscription(org_id)
    if s.get("provider") != "razorpay" or not s.get("provider_ref"):
        raise HTTPException(400, "No Razorpay subscription is linked to this organization")
    await _post(f"/subscriptions/{s['provider_ref']}/cancel", {"cancel_at_cycle_end": 1}, client)
    return {"ok": True, "effective": "end of the current billing cycle"}


async def buy_addon(org_id: str, addon_key: str, email: str, client=None) -> Dict:
    a = catalog.current()["addons"].get(addon_key)
    if not a or a.get("billing") != "one_time" or not a.get("price_inr_min") or a.get("price_inr_min") != a.get("price_inr_max"):
        raise HTTPException(400, "This add-on is quoted individually; contact sales")
    if not configured():
        raise HTTPException(400, "Razorpay is not configured on this instance")
    link = await _post("/payment_links", {"amount": int(a["price_inr_min"] * 100), "currency": "INR", "accept_partial": False,
                                          "description": a["name"][:200], "customer": {"email": email[:120]},
                                          "notes": {"org_id": org_id, "addon": addon_key},
                                          "callback_url": f"{config.PUBLIC_URL.rstrip('/')}/#/settings?billing=addon",
                                          "callback_method": "get"}, client)
    return {"url": _hosted(link.get("short_url", "")), "link_id": link.get("id")}


def verify_signature(payload: bytes, signature: str, secret: str) -> bool:
    if not (signature and secret):
        return False
    expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


def _payment(org_id: str, pid: str, kind: str, amount: int, currency: str, status: str, ref: str = "", invoice_url: Optional[str] = None,
             description: str = ""):
    store.x("""INSERT INTO billing_payments (id, org_id, provider, kind, amount, currency, status, ref, invoice_url, description, created)
               VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (id) DO NOTHING""",
            (pid, org_id, "razorpay", kind, amount, currency, status, ref, invoice_url, description[:200], time.time()))


def handle_event(event: Dict, event_id: str) -> str:
    """Apply a signature-verified Razorpay webhook exactly once."""
    eid = f"rzp:{event_id or ''}"[:200]
    if not event_id:
        return "ignored"
    if store.q("SELECT 1 AS x FROM billing_events WHERE id=?", (eid,), one=True):
        return "duplicate"
    etype = event.get("event", "")
    pl = event.get("payload") or {}
    sub = (pl.get("subscription") or {}).get("entity") or {}
    pay = (pl.get("payment") or {}).get("entity") or {}
    link = (pl.get("payment_link") or {}).get("entity") or {}
    refund = (pl.get("refund") or {}).get("entity") or {}
    notes = sub.get("notes") or link.get("notes") or pay.get("notes") or refund.get("notes") or {}
    org_id = notes.get("org_id") if isinstance(notes, dict) else None
    created = event.get("created_at")
    outcome = "ignored"
    if org_id and store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org_id,), one=True):
        plan = notes.get("plan")
        if etype in ("subscription.activated", "subscription.charged", "subscription.resumed") and billing.stale(org_id, created):
            outcome = "stale"
        elif etype in ("subscription.activated", "subscription.charged", "subscription.resumed"):
            outcome = billing.apply_change(org_id, plan=plan, status="active", provider="razorpay", created=created,
                                           period_end=sub.get("current_end"), provider_ref=sub.get("id"), customer_ref=sub.get("customer_id"))
            if etype == "subscription.charged" and pay:
                _payment(org_id, pay.get("id") or eid, "subscription", int(pay.get("amount") or 0), pay.get("currency") or "INR",
                         "captured", sub.get("id", ""), description=f"{catalog.plan_name(plan or '')} subscription")
        elif etype == "subscription.pending":
            outcome = billing.apply_change(org_id, plan=plan, status="past_due", provider="razorpay", created=created,
                                           period_end=sub.get("current_end") or time.time(), provider_ref=sub.get("id"))
        elif etype in ("subscription.halted", "subscription.cancelled", "subscription.completed"):
            outcome = "stale" if billing.stale(org_id, created) else billing.apply_change(org_id, plan=None, status="free",
                                                                                           provider="razorpay", created=created)
        elif etype == "payment.failed":
            store.audit(org_id, None, "billing.payment_failed", pay.get("id", ""), {"provider": "razorpay", "reason": pay.get("error_reason")})
            _payment(org_id, pay.get("id") or eid, "attempt", int(pay.get("amount") or 0), pay.get("currency") or "INR", "failed",
                     description=str(pay.get("error_description") or "")[:200])
            outcome = "payment_failed"
        elif etype == "payment_link.paid":
            addon = catalog.current()["addons"].get(notes.get("addon") or "")
            amount = int(link.get("amount_paid") or link.get("amount") or 0)
            if addon and amount >= int((addon.get("price_inr_min") or 0) * 100):
                if addon.get("credits"):
                    entitlements.grant(org_id, int(addon["credits"]), "credit_pack", None, link.get("id", ""))
                _payment(org_id, pay.get("id") or link.get("id") or eid, "addon", amount, link.get("currency") or "INR", "captured",
                         link.get("id", ""), description=addon["name"])
                store.audit(org_id, None, "billing.addon_purchased", notes.get("addon"), {"provider": "razorpay", "link": link.get("id")})
                outcome = f"addon={notes.get('addon')}"
            else:
                outcome = "addon_amount_mismatch"
        elif etype == "refund.processed":
            _payment(org_id, refund.get("id") or eid, "refund", -int(refund.get("amount") or 0), refund.get("currency") or "INR",
                     "refunded", refund.get("payment_id", ""), description="Refund")
            store.audit(org_id, None, "billing.refund", refund.get("id", ""), {"payment": refund.get("payment_id")})
            outcome = "refund_recorded"
    store.x("INSERT INTO billing_events (id, org_id, type, received, provider, outcome) VALUES (?,?,?,?,?,?) ON CONFLICT (id) DO NOTHING",
            (eid, org_id, etype, time.time(), "razorpay", outcome))
    return outcome


def payments(org_id: str, limit: int = 100) -> List[Dict]:
    return store.q("SELECT id, provider, kind, amount, currency, status, ref, invoice_url, description, created FROM billing_payments "
                   "WHERE org_id=? ORDER BY created DESC LIMIT ?", (org_id, limit))
