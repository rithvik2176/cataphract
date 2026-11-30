"""Billing endpoints: public catalog, plan & usage, trial, credits ledger, checkout, Stripe webhook."""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import billing, catalog, config, entitlements, security, store

router = APIRouter(prefix="/api")


@router.get("/catalog")
def public_catalog():
    """The pricing page's data: plans, limits, credit weights, add-ons and each capability's real implementation status."""
    return catalog.public()


@router.get("/org/billing")
def get_billing(request: Request):
    p = security.require(request)
    return billing.summary(p.org_id)


@router.get("/org/credits")
def credit_ledger(request: Request):
    p = security.require(request)
    return {"balance": entitlements.credits(p.org_id), "costs": catalog.current()["credit_costs"],
            "operations": catalog.OPERATIONS, "ledger": entitlements.ledger(p.org_id)}


@router.post("/org/billing/trial")
def start_trial(request: Request):
    p = security.require(request, "owner")
    return entitlements.start_trial(p.org_id, p.user_id, p.email, security.client_ip(request))


class CheckoutIn(BaseModel):
    plan: str = Field(max_length=60)


@router.post("/org/billing/checkout")
async def checkout(body: CheckoutIn, request: Request):
    p = security.require(request, "owner")
    if not config.BILLING:
        raise HTTPException(400, "Billing is disabled on this instance")
    url = await billing.create_checkout(p.org_id, body.plan, p.email)
    store.audit(p.org_id, p.user_id, "billing.checkout_started", body.plan, ip=security.client_ip(request))
    return {"url": url}


@router.post("/org/billing/portal")
async def portal(request: Request):
    p = security.require(request, "owner")
    if not config.BILLING:
        raise HTTPException(400, "Billing is disabled on this instance")
    url = await billing.create_portal(p.org_id)
    store.audit(p.org_id, p.user_id, "billing.portal_opened", "", ip=security.client_ip(request))
    return {"url": url}


@router.post("/billing/stripe/webhook")
async def stripe_webhook(request: Request):
    if not config.STRIPE_WEBHOOK_SECRET:
        raise HTTPException(404, "Not configured")
    payload = await request.body()
    if len(payload) > 1_000_000 or not billing.verify_stripe_signature(payload, request.headers.get("stripe-signature", ""), config.STRIPE_WEBHOOK_SECRET):
        raise HTTPException(400, "Invalid signature")
    try:
        event = json.loads(payload)
    except ValueError:
        raise HTTPException(400, "Invalid payload")
    return {"received": True, "outcome": billing.handle_event(event)}


# ------------------------------------------------------------------ Razorpay
@router.post("/org/billing/razorpay/subscribe")
async def rzp_subscribe(body: CheckoutIn, request: Request):
    from . import billing_razorpay
    p = security.require(request, "owner")
    if not config.BILLING:
        raise HTTPException(400, "Billing is disabled on this instance")
    out = await billing_razorpay.subscribe(p.org_id, body.plan, p.email)
    store.audit(p.org_id, p.user_id, "billing.checkout_started", body.plan, {"provider": "razorpay"}, security.client_ip(request))
    return out


@router.post("/org/billing/addons/{addon_key}/buy")
async def buy_addon(addon_key: str, request: Request):
    from . import billing_razorpay
    p = security.require(request, "owner")
    if not config.BILLING:
        raise HTTPException(400, "Billing is disabled on this instance")
    out = await billing_razorpay.buy_addon(p.org_id, addon_key[:60], p.email)
    store.audit(p.org_id, p.user_id, "billing.addon_checkout", addon_key[:60], {"provider": "razorpay"}, security.client_ip(request))
    return out


@router.post("/org/billing/cancel")
async def cancel_subscription(request: Request):
    """Cancel at the end of the paid cycle. Data is never deleted; the org moves to Free when the provider confirms."""
    from . import billing_razorpay
    p = security.require(request, "owner")
    sub = entitlements.subscription(p.org_id)
    if sub.get("provider") == "razorpay":
        out = await billing_razorpay.cancel(p.org_id)
    elif sub.get("provider") == "stripe":
        out = {"url": await billing.create_portal(p.org_id)}  # Stripe cancellation happens in its customer portal
    else:
        raise HTTPException(400, "No paid subscription to cancel")
    store.audit(p.org_id, p.user_id, "billing.cancel_requested", sub.get("plan") or "", ip=security.client_ip(request))
    return out


@router.get("/org/billing/payments")
def payment_history(request: Request):
    from . import billing_razorpay
    p = security.require(request, "admin")
    return billing_razorpay.payments(p.org_id)


@router.post("/billing/razorpay/webhook")
async def razorpay_webhook(request: Request):
    from . import billing_razorpay
    if not config.RAZORPAY_WEBHOOK_SECRET:
        raise HTTPException(404, "Not configured")
    payload = await request.body()
    if len(payload) > 1_000_000 or not billing_razorpay.verify_signature(payload, request.headers.get("x-razorpay-signature", ""),
                                                                          config.RAZORPAY_WEBHOOK_SECRET):
        raise HTTPException(400, "Invalid signature")
    try:
        event = json.loads(payload)
    except ValueError:
        raise HTTPException(400, "Invalid payload")
    return {"received": True, "outcome": billing_razorpay.handle_event(event, request.headers.get("x-razorpay-event-id", ""))}
