"""Payment webhook handling: signature verification, idempotency, delayed events, lifecycle and Stripe requests."""
import hashlib
import hmac
import json
import secrets
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import billing, config, entitlements, store  # noqa: E402

SECRET = "whsec_test_secret"


def sign(payload: bytes, ts=None, secret=SECRET):
    ts = int(ts or time.time())
    return f"t={ts},v1=" + hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()


@pytest.fixture()
def org(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "T", time.time(), "{}"))
    return oid


def ev(org, etype, obj, eid=None, created=None):
    obj = {"metadata": {"org_id": org, **(obj.pop("metadata", {}))}, **obj}
    return {"id": eid or f"evt_{etype}_{org}_{secrets.token_hex(8)}", "type": etype, "created": created or time.time(), "data": {"object": obj}}


def test_signature_verification():
    body = b'{"id":"evt_1"}'
    assert billing.verify_stripe_signature(body, sign(body), SECRET)
    assert not billing.verify_stripe_signature(body + b" ", sign(body), SECRET)          # tampered payload
    assert not billing.verify_stripe_signature(body, sign(body, ts=time.time() - 3600), SECRET)  # replayed (stale)
    assert not billing.verify_stripe_signature(body, sign(body, secret="other"), SECRET)
    assert not billing.verify_stripe_signature(body, "garbage", SECRET)


def test_successful_payment_activates_plan_and_duplicate_is_ignored(org):
    unpaid = ev(org, "checkout.session.completed", {"client_reference_id": org, "payment_status": "unpaid", "metadata": {"plan": "business"}})
    assert billing.handle_event(unpaid) == "unpaid" and billing.plan_of(org) == "free"
    paid = ev(org, "checkout.session.completed", {"payment_status": "paid", "customer": "cus_1", "subscription": "sub_1",
                                                  "metadata": {"plan": "business"}})
    assert billing.handle_event(paid) == "plan=business" and billing.plan_of(org) == "business"
    assert billing.handle_event(paid) == "duplicate"
    ent = entitlements.entitlements(org)
    assert ent["divisions"]["web"]["tier"] == "professional" and ent["divisions"]["ai"]["tier"] == "essential"


def test_unknown_plan_in_metadata_is_rejected(org):
    out = billing.handle_event(ev(org, "checkout.session.completed", {"payment_status": "paid", "metadata": {"plan": "ultra_mega"}}))
    assert out == "unknown_plan" and billing.plan_of(org) == "free"


def test_delayed_event_never_rolls_state_back(org):
    now = time.time()
    assert billing.handle_event(ev(org, "customer.subscription.updated", {"status": "active", "current_period_end": now + 30 * 86400,
                                                                          "metadata": {"plan": "business_plus"}}, created=now)) == "plan=business_plus"
    # an older "deleted" event arriving late must not downgrade the newer active state
    assert billing.handle_event(ev(org, "customer.subscription.deleted", {}, created=now - 600)) == "stale"
    assert billing.plan_of(org) == "business_plus"


def test_upgrade_downgrade_cancel_and_failed_payment(org):
    t = time.time()
    billing.handle_event(ev(org, "customer.subscription.updated", {"status": "active", "current_period_end": t + 86400 * 30,
                                                                   "metadata": {"plan": "web:essential"}}, created=t))
    assert entitlements.entitlements(org)["divisions"]["web"]["tier"] == "essential"
    billing.handle_event(ev(org, "customer.subscription.updated", {"status": "active", "current_period_end": t + 86400 * 30,
                                                                   "metadata": {"plan": "web:enterprise"}}, created=t + 1))
    assert entitlements.has(org, "web.pentest_high_impact")                             # upgrade
    billing.handle_event(ev(org, "customer.subscription.updated", {"status": "active", "current_period_end": t + 86400 * 30,
                                                                   "metadata": {"plan": "web:professional"}}, created=t + 2))
    assert not entitlements.has(org, "web.pentest_high_impact") and entitlements.has(org, "web.autonomous_pentest")  # downgrade
    assert billing.handle_event(ev(org, "invoice.payment_failed", {"id": "in_1", "attempt_count": 1}, created=t + 3)) == "payment_failed"
    assert entitlements.subscription(org)["status"] == "past_due"
    assert entitlements.has(org, "web.autonomous_pentest")                               # grace period keeps entitlements
    assert "billing.payment_failed" in [a["action"] for a in store.audit_list(org)]
    billing.handle_event(ev(org, "customer.subscription.updated", {"status": "active", "cancel_at_period_end": True,
                                                                   "current_period_end": t + 86400 * 30, "metadata": {"plan": "web:professional"}},
                            created=t + 4))
    s = entitlements.subscription(org)
    assert s["status"] == "canceled" and entitlements.has(org, "web.autonomous_pentest")  # until period end
    assert entitlements.subscription(org, now=t + 86400 * 31)["status"] == "free"          # then Free
    assert billing.handle_event(ev(org, "customer.subscription.updated", {"status": "unpaid", "metadata": {"plan": "web:professional"}},
                                   created=t + 5)) == "plan=free"


def test_legacy_team_metadata_maps_to_business(org):
    assert billing.handle_event(ev(org, "checkout.session.completed", {"payment_status": "paid", "metadata": {"plan": "team"}})) == "plan=business"


def test_self_hosted_is_unlimited(org, monkeypatch):
    monkeypatch.setattr(config, "BILLING", False)
    assert billing.plan_of(org) == "unlimited"
    ent = entitlements.entitlements(org)
    assert ent["self_hosted"] and "web.pentest_high_impact" in ent["capabilities"]
    assert "platform.white_label" not in ent["capabilities"]  # not implemented yet, so not granted even self-hosted
    for _ in range(50):
        entitlements.check_scan_quota(org, "web")
        entitlements.count_scan(org, "web")
    assert entitlements.spend(org, "autonomous_pentest") == 0


def _fake_stripe(monkeypatch, calls):
    import httpx
    from urllib.parse import parse_qs

    def handler(req: httpx.Request):
        calls.append((req.url.path, req.headers.get("authorization"), {k: v[0] for k, v in parse_qs(req.content.decode()).items()}))
        if req.url.path == "/v1/checkout/sessions":
            return httpx.Response(200, json={"id": "cs_1", "url": "https://checkout.stripe.com/c/pay/cs_1"})
        if req.url.path == "/v1/billing_portal/sessions":
            return httpx.Response(200, json={"id": "bps_1", "url": "https://billing.stripe.com/p/session/bps_1"})
        return httpx.Response(404, json={})
    real = httpx.AsyncClient
    monkeypatch.setattr(billing.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr(config, "STRIPE_SECRET_KEY", "sk_test_lab")
    monkeypatch.setattr(config, "STRIPE_PRICES", {"business": "price_business"})


def test_checkout_and_portal_requests(org, monkeypatch):
    import asyncio
    calls = []
    _fake_stripe(monkeypatch, calls)
    url = asyncio.run(billing.create_checkout(org, "business", "owner@lab.test"))
    path, auth, form = calls[-1]
    assert url.startswith("https://checkout.stripe.com/") and auth == "Bearer sk_test_lab"
    assert form["client_reference_id"] == org and form["metadata[plan]"] == "business" and form["line_items[0][price]"] == "price_business"
    with pytest.raises(HTTPException):
        asyncio.run(billing.create_checkout(org, "no_such_plan", "owner@lab.test"))
    with pytest.raises(HTTPException):  # no customer linked yet
        asyncio.run(billing.create_portal(org))
    assert billing.summary(org)["portal_available"] is False
    billing.handle_event(ev(org, "checkout.session.completed", {"payment_status": "paid", "customer": "cus_lab", "metadata": {"plan": "business"}}))
    assert billing.summary(org)["portal_available"] is True
    assert asyncio.run(billing.create_portal(org)) == "https://billing.stripe.com/p/session/bps_1"
    assert calls[-1][0] == "/v1/billing_portal/sessions" and calls[-1][2]["customer"] == "cus_lab"


def test_webhook_endpoint_rejects_bad_signature_and_applies_good(org, monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    monkeypatch.setattr(config, "STRIPE_WEBHOOK_SECRET", SECRET)
    tc = TestClient(app)
    body = json.dumps(ev(org, "checkout.session.completed", {"payment_status": "paid", "metadata": {"plan": "developer"}})).encode()
    assert tc.post("/api/billing/stripe/webhook", content=body, headers={"stripe-signature": "t=1,v1=00"}).status_code == 400
    r = tc.post("/api/billing/stripe/webhook", content=body, headers={"stripe-signature": sign(body)})
    assert r.status_code == 200 and r.json()["outcome"] == "plan=developer"
    r = tc.post("/api/billing/stripe/webhook", content=body, headers={"stripe-signature": sign(body)})
    assert r.json()["outcome"] == "duplicate"


def test_stripe_invoice_paid_is_in_payment_history(org):
    from app import billing_razorpay
    iid = "in_" + secrets.token_hex(5)
    out = billing.handle_event(ev(org, "invoice.paid", {"id": iid, "amount_paid": 1299900, "currency": "inr", "subscription": "sub_s",
                                                       "hosted_invoice_url": "https://invoice.stripe.com/i/x", "metadata": {"plan": "business"}}))
    assert out == "invoice_recorded"
    p = billing_razorpay.payments(org)[0]
    assert p["provider"] == "stripe" and p["amount"] == 1299900 and p["invoice_url"].startswith("https://invoice.stripe.com/")
