"""Razorpay: signature verification, subscription lifecycle, idempotency, delayed events, add-on credits, refunds,
hosted-page requests (mocked API), and the signed webhook endpoint."""
import asyncio
import hashlib
import hmac
import json
import secrets
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import billing_razorpay as rzp, config, entitlements, store  # noqa: E402

SECRET = "rzp_whsec_test"


def sig(body: bytes, secret=SECRET):
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


@pytest.fixture()
def org(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "R", time.time(), "{}"))
    return oid


def sub_event(org, etype, plan="business", created=None, current_end=None, payment=None):
    pl = {"subscription": {"entity": {"id": "sub_1", "customer_id": "cust_1", "current_end": current_end or time.time() + 30 * 86400,
                                      "notes": {"org_id": org, "plan": plan}}}}
    if payment:
        pl["payment"] = {"entity": payment}
    return {"event": etype, "created_at": created or time.time(), "payload": pl}


def eid():
    return "evt_" + secrets.token_hex(6)


def test_signature():
    body = b'{"event":"x"}'
    assert rzp.verify_signature(body, sig(body), SECRET)
    assert not rzp.verify_signature(body + b" ", sig(body), SECRET)
    assert not rzp.verify_signature(body, sig(body, "other"), SECRET)
    assert not rzp.verify_signature(body, "", SECRET)


def test_subscription_lifecycle(org):
    t = time.time()
    e1 = eid()
    pay = {"id": "pay_" + secrets.token_hex(4), "amount": 1299900, "currency": "INR"}
    assert rzp.handle_event(sub_event(org, "subscription.charged", created=t, payment=pay), e1) == "plan=business"
    assert rzp.handle_event(sub_event(org, "subscription.charged", created=t, payment=pay), e1) == "duplicate"   # idempotent
    s = entitlements.subscription(org)
    assert s["provider"] == "razorpay" and s["provider_ref"] == "sub_1" and entitlements.has(org, "web.autonomous_pentest")
    assert rzp.payments(org)[0]["amount"] == 1299900
    assert rzp.handle_event(sub_event(org, "subscription.pending", created=t + 1), eid()).startswith("past_due")
    assert entitlements.has(org, "web.autonomous_pentest")                                              # grace period
    assert rzp.handle_event(sub_event(org, "subscription.cancelled", created=t - 100), eid()) == "stale"  # delayed event
    assert rzp.handle_event(sub_event(org, "subscription.activated", plan="web:enterprise", created=t + 2), eid()) == "plan=web:enterprise"
    assert entitlements.has(org, "web.pentest_high_impact")                                             # upgrade
    assert rzp.handle_event(sub_event(org, "subscription.charged", plan="web:essential", created=t + 3), eid()) == "plan=web:essential"
    assert not entitlements.has(org, "web.autonomous_pentest")                                          # downgrade
    assert rzp.handle_event(sub_event(org, "subscription.cancelled", created=t + 4), eid()) == "plan=free"
    assert entitlements.subscription(org)["status"] == "free"


def test_failed_payment_and_refund_are_recorded(org):
    ev = {"event": "payment.failed", "created_at": time.time(), "payload": {"payment": {"entity": {
        "id": "pay_" + secrets.token_hex(4), "amount": 599900, "currency": "INR", "error_reason": "payment_failed", "notes": {"org_id": org}}}}}
    assert rzp.handle_event(ev, eid()) == "payment_failed"
    ev = {"event": "refund.processed", "created_at": time.time(), "payload": {"refund": {"entity": {
        "id": "rfnd_" + secrets.token_hex(4), "amount": 599900, "currency": "INR", "payment_id": "pay_x", "notes": {"org_id": org}}}}}
    assert rzp.handle_event(ev, eid()) == "refund_recorded"
    kinds = {p["kind"]: p for p in rzp.payments(org)}
    assert kinds["attempt"]["status"] == "failed" and kinds["refund"]["amount"] == -599900
    assert {"billing.payment_failed", "billing.refund"} <= {a["action"] for a in store.audit_list(org)}


def test_credit_pack_grants_only_full_payment(org):
    entitlements.set_subscription(org, "web:essential", "active", provider="manual")
    before = entitlements.credits(org)["remaining"]

    def paid(amount):
        return {"event": "payment_link.paid", "created_at": time.time(), "payload": {
            "payment_link": {"entity": {"id": "plink_" + secrets.token_hex(3), "amount_paid": amount, "currency": "INR",
                                        "notes": {"org_id": org, "addon": "credit_pack_500"}}},
            "payment": {"entity": {"id": "pay_" + secrets.token_hex(3)}}}}
    assert rzp.handle_event(paid(100), eid()) == "addon_amount_mismatch"
    assert entitlements.credits(org)["remaining"] == before
    assert rzp.handle_event(paid(249900), eid()) == "addon=credit_pack_500"
    assert entitlements.credits(org)["remaining"] == before + 500


def test_hosted_page_requests(org, monkeypatch):
    calls = []

    def handler(req):
        calls.append((req.url.path, json.loads(req.content), req.headers.get("authorization")))
        if req.url.path.endswith("/subscriptions"):
            return httpx.Response(200, json={"id": "sub_9", "short_url": "https://rzp.io/i/abc"})
        if req.url.path.endswith("/payment_links"):
            return httpx.Response(200, json={"id": "plink_9", "short_url": "https://rzp.io/l/xyz"})
        return httpx.Response(404)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(config, "RAZORPAY_KEY_ID", "rzp_test_key")
    monkeypatch.setattr(config, "RAZORPAY_KEY_SECRET", "secret")
    monkeypatch.setattr(config, "RAZORPAY_PLANS", {"business": "plan_B"})
    out = asyncio.run(rzp.subscribe(org, "business", "owner@lab.test", client))
    assert out["url"] == "https://rzp.io/i/abc" and calls[0][1]["plan_id"] == "plan_B" and calls[0][1]["notes"]["org_id"] == org
    assert calls[0][2].startswith("Basic ")
    with pytest.raises(HTTPException):
        asyncio.run(rzp.subscribe(org, "web:professional", "o@lab.test", client))   # no Razorpay plan mapped
    link = asyncio.run(rzp.buy_addon(org, "credit_pack_500", "o@lab.test", client))
    assert link["url"] == "https://rzp.io/l/xyz" and calls[-1][1]["amount"] == 249900
    with pytest.raises(HTTPException):
        asyncio.run(rzp.buy_addon(org, "web_pentest", "o@lab.test", client))       # quoted range: not self-serve


def test_webhook_endpoint(org, monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    monkeypatch.setattr(config, "RAZORPAY_WEBHOOK_SECRET", SECRET)
    tc = TestClient(app)
    body = json.dumps(sub_event(org, "subscription.activated", plan="developer")).encode()
    e = eid()
    assert tc.post("/api/billing/razorpay/webhook", content=body, headers={"x-razorpay-signature": "0" * 64, "x-razorpay-event-id": e}).status_code == 400
    r = tc.post("/api/billing/razorpay/webhook", content=body, headers={"x-razorpay-signature": sig(body), "x-razorpay-event-id": e})
    assert r.status_code == 200 and r.json()["outcome"] == "plan=developer"
    r = tc.post("/api/billing/razorpay/webhook", content=body, headers={"x-razorpay-signature": sig(body), "x-razorpay-event-id": e})
    assert r.json()["outcome"] == "duplicate"
