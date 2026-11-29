"""Unit tests for plans, quotas and Stripe webhook handling."""
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import billing, config, store  # noqa: E402

SECRET = "whsec_test_secret"


def sign(payload: bytes, ts=None, secret=SECRET):
    ts = int(ts or time.time())
    return f"t={ts},v1=" + hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()


@pytest.fixture()
def org(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    billing.init()
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "T", time.time(), "{}"))
    return oid


def test_signature_verification():
    body = b'{"id":"evt_1"}'
    assert billing.verify_stripe_signature(body, sign(body), SECRET)
    assert not billing.verify_stripe_signature(body + b" ", sign(body), SECRET)          # tampered payload
    assert not billing.verify_stripe_signature(body, sign(body, ts=time.time() - 3600), SECRET)  # replayed (stale)
    assert not billing.verify_stripe_signature(body, sign(body, secret="other"), SECRET)
    assert not billing.verify_stripe_signature(body, "garbage", SECRET)


def test_quota_enforced_and_metered(org):
    assert billing.plan_of(org) == "free"
    for _ in range(20):
        billing.check(org, "scans_per_month")
        billing.meter(org, "scans")
    with pytest.raises(HTTPException) as e:
        billing.check(org, "scans_per_month")
    assert e.value.status_code == 402
    with pytest.raises(HTTPException):
        billing.require_feature(org, "sso")


def test_webhook_upgrades_idempotently_and_ignores_unpaid(org):
    ev = {"id": "evt_" + org, "type": "checkout.session.completed",
          "data": {"object": {"client_reference_id": org, "payment_status": "unpaid", "metadata": {"org_id": org, "plan": "team"}}}}
    assert billing.handle_event(ev) == "unpaid" and billing.plan_of(org) == "free"
    ev2 = json.loads(json.dumps(ev))
    ev2["id"] += "_paid"
    ev2["data"]["object"]["payment_status"] = "paid"
    assert billing.handle_event(ev2) == "plan=team" and billing.plan_of(org) == "team"
    assert billing.handle_event(ev2) == "duplicate"
    billing.check(org, "scans_per_month")  # team limit is much higher
    cancel = {"id": "evt_del_" + org, "type": "customer.subscription.deleted", "data": {"object": {"metadata": {"org_id": org}}}}
    assert billing.handle_event(cancel) == "plan=free"


def test_self_hosted_is_unlimited(org, monkeypatch):
    monkeypatch.setattr(config, "BILLING", False)
    assert billing.plan_of(org) == "unlimited"
    for _ in range(50):
        billing.check(org, "scans_per_month")
        billing.meter(org, "scans")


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
    monkeypatch.setattr(config, "STRIPE_PRICES", {"team": "price_team"})


def test_checkout_and_portal_requests(org, monkeypatch):
    import asyncio
    calls = []
    _fake_stripe(monkeypatch, calls)
    url = asyncio.run(billing.create_checkout(org, "team", "owner@lab.test"))
    path, auth, form = calls[-1]
    assert url.startswith("https://checkout.stripe.com/") and auth == "Bearer sk_test_lab"
    assert form["client_reference_id"] == org and form["metadata[plan]"] == "team" and form["line_items[0][price]"] == "price_team"
    with pytest.raises(HTTPException):  # no customer linked yet
        asyncio.run(billing.create_portal(org))
    assert billing.summary(org)["portal_available"] is False
    billing.handle_event({"id": f"evt_p_{org}", "type": "checkout.session.completed", "data": {"object": {
        "client_reference_id": org, "payment_status": "paid", "status": "complete", "customer": "cus_lab", "metadata": {"org_id": org, "plan": "team"}}}})
    assert billing.summary(org)["portal_available"] is True
    assert asyncio.run(billing.create_portal(org)) == "https://billing.stripe.com/p/session/bps_1"
    assert calls[-1][0] == "/v1/billing_portal/sessions" and calls[-1][2]["customer"] == "cus_lab"


def test_unpaid_subscription_downgrades_and_payment_failure_is_audited(org):
    billing.handle_event({"id": f"evt_u1_{org}", "type": "customer.subscription.updated", "data": {"object": {
        "status": "active", "customer": "cus_x", "metadata": {"org_id": org, "plan": "team"}}}})
    assert billing.plan_of(org) == "team"
    assert billing.handle_event({"id": f"evt_f_{org}", "type": "invoice.payment_failed", "data": {"object": {
        "id": "in_1", "attempt_count": 2, "metadata": {"org_id": org}}}}) == "payment_failed"
    assert billing.handle_event({"id": f"evt_u2_{org}", "type": "customer.subscription.updated", "data": {"object": {
        "status": "unpaid", "metadata": {"org_id": org, "plan": "team"}}}}) == "plan=free"
    assert billing.plan_of(org) == "free"
    assert "billing.payment_failed" in [a["action"] for a in store.audit_list(org)]
