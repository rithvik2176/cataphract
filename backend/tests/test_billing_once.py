"""Payment events take effect exactly once: delivered twice, delivered at the same moment, or cut off half way."""
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import billing, billing_razorpay as rzp, config, entitlements, store  # noqa: E402


@pytest.fixture()
def org(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "O", time.time(), "{}"))
    entitlements.set_subscription(oid, "web:essential", "active", provider="manual")
    return oid


def pack(org):
    n = secrets.token_hex(4)
    return {"event": "payment_link.paid", "created_at": time.time(), "payload": {
        "payment_link": {"entity": {"id": f"plink_{n}", "amount_paid": 249900, "currency": "INR", "notes": {"org_id": org, "addon": "credit_pack_500"}}},
        "payment": {"entity": {"id": f"pay_{n}"}}}}


def left(org):
    return entitlements.credits(org)["remaining"]


def test_eight_deliveries_at_once_grant_one_pack(org):
    before, event, eid = left(org), pack(org), "evt_" + secrets.token_hex(6)
    with ThreadPoolExecutor(8) as ex:
        out = list(ex.map(lambda _: rzp.handle_event(event, eid), range(8)))
    assert sorted(out) == ["addon=credit_pack_500"] + ["duplicate"] * 7
    assert left(org) == before + 500 and len(rzp.payments(org)) == 1


def test_two_events_about_one_payment_link_grant_one_pack(org):
    before, event = left(org), pack(org)
    assert rzp.handle_event(event, "evt_" + secrets.token_hex(6)) == "addon=credit_pack_500"
    assert rzp.handle_event(event, "evt_" + secrets.token_hex(6)) == "already_granted"
    assert left(org) == before + 500


@pytest.mark.parametrize("statement", ["credit_ledger", "credit_usage", "billing_payments", "INTO audit", "UPDATE billing_events"])
def test_a_crash_at_any_step_then_redelivery_grants_one_pack(org, monkeypatch, statement):
    before, event, eid, real = left(org), pack(org), "evt_" + secrets.token_hex(6), store.x

    def crash(sql, args=()):
        n = real(sql, args)
        if statement in sql:
            raise RuntimeError("process died")
        return n
    monkeypatch.setattr(store, "x", crash)
    with pytest.raises(RuntimeError):
        rzp.handle_event(event, eid)
    monkeypatch.setattr(store, "x", real)
    assert left(org) == before and not rzp.payments(org)
    assert rzp.handle_event(event, eid) == "addon=credit_pack_500"
    assert left(org) == before + 500 and len(rzp.payments(org)) == 1


def stripe(etype, obj, created=None):
    return {"id": "evt_" + secrets.token_hex(8), "type": etype, "created": created or time.time(), "data": {"object": obj}}


def test_stripe_crash_then_redelivery(org, monkeypatch):
    event = stripe("checkout.session.completed", {"payment_status": "paid", "metadata": {"org_id": org, "plan": "business"}})
    real = store.audit
    monkeypatch.setattr(store, "audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("process died")))
    with pytest.raises(RuntimeError):
        billing.handle_event(event)
    monkeypatch.setattr(store, "audit", real)
    assert billing.plan_of(org) == "web:essential"
    assert billing.handle_event(event) == "plan=business" and billing.handle_event(event) == "duplicate"


@pytest.mark.parametrize("nest", [lambda d: {"subscription_details": d}, lambda d: {"parent": {"subscription_details": d}}])
def test_stripe_invoice_metadata_in_either_place(org, nest):
    inv = {"id": "in_" + secrets.token_hex(4), **nest({"metadata": {"org_id": org, "plan": "business"}, "subscription": "sub_9"})}
    assert billing.handle_event(stripe("invoice.payment_failed", inv)) == "payment_failed"
    assert entitlements.subscription(org)["status"] == "past_due"
    # An older payment arriving late is still recorded, without moving the plan back.
    assert billing.handle_event(stripe("invoice.paid", {**inv, "amount_paid": 100, "currency": "inr"}, created=1000.0)) == "invoice_recorded"
    assert rzp.payments(org)[0]["ref"] == "sub_9" and entitlements.subscription(org)["status"] == "past_due"


def test_stripe_period_end_on_items(org):
    end = int(time.time()) + 86400
    billing.handle_event(stripe("customer.subscription.updated", {"id": "sub_1", "status": "active", "metadata": {"org_id": org, "plan": "business"},
                                                                  "items": {"data": [{"current_period_end": end}]}}))
    assert entitlements.subscription(org)["period_end"] == end


def test_an_unreachable_provider_is_a_clear_error_not_a_crash(org):
    import asyncio

    from fastapi import HTTPException

    def down(req):
        raise httpx.ConnectError("no route")
    with pytest.raises(HTTPException) as e:
        asyncio.run(billing.call_provider("https://api.example/v1/x", client=httpx.AsyncClient(transport=httpx.MockTransport(down))))
    assert e.value.status_code == 502 and "try again" in e.value.detail
