"""Unit tests for continuous monitoring (diff engine, alert filtering, signing, URL policy)."""
import asyncio
import hashlib
import hmac
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.monitoring import alerts, diff  # noqa: E402

T0, T1 = 1_000_000.0, 1_086_400.0


def f(fp, sev="high", owasp="A05", status="confirmed"):
    return {"fingerprint": fp, "check_id": f"{owasp}-X", "owasp": owasp, "title": f"t-{fp}", "severity": sev, "status": status, "url": "/x", "id": fp}


def state(rows):
    return {u["fingerprint"]: u for u in rows}


def test_first_run_everything_is_new_and_informational_ignored():
    r = diff.compute({}, [f("a"), f("b", "low"), {**f("c"), "status": "informational"}], True, {"A05"}, T0, "s1")
    assert r["counts"]["new"] == 2 and {u["fingerprint"] for u in r["updates"]} == {"a", "b"}


def test_fixed_requires_complete_coverage():
    prev = state(diff.compute({}, [f("a"), f("b", owasp="A01")], True, {"A01", "A05"}, T0, "s1")["updates"])
    # A01 module did not complete this time -> b must stay open (unverified), a is fixed
    r = diff.compute(prev, [], True, {"A05"}, T1, "s2")
    assert [x["fingerprint"] for x in r["diff"]["fixed"]] == ["a"]
    assert [x["fingerprint"] for x in r["diff"]["unverified"]] == ["b"]
    assert r["diff"]["fixed"][0]["time_to_fix_s"] == T1 - T0
    # failed/incomplete scan never fixes anything
    assert diff.compute(prev, [], False, {"A01", "A05"}, T1, "s2")["counts"]["fixed"] == 0


def test_regression_and_persisting_and_severity_change():
    prev = state(diff.compute({}, [f("a"), f("b")], True, {"A05"}, T0, "s1")["updates"])
    prev = {**prev, **state(diff.compute(prev, [f("b")], True, {"A05"}, T1, "s2")["updates"])}  # a fixed
    r = diff.compute(prev, [f("a"), f("b", "critical")], True, {"A05"}, T1 + 10, "s3")
    assert [x["fingerprint"] for x in r["diff"]["regressed"]] == ["a"]
    assert [x["fingerprint"] for x in r["diff"]["persisting"]] == ["b"]
    assert r["diff"]["severity_changed"][0]["from"] == "high"
    a = next(u for u in r["updates"] if u["fingerprint"] == "a")
    assert a["status"] == "open" and a["reopened"] == 1 and a["first_seen"] == T0


def test_accepted_risk_is_silent_until_expiry():
    prev = state(diff.compute({}, [f("a")], True, {"A05"}, T0, "s1")["updates"])
    prev["a"].update(status="accepted", accepted_by="x", accepted_reason="compensating control", accepted_until=T1)
    r = diff.compute(prev, [f("a")], True, {"A05"}, T0 + 5, "s2")
    assert r["counts"]["accepted"] == 1 and not diff.alertable(r["diff"], "low", ["new", "regressed"])
    r2 = diff.compute(prev, [f("a")], True, {"A05"}, T1 + 5, "s3")
    assert r2["counts"]["acceptance_expired"] == 1
    assert diff.alertable(r2["diff"], "low", ["new", "regressed"])["acceptance_expired"]


def test_alert_severity_floor_and_events():
    d = diff.compute({}, [f("a", "critical"), f("b", "medium")], True, {"A05"}, T0, "s")["diff"]
    assert [x["fingerprint"] for x in diff.alertable(d, "high", ["new"])["new"]] == ["a"]
    assert diff.alertable(d, "high", ["fixed"]) == {}


def test_webhook_signature_verifies():
    body = b'{"event":"x"}'
    sig = alerts.sign("s3cret", "1700000000", body)
    expected = "sha256=" + hmac.new(b"s3cret", b"1700000000." + body, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(sig, expected)


def test_metadata_ip_blocked_even_when_private_allowed(monkeypatch):
    from app import config
    from app.net import ip_allowed
    monkeypatch.setattr(config, "ALLOW_PRIVATE", True)
    assert ip_allowed("10.0.0.5") and not ip_allowed("169.254.169.254") and not ip_allowed("fe80::1")


@pytest.mark.parametrize("kind,url", [("webhook", "http://example.com/hook"), ("webhook", "https://127.0.0.1/hook"),
                                      ("webhook", "https://169.254.169.254/latest"), ("webhook", "https://user:pw@example.com/"),
                                      ("slack", "https://evil.example.com/services/x")])
def test_channel_url_policy_rejects_unsafe(kind, url, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    with pytest.raises(alerts.ChannelError):
        asyncio.run(alerts.validate_channel_url(kind, url))
