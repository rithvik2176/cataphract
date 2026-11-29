"""The Sentinel -> Cataphract rename keeps existing deployments working:
legacy SENTINEL_* settings, published domain-verification records and webhook signature headers."""
import asyncio
import os
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from app.asm import service  # noqa: E402


def _config_in_subprocess(env_extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SENTINEL_", "CATAPHRACT_"))}
    env.update(env_extra)
    code = ("from app import config; print(config.RATE_LIMIT_PER_MIN, config.ROLE, ','.join(config.LEGACY_ENV_USED))")
    return subprocess.run([sys.executable, "-c", code], cwd=str(BACKEND), env=env, capture_output=True, text=True, check=True).stdout.split()


def test_legacy_env_names_still_apply_and_new_names_win():
    assert _config_in_subprocess({"SENTINEL_RATE_LIMIT_PER_MIN": "77", "SENTINEL_ROLE": "worker"}) == \
        ["77", "worker", "SENTINEL_RATE_LIMIT_PER_MIN,SENTINEL_ROLE"]
    assert _config_in_subprocess({"SENTINEL_RATE_LIMIT_PER_MIN": "77", "CATAPHRACT_RATE_LIMIT_PER_MIN": "99"})[0] == "99"


class Resolver:
    def __init__(self, records):
        self.records = records

    def txt(self, name):
        return self.records.get(name, [])


def test_domains_verified_with_pre_rename_records_still_verify():
    dom = {"domain": "example.com", "token": "sentinel-verification=old"}

    async def no_http(url):
        return None
    assert asyncio.run(service.verify(dom, Resolver({"_sentinel-challenge.example.com": ["sentinel-verification=old"]}), no_http)) == "dns-txt"

    async def legacy_file(url):
        return "sentinel-verification=old" if url.endswith("/.well-known/sentinel-verification.txt") else None
    assert asyncio.run(service.verify(dom, Resolver({}), legacy_file)) == "http-https"


def test_webhooks_carry_new_and_legacy_signature_headers(monkeypatch):
    from app import store
    from app.monitoring import alerts
    captured = {}

    class FakeResp:
        status = 204

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def request(self, method, url, content=None, headers=None, **kw):
            captured.update(headers=headers, body=content)
            return FakeResp()

        async def close(self):
            pass

    async def ok_url(url):
        return {}
    monkeypatch.setattr(alerts, "SafeClient", FakeClient)
    monkeypatch.setattr(alerts, "validate_url", ok_url)
    monkeypatch.setattr(alerts, "_channel", lambda org, cid: {"kind": "webhook", "url": "https://hooks.example.com/x", "secret": "s3cret", "events": []})
    monkeypatch.setattr(store, "x", lambda *a, **k: None)
    res = asyncio.run(alerts.deliver("org", "ch", {"event": "monitor.test"}))
    h = captured["headers"]
    assert res["ok"] and h["X-Cataphract-Signature"] == h["X-Sentinel-Signature"] == alerts.sign("s3cret", h["X-Cataphract-Timestamp"], captured["body"])
    assert h["X-Sentinel-Timestamp"] == h["X-Cataphract-Timestamp"]
