"""Unit tests for attack surface management (offline: fake DNS / CT / probes)."""
import asyncio
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, store  # noqa: E402
from app.asm import discovery as disc  # noqa: E402
from app.asm import service  # noqa: E402

DNS = {
    "example.com": ["93.184.215.14"],
    "www.example.com": ["93.184.215.14"],
    "api.example.com": ["93.184.215.20"],
    "dev.example.com": ["93.184.215.30"],
    "intranet.example.com": ["10.0.0.5"],         # private -> must not be probed
    "cdn.example.com": ["104.16.1.1"],
}
CNAME = {"shop.example.com": ["shops.myshopify.com"], "assets.example.com": ["old-bucket.s3.amazonaws.com"], "cdn.example.com": ["x.cloudfront.net"]}
OPEN = {("93.184.215.14", 443), ("93.184.215.14", 80), ("93.184.215.20", 443), ("93.184.215.20", 6379), ("93.184.215.30", 80),
        ("104.16.1.1", 443), ("104.16.1.1", 3306)}


class FakeResolver:
    def __init__(self, txt=None):
        self.txts = txt or {}

    def cname(self, n):
        return CNAME.get(n, [])

    def addresses(self, n):
        if n in DNS:
            return DNS[n]
        raise LookupError("nxdomain")

    def txt(self, n):
        return self.txts.get(n, [])


async def fake_ct(domain):
    return ["api.example.com", "shop.example.com", "assets.example.com", "cdn.example.com", "evil.com", "example.com.attacker.net", "intranet.example.com"]


async def fake_probe(ip, port):
    return (ip, port) in OPEN


async def fake_fp(host, ip, port):
    return {"scheme": "https" if port == 443 else "http", "status": 200, "title": host, "server": "cloudflare" if host.startswith("cdn") else "nginx",
            "tech": [], "url": f"https://{host}/", "location": "", "snippet": ""}


def run_discovery(settings=None):
    d = disc.Discovery("example.com", {"use_ct": True, "use_wordlist": True, **(settings or {})}, lambda m: None,
                       resolver=FakeResolver(), ct=fake_ct, port_probe=fake_probe, fingerprint=fake_fp, cert_fetch=lambda *a: None)
    return asyncio.run(d.run())


def test_scope_and_ssrf(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    res = run_discovery()
    assert "evil.com" not in res["hosts"] and "example.com.attacker.net" not in res["hosts"]
    assert res["hosts"]["intranet.example.com"].blocked  # private IP recorded, never probed
    assert not any(k.startswith("intranet.") for k in res["services"])
    assert "dev.example.com" in res["hosts"] and "staging.example.com" not in res["hosts"]  # NXDOMAIN wordlist guesses dropped


def test_risk_signals(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    res = run_discovery()
    svc = res["services"]
    assert any(r["id"] == "exposed-db" and r["severity"] == "critical" for r in disc.risks_for_service(svc["api.example.com:6379"]))
    assert "cdn.example.com:3306" not in svc  # CDN-fronted host: non-web ports are not probed
    take = disc.risks_for_host(res["hosts"]["assets.example.com"], [])
    assert take and take[0]["id"] == "takeover"  # dangling S3 CNAME (NXDOMAIN)
    assert any(r["id"] == "nonprod" for r in disc.risks_for_host(res["hosts"]["dev.example.com"], [svc["dev.example.com:80"]]))
    assert any(r["id"] == "no-https" for r in disc.risks_for_service({**svc["dev.example.com:80"], "scheme": "http"}))


def test_domain_normalisation(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    assert service.normalize_domain("https://Example.COM/path") == "example.com"
    for bad in ("10.0.0.1", "localhost", "foo.internal", "not a domain"):
        with pytest.raises(service.AsmError):
            service.normalize_domain(bad)


def test_verification_dns_and_http(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    dom = {"domain": "example.com", "token": "cataphract-verification=abc"}

    async def no_http(url):
        return None
    assert asyncio.run(service.verify(dom, FakeResolver({"_cataphract-challenge.example.com": ["cataphract-verification=abc"]}), no_http)) == "dns-txt"
    assert asyncio.run(service.verify(dom, FakeResolver({"_cataphract-challenge.example.com": ["cataphract-verification=WRONG"]}), no_http)) is None

    async def good_http(url):
        assert url.startswith("https://")  # plain HTTP is not accepted in production
        return "cataphract-verification=abc\n"
    assert asyncio.run(service.verify(dom, FakeResolver(), good_http)) == "http-https"


def test_inventory_diff_across_runs(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    store.init()
    did, org = store.new_id("dom"), store.new_id("org")
    store.x("INSERT INTO asm_domains (id, org_id, domain, token, verified, settings, created) VALUES (?,?,?,?,1,'{}',0)",
            (did, org, "example.com", "t"))
    dom = service.load_domain(org, did)
    r = service.AsmRunner()
    s1, c1 = r._persist(dom, run_discovery(), lambda m: None)
    assert s1["new_assets"] > 0 and s1["gone_assets"] == 0
    OPEN.discard(("93.184.215.20", 6379))  # redis closed
    OPEN.add(("93.184.215.14", 9200))      # elasticsearch opened
    try:
        s2, c2 = r._persist(dom, run_discovery(), lambda m: None)
    finally:
        OPEN.add(("93.184.215.20", 6379)); OPEN.discard(("93.184.215.14", 9200))
    assert {"kind": "service", "value": "api.example.com:6379"} in c2["gone_assets"]
    assert any(a["value"] == "example.com:9200" for a in c2["new_assets"])
    assert any("elasticsearch" in x["title"] for x in c2["new_risks"])
    rows = store.q("SELECT status FROM asm_assets WHERE domain_id=? AND value='api.example.com:6379'", (did,))
    assert rows[0]["status"] == "gone"
