"""Outside services: reads are retried within limits, writes never, and a failure stays a clear failure."""
import asyncio
import sys
import time
from email.utils import formatdate
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, coverage, retry, store, ticketing  # noqa: E402
from app.asm import discovery  # noqa: E402
from app.intel import feeds, images, nvd  # noqa: E402
from app.net import PolicyBlocked  # noqa: E402
from app.repos import providers  # noqa: E402


@pytest.fixture(autouse=True)
def waits(monkeypatch):
    """Record the waits instead of sleeping."""
    out = []

    async def nap(s):
        out.append(s)
    monkeypatch.setattr(retry.asyncio, "sleep", nap)
    monkeypatch.setattr(retry.time, "sleep", out.append)
    store.init()
    return out


REAL = (httpx.AsyncClient, httpx.Client)


class Service:
    """Answers with the given replies in order, then repeats the last one. A reply is a Response or an exception."""

    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []

    def __call__(self, req):
        self.seen.append(req)
        r = self.replies[min(len(self.seen), len(self.replies)) - 1]
        if isinstance(r, Exception):
            raise r
        return httpx.Response(r.status_code, headers=r.headers, content=r.content)


def R(status=200, json=None, **headers):
    return httpx.Response(status, json=json if json is not None else {}, headers={k.replace("_", "-"): v for k, v in headers.items()})


BUSY, DOWN, SLOW = R(429), R(503), httpx.ReadTimeout("slow")


def aclient(svc):
    return REAL[0](transport=httpx.MockTransport(svc))


def use(monkeypatch, svc):
    real_a, real = REAL
    monkeypatch.setattr(httpx, "AsyncClient", lambda **k: real_a(**{**k, "transport": httpx.MockTransport(svc)}))
    monkeypatch.setattr(httpx, "Client", lambda **k: real(**{**k, "transport": httpx.MockTransport(svc)}))


def get(svc):
    async def go():
        async with aclient(svc) as c:
            return await retry.send(lambda: c.get("https://x.test/"))
    return asyncio.run(go())


@pytest.mark.parametrize("bad", [BUSY, DOWN, R(500), R(502), R(504), R(403, retry_after="1"), SLOW, httpx.ConnectError("no")])
def test_a_passing_failure_is_retried(bad):
    svc = Service(bad, bad, R(200))
    assert get(svc).status_code == 200 and len(svc.seen) == 3


@pytest.mark.parametrize("final", [R(400), R(401), R(403), R(404), R(422)])
def test_a_real_answer_is_not_retried(final):
    svc = Service(final)
    assert get(svc).status_code == final.status_code and len(svc.seen) == 1


def test_it_gives_up_with_the_last_answer_or_error():
    svc = Service(DOWN)
    assert get(svc).status_code == 503 and len(svc.seen) == 3
    svc = Service(SLOW)
    with pytest.raises(httpx.ReadTimeout):
        get(svc)
    assert len(svc.seen) == 3


def test_retry_after_is_honoured_in_both_forms_and_bounded(waits):
    assert get(Service(R(429, retry_after="7"), R(200))).status_code == 200 and waits == [7.0]
    assert 3 < retry.retry_after({"retry-after": formatdate(time.time() + 6, usegmt=True)}) <= 6
    assert retry.retry_after({"retry-after": "soon"}) is None
    svc = Service(R(429, retry_after="3600"), R(200))
    assert get(svc).status_code == 429 and len(svc.seen) == 1      # it asked for an hour: no second request now


def test_a_blocked_address_and_a_hanging_service_get_no_second_try(monkeypatch):
    svc = Service(PolicyBlocked("internal"))
    with pytest.raises(PolicyBlocked):
        get(svc)
    assert len(svc.seen) == 1
    monkeypatch.setattr(retry, "GIVE_UP_S", -1)
    svc = Service(SLOW)
    with pytest.raises(httpx.ReadTimeout):
        get(svc)
    assert len(svc.seen) == 1


# ------------------------------------------------------------------ the clients
def test_github_reads_are_retried_and_writes_are_not(monkeypatch):
    svc = Service(DOWN, R(200, {"ok": 1}))
    use(monkeypatch, svc)
    assert providers._gh("GET", "/x", "t").json() == {"ok": 1} and len(svc.seen) == 2
    for bad in (DOWN, SLOW):
        svc = Service(bad, R(201))
        use(monkeypatch, svc)
        with pytest.raises(providers.ProviderError):
            providers._gh("POST", "/repos/a/b/pulls", "t", json={})
        assert len(svc.seen) == 1


def test_gitlab_reads_are_retried_and_writes_are_not(monkeypatch):
    for method, tries in (("GET", 3), ("POST", 1)):
        svc = Service(SLOW)
        use(monkeypatch, svc)
        with pytest.raises(providers.ProviderError) as e:
            providers._gitlab_request(method, "https://gitlab.test/api", "secret-token")
        assert len(svc.seen) == tries and "secret-token" not in str(e.value)


@pytest.mark.parametrize("provider,cfg", [("github", {"repo": "a/b"}), ("linear", {"team_id": "t"})])
@pytest.mark.parametrize("bad", [DOWN, SLOW, httpx.Response(200, content=b"<html>login</html>"), httpx.Response(200, json=[])])
def test_creating_a_ticket_is_sent_once_and_fails_clearly(provider, cfg, bad):
    org = store.new_id("org")
    i = asyncio.run(ticketing.connect(org, provider, "t", cfg, "tok"))
    svc = Service(bad)
    with pytest.raises(ticketing.TicketError):
        asyncio.run(ticketing.create(org, i["id"], {"id": "s", "target": "https://t.test"}, {"id": "f", "title": "x"}, aclient(svc)))
    assert len(svc.seen) == 1 and not store.q("SELECT 1 AS x FROM finding_tickets WHERE org_id=?", (org,))


def test_feeds_recover_from_a_busy_service(monkeypatch):
    svc = Service(BUSY, R(200, {"results": [{"vulns": [{"id": "GHSA-1"}]}]}))
    use(monkeypatch, svc)
    assert asyncio.run(feeds.osv_query([{"name": "a", "version": "1", "ecosystem": "npm"}])) == [["GHSA-1"]] and len(svc.seen) == 2
    svc = Service(DOWN, R(200, {"data": 1}))
    use(monkeypatch, svc)
    assert asyncio.run(feeds._get_json("https://feed.test/")) == {"data": 1}
    svc = Service(DOWN, R(200, [{"name_value": "a.shop.test"}]))
    use(monkeypatch, svc)
    assert asyncio.run(discovery.ct_names("shop.test")) == ["a.shop.test"]
    svc = Service(BUSY, R(200, {"vulnerabilities": []}))
    assert asyncio.run(nvd.lookup(f"cpe:2.3:a:x:{store.new_id('v')}:1", aclient(svc))) == [] and len(svc.seen) == 2


def test_a_refused_advisory_marks_the_feed_not_ok(monkeypatch):
    use(monkeypatch, Service(BUSY))
    assert asyncio.run(feeds.osv_details([store.new_id("GHSA")])) == {}
    st = store.q("SELECT ok, error FROM intel_feeds WHERE name='osv'", one=True)
    assert not st["ok"] and "429" in st["error"]


def test_registry_downloads_are_retried():
    reg = images.Registry("registry.test", "library/alpine")
    svc = Service(DOWN, R(200, {"layers": []}))

    async def go():
        await reg.client.aclose()
        reg.client = aclient(svc)
        r = await reg._open("https://registry.test/v2/x")
        await r.aread()
        return r.json()
    assert asyncio.run(go()) == {"layers": []} and len(svc.seen) == 2


def test_an_unreachable_vulnerability_database_leaves_the_check_unfinished(monkeypatch):
    """Otherwise a component that was vulnerable last time would look fixed."""
    from app.checks.a03_supply_chain import A03
    monkeypatch.setattr(config, "OSV_ENABLED", True)
    use(monkeypatch, Service(DOWN))

    class Ctx:
        shared, added = {}, []

        def log(self, *a, **k):
            pass

        def add(self, **k):
            self.added.append(k["check_id"])
    ctx = Ctx()
    asyncio.run(A03().osv(ctx, [("jquery", "1.0", "npm", "https://t.test/j.js")]))
    assert "A03" in ctx.shared["unfinished"] and ctx.added == ["A03-COMPONENT"]
    doc = {"status": "completed", "modules": [{"id": "A03", "name": "x", "status": "partial", "error": ctx.shared["unfinished"]["A03"]}]}
    assert not coverage.covers(doc, {"check_id": "A03-VULN-COMPONENT", "owasp": "A03"}) and coverage.incomplete(doc)


def test_an_outage_stops_a_long_list_of_lookups_early(monkeypatch):
    from app.intel import licenses
    svc = Service(DOWN)
    use(monkeypatch, svc)
    asyncio.run(feeds.osv_details([store.new_id("GHSA") for _ in range(50)]))
    assert len(svc.seen) == retry.STOP_AFTER * retry.TRIES
    monkeypatch.setattr(config, "LICENSES_ENABLED", True)
    svc = Service(DOWN)
    use(monkeypatch, svc)
    name = store.new_id("pkg")
    asyncio.run(licenses.resolve([{"ecosystem": "npm", "name": f"{name}{i}", "version": "1"} for i in range(200)]))
    assert 0 < len(svc.seen) <= (retry.STOP_AFTER * 8 + 8) * retry.TRIES
