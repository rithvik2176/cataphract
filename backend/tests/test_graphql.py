"""GraphQL checks against testlab/graphql_lab.py, in-process (vulnerable endpoint + hardened control)."""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "testlab"))

from app.checks.base import V  # noqa: E402
from app.checks.graphql import GraphQLTester  # noqa: E402
from app.net import Resp  # noqa: E402

T = "http://lab.test"


class Ctx:
    def __init__(self, custom_headers=None):
        from fastapi.testclient import TestClient
        import graphql_lab
        self.tc = TestClient(graphql_lab.app, base_url=T)
        self.target_url = T + "/"
        self.site = SimpleNamespace(js_endpoints=set())
        self.cfg = SimpleNamespace(custom_headers=custom_headers or {})
        self.found = []

    def url(self, p):
        return T + p

    async def req(self, method, url, content=None, headers=None, follow_redirects=True, send_cookies=True, **kw):
        h = {**self.cfg.custom_headers, **(headers or {})}
        r = self.tc.request(method, url, content=content, headers=h, follow_redirects=False)
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers), body=r.content, elapsed=0.0, req_headers=h)

    async def get(self, url, **kw):
        return await self.req("GET", url, **kw)

    def add(self, **kw):
        self.found.append(kw)


def run(ctx):
    asyncio.run(GraphQLTester(ctx, "A01", V).run())
    return ctx.found


def test_vulnerable_and_hardened_endpoints():
    found = run(Ctx())
    by = {}
    for f in found:
        by.setdefault((f["check_id"], f["url"].replace(T, "")), f)
    assert set(by) == {("A01-GQL-INTROSPECTION", "/graphql"), ("A01-GQL-CSRF", "/graphql"), ("A06-GQL-BATCHING", "/graphql"),
                       ("A06-GQL-NO-DEPTH-LIMIT", "/graphql"), ("A01-GQL-UNAUTH-DATA", "/graphql"),
                       ("A01-GQL-SUGGESTIONS", "/api/graphql")}  # the hardened endpoint only leaks suggestions
    csrf = by[("A01-GQL-CSRF", "/graphql")]
    assert csrf["status"] == "confirmed" and "mutations" in csrf["title"] and "GET" in csrf["title"]
    leak = next(f for f in found if f["check_id"] == "A01-GQL-UNAUTH-DATA" and f["parameter"] == "users")
    assert leak["severity"] == "critical" and "passwordHash" in leak["title"]
    snippet = leak["evidence"]["snippet"]
    assert "tok_lab_alice_000001" not in snippet and "labhashaaaa" not in snippet and "alice@lab.test" not in snippet  # masked


def test_authenticated_scan_skips_anonymous_data_claims():
    found = run(Ctx(custom_headers={"Authorization": "Bearer lab-token"}))
    assert not any(f["check_id"] == "A01-GQL-UNAUTH-DATA" for f in found)


def test_mutation_probe_never_runs_a_resolver():
    import graphql_lab
    before = len(graphql_lab.REVIEWS)
    run(Ctx())
    assert len(graphql_lab.REVIEWS) == before
