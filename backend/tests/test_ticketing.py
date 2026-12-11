"""Ticketing: connect (validation, encrypted tokens), create on GitHub / Jira / Linear (mocked APIs), status sync."""
import asyncio
import json
import sys
import time
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import store, ticketing  # noqa: E402

SCAN = {"id": "scan_t", "target": "https://shop.test/"}
F = {"id": "f1", "fingerprint": "fp_t1", "title": "SQL injection", "severity": "critical", "status": "confirmed", "owasp": "A05",
     "url": "https://shop.test/p", "parameter": "id", "description": "desc", "remediation": "fix"}


@pytest.fixture()
def org(monkeypatch):
    store.init()

    async def ok_url(u):
        return {}
    import app.net as net
    monkeypatch.setattr(net, "validate_url", ok_url)
    return store.new_id("org")


def mock(calls, state):
    def handler(req):
        body = json.loads(req.content) if req.content else {}
        calls.append((req.method, req.url.host, req.url.path, body, req.headers.get("authorization", "")))
        if req.url.host == "api.github.com":
            if req.method == "POST":
                return httpx.Response(201, json={"number": 42, "html_url": "https://github.com/acme/shop/issues/42"})
            return httpx.Response(200, json={"state": state.get("gh", "open")})
        if req.url.host == "acme.atlassian.net":
            if req.method == "POST":
                return httpx.Response(201, json={"key": "SEC-7"})
            return httpx.Response(200, json={"fields": {"status": {"statusCategory": {"key": state.get("jira", "indeterminate")}}}})
        if req.url.host == "api.linear.app":
            if "issueCreate" in body.get("query", ""):
                return httpx.Response(200, json={"data": {"issueCreate": {"success": True, "issue": {"id": "lin_1", "identifier": "SEC-1",
                                                                                                   "url": "https://linear.app/acme/issue/SEC-1"}}}})
            return httpx.Response(200, json={"data": {"issue": {"state": {"type": state.get("linear", "started")}}}})
        return httpx.Response(404)
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_connect_validation_and_token_encryption(org):
    with pytest.raises(ticketing.TicketError):
        asyncio.run(ticketing.connect(org, "github", "gh", {"repo": "not-a-repo"}, "tok"))
    with pytest.raises(ticketing.TicketError):
        asyncio.run(ticketing.connect(org, "jira", "j", {"base_url": "http://acme.atlassian.net", "project": "SEC", "email": "a@b.c"}, "t"))
    with pytest.raises(ticketing.TicketError):
        asyncio.run(ticketing.connect(org, "trello", "t", {}, "t"))
    i = asyncio.run(ticketing.connect(org, "github", "gh", {"repo": "acme/shop"}, "ghp_secret_token"))
    row = store.q("SELECT * FROM ticket_integrations WHERE id=?", (i["id"],), one=True)
    assert "ghp_secret_token" not in json.dumps(row) and "token" not in ticketing.list_integrations(org)[0]


def test_create_and_sync_on_all_three(org):
    calls, state = [], {}
    client = mock(calls, state)
    gh = asyncio.run(ticketing.connect(org, "github", "gh", {"repo": "acme/shop"}, "ghp_x"))
    jr = asyncio.run(ticketing.connect(org, "jira", "jira", {"base_url": "https://acme.atlassian.net", "project": "sec", "email": "sec@acme.test"}, "jt"))
    ln = asyncio.run(ticketing.connect(org, "linear", "lin", {"team_id": "team_1"}, "lin_api_x"))
    t1 = asyncio.run(ticketing.create(org, gh["id"], SCAN, F, client))
    t2 = asyncio.run(ticketing.create(org, jr["id"], SCAN, F, client))
    t3 = asyncio.run(ticketing.create(org, ln["id"], SCAN, F, client))
    assert (t1["url"], t2["url"], t3["url"]) == ("https://github.com/acme/shop/issues/42", "https://acme.atlassian.net/browse/SEC-7",
                                                 "https://linear.app/acme/issue/SEC-1")
    gh_call = calls[0]
    assert gh_call[2] == "/repos/acme/shop/issues" and gh_call[3]["title"].startswith("[CRITICAL]") and gh_call[4] == "Bearer ghp_x"
    jira_call = calls[1]
    assert jira_call[3]["fields"]["project"]["key"] == "SEC" and jira_call[4].startswith("Basic ")
    assert "/#/scan/scan_t/findings" in gh_call[3]["body"]
    state.update(gh="closed", jira="done", linear="started")
    store.x("UPDATE finding_tickets SET synced=0 WHERE org_id=?", (org,))
    assert asyncio.run(ticketing.sync_due(client)) >= 3
    st = {t["provider"]: t["status"] for t in ticketing.for_finding(org, "fp_t1")}
    assert st == {"github": "done", "jira": "done", "linear": "in_progress"}


def test_tickets_that_cannot_be_read_do_not_starve_the_others(org):
    """More unreadable tickets than fit in one batch: the readable one still gets its turn in the next."""
    def handler(req):
        return httpx.Response(404 if "/gone/" in req.url.path else 200, json={"state": "closed"})
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    store.x("UPDATE finding_tickets SET synced=? WHERE org_id<>?", (time.time(), org))
    gone = asyncio.run(ticketing.connect(org, "github", "gone", {"repo": "acme/gone"}, "t"))
    good = asyncio.run(ticketing.connect(org, "github", "good", {"repo": "acme/shop"}, "t"))
    for i in range(61):
        store.x("INSERT INTO finding_tickets (id, org_id, integration_id, scan_id, finding_id, fingerprint, provider, external_id, url, status, created) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)", (store.new_id("tkt"), org, (good if i == 60 else gone)["id"], "s", "f", f"fp{i}", "github", str(i), "u",
                                                  "open", 1000.0 + i))
    assert asyncio.run(ticketing.sync_due(client)) == 0
    assert asyncio.run(ticketing.sync_due(client)) == 1
    assert ticketing.for_finding(org, "fp60")[0]["status"] == "done"


def test_status_normalization():
    assert ticketing.normalize("github", "closed") == "done" and ticketing.normalize("github", "open") == "open"
    assert ticketing.normalize("jira", "new") == "open" and ticketing.normalize("linear", "canceled") == "done"
