"""Ticketing: create GitHub Issues, Jira or Linear tickets from findings and sync their status back.

Tokens are encrypted at rest (security.put_secret) and never returned. A customer-supplied Jira site URL must be https
and pass the SSRF policy at connection time and before every call. Status sync is inbound only (open / in progress /
done); Cataphract never closes or edits tickets, and a ticket marked done does not mark a finding fixed: only a retest
on the live target does that (verify.py), which the finding drawer offers.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

from . import config, retry, security, store

log = logging.getLogger("cataphract.ticketing")

SCHEMA = """
CREATE TABLE IF NOT EXISTS ticket_integrations (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, provider TEXT NOT NULL, name TEXT NOT NULL, config TEXT NOT NULL,
  credential_id TEXT NOT NULL, created {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS finding_tickets (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, integration_id TEXT NOT NULL, scan_id TEXT NOT NULL, finding_id TEXT NOT NULL,
  fingerprint TEXT, provider TEXT NOT NULL, external_id TEXT NOT NULL, url TEXT NOT NULL, status TEXT NOT NULL,
  created {FLOAT} NOT NULL, synced {FLOAT});
CREATE INDEX IF NOT EXISTS ix_tickets_finding ON finding_tickets(org_id, fingerprint)
"""
PROVIDERS = ("github", "jira", "linear")
LINEAR_API = "https://api.linear.app/graphql"


class TicketError(Exception):
    pass


def init():
    from . import db
    db.database().script(SCHEMA)


def _client() -> httpx.AsyncClient:
    from .net import PinnedTransport  # Jira's host is customer-chosen: connect only to the address that was checked
    return httpx.AsyncClient(timeout=20, transport=PinnedTransport())


async def _check_jira(base: str) -> str:
    from .net import TargetError, validate_url
    base = base.strip().rstrip("/")
    if urlsplit(base).scheme != "https":
        raise TicketError("The Jira site URL must use https")
    try:
        await validate_url(base)
    except TargetError as e:
        raise TicketError(f"Jira site URL refused: {e}")
    return base


async def connect(org_id: str, provider: str, name: str, cfg: Dict, token: str) -> Dict:
    if provider not in PROVIDERS:
        raise TicketError("provider must be github, jira or linear")
    if not token or len(token) > 500:
        raise TicketError("A token is required")
    if provider == "github":
        repo = str(cfg.get("repo", "")).strip()
        if repo.count("/") != 1 or any(c in repo for c in " ?#"):
            raise TicketError("GitHub repository must be owner/name")
        clean = {"repo": repo}
    elif provider == "jira":
        clean = {"base_url": await _check_jira(str(cfg.get("base_url", ""))), "project": str(cfg.get("project", "")).strip().upper()[:20],
                 "email": str(cfg.get("email", "")).strip()[:200], "issue_type": str(cfg.get("issue_type") or "Bug")[:40]}
        if not clean["project"] or "@" not in clean["email"]:
            raise TicketError("Jira needs a project key and the account e-mail that owns the API token")
    else:
        clean = {"team_id": str(cfg.get("team_id", "")).strip()[:80]}
        if not clean["team_id"]:
            raise TicketError("Linear needs a team ID")
    cred = security.put_secret(org_id, f"ticket_{provider}", token)
    iid = store.new_id("tkt")
    store.x("INSERT INTO ticket_integrations (id, org_id, provider, name, config, credential_id, created) VALUES (?,?,?,?,?,?,?)",
            (iid, org_id, provider, (name or provider)[:80], json.dumps(clean), cred, time.time()))
    return {"id": iid, "provider": provider, "name": name, "config": clean}


def list_integrations(org_id: str) -> List[Dict]:
    return [{**{k: r[k] for k in ("id", "provider", "name", "created")}, "config": store.jload(r["config"], {})}
            for r in store.q("SELECT * FROM ticket_integrations WHERE org_id=? ORDER BY created", (org_id,))]


def delete_integration(org_id: str, iid: str) -> bool:
    r = store.q("SELECT credential_id FROM ticket_integrations WHERE id=? AND org_id=?", (iid, org_id), one=True)
    if not r:
        return False
    security.delete_secret(org_id, r["credential_id"])
    store.x("DELETE FROM ticket_integrations WHERE id=? AND org_id=?", (iid, org_id))
    return True


def _integration(org_id: str, iid: str) -> Dict:
    r = store.q("SELECT * FROM ticket_integrations WHERE id=? AND org_id=?", (iid, org_id), one=True)
    if not r:
        raise HTTPException(404, "Ticketing integration not found")
    return {**r, "config": store.jload(r["config"], {}), "token": security.get_secret(org_id, r["credential_id"])}


def body_text(f: Dict, scan: Dict) -> str:
    link = f"{config.PUBLIC_URL.rstrip('/')}/#/scan/{scan['id']}/findings"
    lines = [f"Severity: {f.get('severity')} · Status: {f.get('status')} · {f.get('owasp', '')} {f.get('cwe', '')}".strip(),
             f"Location: {f.get('url') or scan.get('target')}" + (f" (parameter {f['parameter']})" if f.get("parameter") else ""), "",
             (f.get("description") or "")[:3000], "", "Remediation:", (f.get("remediation") or "")[:2000], "",
             f"Evidence and history: {link}", f"Cataphract finding {f.get('id')} · fingerprint {f.get('fingerprint', '')}"]
    return "\n".join(lines)


async def create(org_id: str, iid: str, scan: Dict, f: Dict, client: Optional[httpx.AsyncClient] = None) -> Dict:
    integ = _integration(org_id, iid)
    title = f"[{(f.get('severity') or 'info').upper()}] {f.get('title', 'Security finding')}"[:240]
    text = body_text(f, scan)
    own = client is None
    client = client or _client()
    try:
        p, cfg, tok = integ["provider"], integ["config"], integ["token"]
        if p == "github":
            r = await client.post(f"{config.GITHUB_API.rstrip('/')}/repos/{cfg['repo']}/issues", json={"title": title, "body": text,
                                  "labels": ["security", "cataphract"]}, headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"})
            if r.status_code >= 400:
                raise TicketError(f"GitHub refused the issue (HTTP {r.status_code})")
            j = r.json()
            ext, url = str(j["number"]), j["html_url"]
        elif p == "jira":
            base = await _check_jira(cfg["base_url"])
            adf = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": ln}]} for ln in text.split("\n") if ln]}
            r = await client.post(f"{base}/rest/api/3/issue", json={"fields": {"project": {"key": cfg["project"]}, "summary": title,
                                  "issuetype": {"name": cfg.get("issue_type", "Bug")}, "description": adf, "labels": ["security", "cataphract"]}},
                                  auth=(cfg["email"], tok))
            if r.status_code >= 400:
                raise TicketError(f"Jira refused the issue (HTTP {r.status_code})")
            ext = r.json()["key"]
            url = f"{base}/browse/{ext}"
        else:
            q = "mutation($i: IssueCreateInput!){ issueCreate(input: $i){ success issue { id identifier url } } }"
            r = await client.post(LINEAR_API, json={"query": q, "variables": {"i": {"teamId": cfg["team_id"], "title": title, "description": text}}},
                                  headers={"Authorization": tok})
            data = (r.json() or {}).get("data") or {}
            issue = ((data.get("issueCreate") or {}).get("issue")) if r.status_code < 400 else None
            if not issue:
                raise TicketError("Linear refused the issue")
            ext, url = issue["id"], issue["url"]
    except httpx.HTTPError as e:
        raise TicketError(f"Could not reach {integ['provider']}: {type(e).__name__}")
    except (ValueError, KeyError, TypeError, AttributeError):   # it may have been created: creating is never retried
        raise TicketError(f"{integ['provider']} gave an answer Cataphract can't read. Check the tracker before trying again: "
                          "the ticket may exist.")
    finally:
        if own:
            await client.aclose()
    tid = store.new_id("tk")
    store.x("""INSERT INTO finding_tickets (id, org_id, integration_id, scan_id, finding_id, fingerprint, provider, external_id, url, status, created, synced)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (tid, org_id, iid, scan["id"], f["id"], f.get("fingerprint"), integ["provider"], ext, url,
                                                   "open", time.time(), time.time()))
    return {"id": tid, "provider": integ["provider"], "external_id": ext, "url": url, "status": "open"}


def normalize(provider: str, raw: str) -> str:
    raw = (raw or "").lower()
    if provider == "github":
        return "done" if raw == "closed" else "open"
    if provider == "jira":  # statusCategory key: new | indeterminate | done
        return {"done": "done", "indeterminate": "in_progress"}.get(raw, "open")
    return {"completed": "done", "canceled": "done", "started": "in_progress"}.get(raw, "open")  # Linear state.type


async def sync_one(t: Dict, client: httpx.AsyncClient) -> Optional[str]:
    integ = _integration(t["org_id"], t["integration_id"])
    cfg, tok = integ["config"], integ["token"]
    if t["provider"] == "github":
        r = await retry.send(lambda: client.get(f"{config.GITHUB_API.rstrip('/')}/repos/{cfg['repo']}/issues/{t['external_id']}",
                                                headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}))
        raw = r.json().get("state") if r.status_code < 400 else None
    elif t["provider"] == "jira":
        base = await _check_jira(cfg["base_url"])
        r = await retry.send(lambda: client.get(f"{base}/rest/api/3/issue/{t['external_id']}?fields=status", auth=(cfg["email"], tok)))
        raw = (((r.json().get("fields") or {}).get("status") or {}).get("statusCategory") or {}).get("key") if r.status_code < 400 else None
    else:
        r = await retry.send(lambda: client.post(LINEAR_API, headers={"Authorization": tok}, json={   # a query, not a write
            "query": "query($id: String!){ issue(id: $id){ state { type } } }", "variables": {"id": t["external_id"]}}))
        raw = ((((r.json() or {}).get("data") or {}).get("issue") or {}).get("state") or {}).get("type") if r.status_code < 400 else None
    if raw is None:
        return None
    st = normalize(t["provider"], raw)
    store.x("UPDATE finding_tickets SET status=?, synced=? WHERE id=?", (st, time.time(), t["id"]))
    return st


async def sync_due(client: Optional[httpx.AsyncClient] = None, min_age_s: int = 900) -> int:
    own = client is None
    client = client or _client()
    n = 0
    try:
        for t in store.q("SELECT * FROM finding_tickets WHERE status<>'done' AND (synced IS NULL OR synced < ?) "
                         "ORDER BY COALESCE(synced, 0), created LIMIT 50",
                         (time.time() - min_age_s,)):
            # Marked as checked first, whatever happens next: a ticket that can never be read (deleted, access revoked)
            # must go to the back of the queue, not hold a place in every batch.
            store.x("UPDATE finding_tickets SET synced=? WHERE id=?", (time.time(), t["id"]))
            try:
                if await sync_one(t, client):
                    n += 1
            except (httpx.HTTPError, TicketError, HTTPException, ValueError, KeyError) as e:
                log.info("ticket %s could not be checked: %s", t["id"], type(e).__name__)
    finally:
        if own:
            await client.aclose()
    return n


def for_finding(org_id: str, fingerprint: str) -> List[Dict]:
    return store.q("SELECT id, provider, external_id, url, status, created, synced FROM finding_tickets WHERE org_id=? AND fingerprint=? "
                   "ORDER BY created DESC", (org_id, fingerprint))
