"""Alert channels and delivery.

* Channel URLs (Slack webhooks, customer endpoints) are secrets → encrypted at rest.
* Generic webhooks are signed: X-Cataphract-Signature: sha256=HMAC(secret, "<timestamp>.<body>").
* Delivery goes through the scanner's SSRF-safe, IP-pinned client: user-supplied alert
  URLs cannot reach loopback, private networks or cloud metadata endpoints.
* Up to 3 attempts with backoff on network errors / 5xx / 429.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import httpx

from .. import config, retry, security, store
from ..models import ScanConfig
from ..net import BudgetExceeded, SafeClient, TargetError, validate_url

KINDS = ("webhook", "slack", "email", "discord", "teams")
DISCORD_HOSTS = ("discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com")
TEAMS_SUFFIXES = (".webhook.office.com", ".logic.azure.com", ".environment.api.powerplatform.com")
SEV_EMOJI = {"critical": ":red_circle:", "high": ":large_orange_circle:", "medium": ":large_yellow_circle:", "low": ":large_blue_circle:"}


class ChannelError(Exception):
    pass


async def validate_channel_url(kind: str, url: str) -> str:
    url = (url or "").strip()
    sp = urlsplit(url)
    if sp.scheme != "https" and not (config.ALLOW_PRIVATE and sp.scheme == "http"):
        raise ChannelError("Alert URLs must use https")
    if sp.username or sp.password:
        raise ChannelError("Credentials in URLs are not allowed")
    host = (sp.hostname or "").lower()
    if kind == "slack" and host != "hooks.slack.com":
        raise ChannelError("Slack channels must use an https://hooks.slack.com/... incoming-webhook URL")
    if kind == "discord" and not (host in DISCORD_HOSTS and sp.path.startswith("/api/webhooks/")):
        raise ChannelError("Discord channels must use an https://discord.com/api/webhooks/... URL")
    if kind == "teams" and not host.endswith(TEAMS_SUFFIXES):
        raise ChannelError("Teams channels must use a Teams incoming-webhook or Workflows URL "
                           "(*.webhook.office.com, *.logic.azure.com or *.environment.api.powerplatform.com)")
    try:
        await validate_url(url)
    except TargetError as e:
        raise ChannelError(str(e))
    return url


def create(org_id: str, kind: str, name: str, url: str, min_severity: str, events: List[str]) -> Dict:
    signing = secrets.token_urlsafe(32) if kind == "webhook" else None
    cred = security.put_secret(org_id, f"alert_{kind}", json.dumps({"url": url, "secret": signing}))
    sp = urlsplit(url)
    if kind == "email":
        from .mailer import hint as mail_hint
        hint = mail_hint(url.split(","))
    else:
        hint = f"{sp.scheme}://{sp.hostname}/…" if kind == "webhook" else f"{sp.hostname}/…"
    cid = store.new_id("chn")
    store.x("""INSERT INTO alert_channels (id, org_id, kind, name, credential_id, url_hint, min_severity, events, enabled, created)
               VALUES (?,?,?,?,?,?,?,?,1,?)""", (cid, org_id, kind, name, cred, hint, min_severity, json.dumps(events), time.time()))
    return {"id": cid, "signing_secret": signing}


def list_channels(org_id: str) -> List[Dict]:
    rows = store.q("SELECT id, kind, name, url_hint, min_severity, events, enabled, created FROM alert_channels WHERE org_id=? ORDER BY created", (org_id,))
    for r in rows:
        r["events"] = store.jload(r["events"], [])
        last = store.q("SELECT ok, http_status, error, ts FROM alert_deliveries WHERE channel_id=? ORDER BY id DESC LIMIT 1", (r["id"],), one=True)
        r["last_delivery"] = last
    return rows


def delete(org_id: str, cid: str) -> bool:
    r = store.q("SELECT credential_id FROM alert_channels WHERE id=? AND org_id=?", (cid, org_id), one=True)
    if not r:
        return False
    security.delete_secret(org_id, r["credential_id"])
    store.x("DELETE FROM alert_channels WHERE id=? AND org_id=?", (cid, org_id))
    return True


def _channel(org_id: str, cid: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM alert_channels WHERE id=? AND org_id=?", (cid, org_id), one=True)
    if not r:
        return None
    raw = security.get_secret(org_id, r["credential_id"])
    if not raw:
        return None
    r.update(json.loads(raw))
    r["events"] = store.jload(r["events"], [])
    return r


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


def build_payload(event: str, monitor: Dict, run: Dict, items: Dict[str, List[Dict]]) -> Dict:
    link = f"{config.PUBLIC_URL.rstrip('/')}/#/monitoring/{monitor['id']}"
    return {"event": event, "sent_at": int(time.time()), "monitor": {"id": monitor["id"], "name": monitor["name"], "target": monitor["target"]},
            "run": {"id": run["id"], "scan_id": run.get("scan_id"), "status": run["status"], "summary": run.get("summary")},
            "findings": items, "dashboard_url": link}


def slack_message(p: Dict) -> Dict:
    if p["event"] == "intel.kev_added":
        lines = [":rotating_light: *Cataphract threat intel* — CVEs affecting you are now exploited in the wild (CISA KEV)"]
        for c in p["cves"][:10]:
            rw = " · ransomware" if c.get("ransomware") else ""
            lines.append(f"\n*{c['cve']}* {c.get('name') or ''} (added {c.get('date_added')}, due {c.get('due_date')}{rw})")
            for a in c["affected"][:5]:
                lines.append(f"• {a['kind']}: {a['title']} `{a['id'][:80]}`")
        lines.append(f"\n<{p['dashboard_url']}|Open in Cataphract>")
        text = "\n".join(lines)
        return {"text": text[:2900], "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]}
    m, s = p["monitor"], (p["run"].get("summary") or {})
    if p["event"] == "monitor.test":
        return {"text": f"Cataphract test alert for channel — monitoring is connected."}
    if p["event"] == "monitor.scan_failed":
        head = f":warning: *Cataphract* — scheduled scan of *{m['name']}* ({m['target']}) failed: {s.get('error', 'unknown error')}"
        return {"text": head, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": head}}]}
    labels = {"new": "New", "regressed": "Regressed (previously fixed)", "acceptance_expired": "Risk acceptance expired", "fixed": "Fixed"}
    lines = [f"*Cataphract* — {m['name']} (`{m['target']}`) · grade *{s.get('grade', '?')}* · risk {s.get('risk_score', '?')}/100"]
    for ev, items in p["findings"].items():
        lines.append(f"\n*{labels.get(ev, ev)}* ({len(items)})")
        for f in items[:8]:
            lines.append(f"{SEV_EMOJI.get(f.get('severity'), '•')} {f.get('severity', '').upper()} — {f.get('title')} `{(f.get('url') or '')[:80]}`")
        if len(items) > 8:
            lines.append(f"…and {len(items) - 8} more")
    lines.append(f"\n<{p['dashboard_url']}|Open in Cataphract>")
    text = "\n".join(lines)
    return {"text": text[:2900], "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]}


def plain_text(p: Dict) -> str:
    """The Slack message rendered as portable Markdown (links as [label](url), no Slack emoji codes)."""
    import re
    t = slack_message(p)["text"]
    t = re.sub(r"<(https?://[^|>]+)\|([^>]+)>", r"[\2](\1)", t)
    for code, sym in SEV_EMOJI.items():
        t = t.replace(sym, {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}[code])
    return t.replace(":rotating_light:", "🚨").replace(":warning:", "⚠️")


def discord_message(p: Dict) -> Dict:
    # allowed_mentions: finding titles come from scanned sites; never let them ping @everyone or roles
    return {"content": plain_text(p)[:1900], "allowed_mentions": {"parse": []}, "username": "Cataphract"}


def teams_message(p: Dict, url: str) -> Dict:
    text = plain_text(p)[:20000]
    if (urlsplit(url).hostname or "").endswith(".webhook.office.com"):
        return {"text": text}
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}]}


async def deliver(org_id: str, cid: str, payload: Dict, monitor_id: Optional[str] = None, run_id: Optional[str] = None) -> Dict:
    ch = _channel(org_id, cid)
    if not ch:
        return {"ok": False, "error": "channel not found"}
    if ch["kind"] == "email":
        return await _deliver_email(org_id, ch, cid, payload, monitor_id, run_id)
    body_obj = {"slack": slack_message, "discord": discord_message, "teams": lambda p: teams_message(p, ch["url"])}.get(ch["kind"], lambda p: p)(payload)
    body = json.dumps(body_obj, separators=(",", ":"), default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "Cataphract-Alerts/1.0"}
    if ch["kind"] == "webhook":
        ts = str(int(time.time()))
        sig, delivery = sign(ch["secret"], ts, body), secrets.token_hex(8)
        headers.update({"X-Cataphract-Event": payload["event"], "X-Cataphract-Timestamp": ts,
                        "X-Cataphract-Signature": sig, "X-Cataphract-Delivery": delivery})
        # Deprecated aliases from before the rename (Sentinel -> Cataphract); same values, removed in a future release.
        headers.update({"X-Sentinel-Event": payload["event"], "X-Sentinel-Timestamp": ts,
                        "X-Sentinel-Signature": sig, "X-Sentinel-Delivery": delivery})
    cfg = ScanConfig(max_requests=50, concurrency=1, delay_ms=0, timeout_s=10)
    client = SafeClient(ch["url"], cfg, asyncio.Event())
    result = {"ok": False, "http_status": None, "error": None, "attempts": 0}
    try:
        for attempt in range(3):
            result["attempts"] = attempt + 1
            try:
                await validate_url(ch["url"])  # re-check policy on every delivery (DNS may change)
                r = await client.request("POST", ch["url"], content=body, headers=headers, follow_redirects=False,
                                         send_cookies=False, max_body=20_000)
                result["http_status"] = r.status
                if 200 <= r.status < 300:
                    result.update(ok=True, error=None)
                    break
                result["error"] = f"HTTP {r.status}"
                if r.status < 500 and r.status != 429:
                    break
                wait = retry.delay(attempt, r.headers)
                if wait is None:   # asked to wait longer than a worker may be held up
                    result["error"] += ", asked to wait too long"
                    break
            except (TargetError, BudgetExceeded) as e:
                result["error"] = f"blocked: {e}"
                break
            except httpx.HTTPError as e:
                result["error"], wait = type(e).__name__, retry.delay(attempt)
            if attempt < 2:
                await asyncio.sleep(wait)
    finally:
        await client.close()
    store.x("""INSERT INTO alert_deliveries (org_id, channel_id, monitor_id, run_id, event, ok, http_status, error, attempts, ts)
               VALUES (?,?,?,?,?,?,?,?,?,?)""", (org_id, cid, monitor_id, run_id, payload["event"], int(result["ok"]),
                                                result["http_status"], result["error"], result["attempts"], time.time()))
    return result


async def _deliver_email(org_id: str, ch: Dict, cid: str, payload: Dict, monitor_id: Optional[str], run_id: Optional[str]) -> Dict:
    from . import mailer
    subject, text = mailer.compose(payload)
    result = {"ok": False, "http_status": None, "error": None, "attempts": 0}
    for attempt in range(3):
        result["attempts"] = attempt + 1
        try:
            await asyncio.to_thread(mailer.send, ch["url"].split(","), subject, text)
            result.update(ok=True, error=None)
            break
        except mailer.MailError as e:
            result["error"] = str(e)
            if "not configured" in str(e):
                break
        await asyncio.sleep([1, 4, 0][attempt])
    store.x("""INSERT INTO alert_deliveries (org_id, channel_id, monitor_id, run_id, event, ok, http_status, error, attempts, ts)
               VALUES (?,?,?,?,?,?,?,?,?,?)""", (org_id, cid, monitor_id, run_id, payload["event"], int(result["ok"]),
                                                None, result["error"], result["attempts"], time.time()))
    return result
