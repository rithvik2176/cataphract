"""Public trust page and security badge for a website or API asset.

An organization can publish, per asset, a public page (/trust/<token>) and an embeddable SVG badge
(/trust/<token>/badge.svg). Both state only what Cataphract can stand behind:

  verified      the asset's latest full scan (not a single-finding retest) completed within VERIFIED_DAYS, and it
                left no critical- or high-severity finding open, confirmed or unconfirmed (a public badge errs on
                the side of caution). A finding counts as closed once a retest verified it fixed.
  not verified  anything else: no scan yet, the latest scan is older than VERIFIED_DAYS or didn't complete, or it
                left a critical or high finding open.

The page never lists findings, counts or vulnerability details; it names the origin it covers (so a badge
can't be borrowed by another site), the date and depth of the latest test, and what "verified" does and
doesn't mean. Publishing is opt-in, owner/admin only, audited, and disabling it invalidates the link
(re-enabling issues a new token).
"""
from __future__ import annotations

import html
import secrets
import time
from datetime import datetime, timezone
from typing import Dict, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from . import assets, config, db, security, store

VERIFIED_DAYS = 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS trust_pages (
  token TEXT PRIMARY KEY, org_id TEXT NOT NULL, asset_id TEXT NOT NULL, created {FLOAT} NOT NULL, created_by TEXT);
CREATE INDEX IF NOT EXISTS ix_trust_asset ON trust_pages (org_id, asset_id)
"""
PROFILE_LABEL = {"basic": "Basic (passive checks: headers, TLS, cookies, exposed files, vulnerable libraries)",
                 "advanced": "Advanced (active, non-destructive attack testing)",
                 "authenticated": "Authenticated (active testing behind login)",
                 "api": "API security testing", "api_multi_identity": "API authorization testing across users"}

router = APIRouter(prefix="/api")
public = APIRouter()


def init():
    db.database().script(SCHEMA)


# ------------------------------------------------------------------ status
def status(org_id: str, asset_id: str, now: Optional[float] = None) -> Dict:
    now = now or time.time()
    retests = {r["retest_scan_id"] for r in store.q(
        "SELECT retest_scan_id FROM finding_verifications WHERE org_id=? AND retest_scan_id IS NOT NULL", (org_id,))}
    rows = db.database().query("SELECT id FROM scans WHERE org_id=? AND asset_id=? ORDER BY created DESC LIMIT 50", (org_id, asset_id))
    latest = None
    for r in rows:
        if r["id"] in retests:
            continue
        doc = db.get(r["id"], org_id)
        if doc and doc.get("status") in ("completed", "failed", "cancelled"):
            latest = doc
            break
    if not latest:
        return {"verified": False, "reason": "not_tested", "tested": None, "profile": None}
    tested = latest.get("finished") or latest.get("created")
    base = {"tested": tested, "profile": latest.get("profile")}
    if latest.get("status") != "completed":
        return {**base, "verified": False, "reason": "incomplete"}
    if now - tested > VERIFIED_DAYS * 86400:
        return {**base, "verified": False, "reason": "stale"}
    fixed = {r["fingerprint"] for r in store.q(
        "SELECT fingerprint FROM finding_verifications WHERE org_id=? AND result='fixed' AND finished>=?", (org_id, tested))}
    open_serious = [f for f in latest.get("findings") or [] if f.get("status") in ("confirmed", "potential")
                    and f.get("severity") in ("critical", "high") and f.get("fingerprint") not in fixed]
    if open_serious:
        return {**base, "verified": False, "reason": "open_issues"}
    return {**base, "verified": True, "reason": "verified"}


def _date(ts: Optional[float]) -> str:
    if not ts:
        return ""
    d = datetime.fromtimestamp(ts, timezone.utc)
    return f"{d.day} {d.strftime('%b %Y')}"


def _load(token: str) -> Optional[Dict]:
    if not token or len(token) > 64 or not token.replace("-", "").replace("_", "").isalnum():
        return None
    row = store.q("SELECT * FROM trust_pages WHERE token=?", (token,), one=True)
    if not row:
        return None
    asset = assets.get(row["org_id"], row["asset_id"])
    if not asset or asset.get("archived"):
        return None
    return {**row, "asset": asset}


def _links(token: str) -> Dict:
    base = config.PUBLIC_URL.rstrip("/")
    return {"page_url": f"{base}/trust/{token}", "badge_url": f"{base}/trust/{token}/badge.svg"}


# ------------------------------------------------------------------ management API
class TrustIn(BaseModel):
    enabled: bool


def _asset_or_404(org_id: str, asset_id: str) -> Dict:
    a = assets.get(org_id, asset_id)
    if not a or a.get("archived"):
        raise HTTPException(404, "Asset not found")
    if a["division"] != "web":
        raise HTTPException(400, "Trust pages are available for websites and APIs")
    return a


@router.get("/assets/{asset_id}/trust")
def get_trust(asset_id: str, request: Request):
    p = security.require(request)
    _asset_or_404(p.org_id, asset_id)
    row = store.q("SELECT token FROM trust_pages WHERE org_id=? AND asset_id=?", (p.org_id, asset_id), one=True)
    out = {"enabled": bool(row), "status": status(p.org_id, asset_id), "verified_days": VERIFIED_DAYS}
    if row:
        out.update(_links(row["token"]))
    return out


@router.put("/assets/{asset_id}/trust")
def set_trust(asset_id: str, body: TrustIn, request: Request):
    p = security.require(request, "admin")
    a = _asset_or_404(p.org_id, asset_id)
    store.x("DELETE FROM trust_pages WHERE org_id=? AND asset_id=?", (p.org_id, asset_id))
    if body.enabled:
        store.x("INSERT INTO trust_pages (token, org_id, asset_id, created, created_by) VALUES (?,?,?,?,?)",
                (secrets.token_urlsafe(18), p.org_id, asset_id, time.time(), p.user_id))
    store.audit(p.org_id, p.user_id, "trust.publish" if body.enabled else "trust.unpublish", a["origin"],
                ip=security.client_ip(request))
    return get_trust(asset_id, request)


# ------------------------------------------------------------------ public page and badge
def badge_svg(verified: bool, tested: Optional[float]) -> str:
    left = "Cataphract"
    right = f"verified {_date(tested)}" if verified else "not verified"
    lw, rw = 78, 8 + int(len(right) * 6.4)
    w = lw + rw
    color = "#1d6b3f" if verified else "#6b7973"
    l, r = html.escape(left), html.escape(right)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{l}: {r}">'
            f'<title>{l}: {r}</title><clipPath id="c"><rect width="{w}" height="20" rx="3"/></clipPath><g clip-path="url(#c)">'
            f'<rect width="{lw}" height="20" fill="#0f3b33"/><rect x="{lw}" width="{rw}" height="20" fill="{color}"/></g>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="{lw / 2}" y="14" text-anchor="middle">{l}</text><text x="{lw + rw / 2}" y="14" text-anchor="middle">{r}</text></g></svg>')


@public.get("/trust/{token}/badge.svg")
def badge(token: str):
    t = _load(token)
    if not t:
        raise HTTPException(404)
    s = status(t["org_id"], t["asset_id"])
    return Response(badge_svg(s["verified"], s["tested"]), media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=3600", "Cross-Origin-Resource-Policy": "cross-origin"})


REASON = {"verified": "The latest full security test finished within the last {d} days and left no critical- or "
                      "high-severity issue open, confirmed or suspected.",
          "not_tested": "This site hasn't completed a security test with Cataphract yet.",
          "incomplete": "The latest security test didn't complete, so Cataphract can't vouch for the result.",
          "stale": "The latest security test is more than {d} days old, so it no longer counts as current.",
          "open_issues": "The latest security test found issues that the owner is working on. Details are shared only "
                         "with the owner."}


@public.get("/trust/{token}")
def page(token: str):
    t = _load(token)
    if not t:
        raise HTTPException(404)
    s = status(t["org_id"], t["asset_id"])
    org = store.q("SELECT name FROM orgs WHERE id=?", (t["org_id"],), one=True) or {}
    e = html.escape
    origin, owner = e(t["asset"]["origin"]), e(org.get("name") or "")
    state = "Verified" if s["verified"] else "Not currently verified"
    color = "#1d6b3f" if s["verified"] else "#56655e"
    tested = f"<dt>Last tested</dt><dd>{e(_date(s['tested']))}</dd>" if s["tested"] else ""
    depth = f"<dt>Test depth</dt><dd>{e(PROFILE_LABEL.get(s['profile'] or '', s['profile'] or 'Unknown'))}</dd>" if s["profile"] else ""
    body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security status · {origin}</title><meta name="robots" content="noindex">
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<style>@font-face{{font-family:"Libre Franklin";font-weight:100 900;src:url("/static/fonts/libre-franklin-latin.woff2") format("woff2")}}
body{{margin:0;background:#eef1ea;color:#13201c;font:16px/1.6 "Libre Franklin",system-ui,sans-serif}}
main{{max-width:620px;margin:0 auto;padding:56px 20px}}
.card{{background:#f8f9f5;border:1px solid #cfd6cc;border-radius:4px;padding:28px}}
.k{{font:600 12px ui-monospace,Consolas,monospace;letter-spacing:.08em;text-transform:uppercase;color:#56655e}}
h1{{margin:6px 0 4px;font-size:28px;line-height:1.15;color:#0f3b33;word-break:break-all}}
.state{{display:inline-block;margin-top:10px;padding:3px 10px;border-radius:3px;color:#fff;background:{color};font-weight:700;font-size:14px}}
dl{{display:grid;grid-template-columns:130px 1fr;gap:8px 16px;margin:22px 0 0}} dt{{color:#56655e}} dd{{margin:0}}
p{{color:#33433d}} small{{color:#56655e}} a{{color:#0f3b33}}</style></head>
<body><main><div class="card"><div class="k">Security status</div><h1>{origin}</h1>
{f'<div>Operated by {owner}</div>' if owner else ''}<div class="state">{state}</div>
<p>{e(REASON[s['reason']].format(d=VERIFIED_DAYS))}</p>
<dl>{tested}{depth}<dt>Covers</dt><dd>{origin} only</dd></dl></div>
<p><small>Cataphract tests websites and APIs the way an attacker would and reports only what it can show evidence for.
"Verified" reflects the latest automated test of this site; it is not a certification, an audit, or a guarantee that the
site has no vulnerabilities. Status updates automatically after each test.</small></p>
<p><small><a href="{e(config.PUBLIC_URL.rstrip('/'))}/">About Cataphract</a></small></p></main></body></html>"""
    return HTMLResponse(body, headers={"Cache-Control": "public, max-age=600", "X-Robots-Tag": "noindex"})
