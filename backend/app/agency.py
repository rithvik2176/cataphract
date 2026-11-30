"""Agency mode, white-label branding and executive reports.

Agencies (Enterprise, `platform.agency`) create client organizations. Each client is a normal, fully separate
organization: its own assets, scans, members and its own subscription and billing. The agency user who creates a client
becomes its owner, so the existing org switcher moves between clients; the agency dashboard summarizes every client.

White-label (`platform.white_label`): an organization's branding (name, accent colour, footer) replaces Cataphract's
on its reports; client organizations inherit their agency's branding while the agency holds the capability.

Executive report (`platform.executive_reports`): posture, top business risks, proven attack paths, remediation progress,
trend and recommended next actions, built only from the organization's own results.
"""
from __future__ import annotations

import html
import re
import time
from typing import Dict, List, Optional

from fastapi import HTTPException

from . import entitlements, store

SCHEMA = """
CREATE TABLE IF NOT EXISTS agency_clients (
  client_org_id TEXT PRIMARY KEY, agency_org_id TEXT NOT NULL, created {FLOAT} NOT NULL, created_by TEXT);
CREATE INDEX IF NOT EXISTS ix_agency ON agency_clients(agency_org_id)
"""
COLOR_RX = re.compile(r"^#[0-9a-fA-F]{6}$")


def init():
    from . import db
    db.database().script(SCHEMA)


def create_client(agency_org: str, user_id: str, name: str) -> Dict:
    entitlements.require(agency_org, "platform.agency")
    if store.q("SELECT 1 AS x FROM agency_clients WHERE client_org_id=?", (agency_org,), one=True):
        raise HTTPException(400, "A client organization cannot create its own clients")
    if store.q("SELECT COUNT(*) AS n FROM agency_clients WHERE agency_org_id=?", (agency_org,), one=True)["n"] >= 200:
        raise HTTPException(400, "Client limit reached; contact support")
    oid, now = store.new_id("org"), time.time()
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, name.strip()[:120], now, '{"llm_enabled": false}'))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (oid, user_id, "owner", now))
    store.x("INSERT INTO agency_clients (client_org_id, agency_org_id, created, created_by) VALUES (?,?,?,?)", (oid, agency_org, now, user_id))
    store.audit(agency_org, user_id, "agency.client_created", name, {"client": oid})
    store.audit(oid, user_id, "org.created_by_agency", agency_org)
    return {"id": oid, "name": name}


def clients(agency_org: str, user_id: str) -> List[Dict]:
    from . import posture
    out = []
    for r in store.q("""SELECT a.client_org_id, o.name, a.created FROM agency_clients a JOIN orgs o ON o.id=a.client_org_id
                        WHERE a.agency_org_id=? ORDER BY o.name""", (agency_org,)):
        cid = r["client_org_id"]
        member = store.q("SELECT role FROM memberships WHERE org_id=? AND user_id=?", (cid, user_id), one=True)
        p = posture.compute(cid)
        last = store.q("SELECT MAX(created) AS t FROM scans WHERE org_id=?", (cid,), one=True)
        out.append({"id": cid, "name": r["name"], "created": r["created"], "your_role": member["role"] if member else None,
                    "plan": entitlements.subscription(cid)["plan"] if not entitlements.self_hosted() else "unlimited",
                    "posture": p["overall"], "critical_unresolved": p["critical_unresolved"],
                    "assets": store.q("SELECT COUNT(*) AS n FROM assets WHERE org_id=? AND archived IS NULL", (cid,), one=True)["n"],
                    "last_scan": (last or {}).get("t")})
    return out


def agency_of(org_id: str) -> Optional[str]:
    r = store.q("SELECT agency_org_id FROM agency_clients WHERE client_org_id=?", (org_id,), one=True)
    return r["agency_org_id"] if r else None


def validate_branding(b: Dict) -> Dict:
    name = str(b.get("name") or "").strip()[:80]
    color = str(b.get("color") or "").strip()
    footer = str(b.get("footer") or "").strip()[:300]
    if not name:
        raise HTTPException(400, "Brand name is required")
    if color and not COLOR_RX.match(color):
        raise HTTPException(400, "Accent colour must be a #rrggbb value")
    return {"name": name, "color": color or "#0f3b33", "footer": footer}


def brand_for(org_id: str) -> Optional[Dict]:
    """Branding to print on this org's reports: its own (if white-label) or its agency's (if the agency is)."""
    for oid in (org_id, agency_of(org_id)):
        if oid and entitlements.has(oid, "platform.white_label"):
            b = (store.org_settings(oid) or {}).get("branding")
            if b and b.get("name"):
                return b
    return None


# ------------------------------------------------------------------ executive report
def recommendations(p: Dict, facts: Dict) -> List[str]:
    out = []
    if p["critical_unresolved"]:
        out.append(f"Fix the {p['critical_unresolved']} critical issue(s) first, then retest them on the live target to close them.")
    if facts["proven_paths"]:
        out.append(f"Break the {facts['proven_paths']} proven attack path(s): fixing the first step of each removes the whole chain.")
    if not facts["monitors"]:
        out.append("Schedule continuous monitoring so regressions and new exposures are caught between assessments.")
    if not facts["repos"]:
        out.append("Connect your code repository so fixes arrive as reviewed patches with regression tests.")
    if not facts["cloud"]:
        out.append("Connect your AWS account to see cloud misconfigurations and the attack paths they open.")
    if p["overall"] is not None and p["overall"] >= 85 and not out:
        out.append("Keep the current cadence; extend coverage to authenticated areas and APIs.")
    return out[:6]


def executive(org_id: str, org_name: str) -> Dict:
    from . import graph, posture
    p = posture.compute(org_id)
    g = graph.build(org_id, cross_domain=entitlements.has(org_id, "platform.cross_domain_paths"))
    risks, seen = [], set()
    from . import db
    for r in db.database().query("SELECT id, asset_id FROM scans WHERE org_id=? AND status='completed' ORDER BY created DESC", (org_id,)):
        key = r["asset_id"] or r["id"]
        if key in seen:
            continue
        seen.add(key)
        doc = db.get(r["id"], org_id) or {}
        for f in doc.get("findings") or []:
            if f.get("status") == "confirmed" and f.get("severity") in ("critical", "high"):
                risks.append({"title": f["title"], "severity": f["severity"], "where": doc.get("target"), "impact": (f.get("impact") or "")[:240]})
    uniq = list({(x["title"], x["where"]): x for x in risks}.values())
    uniq.sort(key=lambda x: (x["severity"] != "critical", x["title"]))
    facts = {"proven_paths": sum(1 for x in g["paths"] if x.get("status") == "proven"),
             "monitors": store.q("SELECT COUNT(*) AS n FROM monitors WHERE org_id=? AND enabled=1", (org_id,), one=True)["n"],
             "repos": store.q("SELECT COUNT(*) AS n FROM repositories WHERE org_id=?", (org_id,), one=True)["n"],
             "cloud": store.q("SELECT COUNT(*) AS n FROM assets WHERE org_id=? AND division='cloud' AND archived IS NULL", (org_id,), one=True)["n"]}
    return {"org": org_name, "generated": time.time(), "posture": p, "top_risks": uniq[:10], "risk_count": len(uniq),
            "attack_paths": [{"title": x["title"], "severity": x.get("severity"), "status": x.get("status"), "domains": x.get("domains")}
                             for x in g["paths"][:8]], "facts": facts, "recommendations": recommendations(p, facts),
            "brand": brand_for(org_id)}


def executive_html(r: Dict) -> str:
    e = lambda s: html.escape(str(s if s is not None else ""))  # noqa: E731
    b = r["brand"] or {"name": "Cataphract", "color": "#0f3b33", "footer": ""}
    p = r["posture"]
    lens = "".join(f"<td><b>{e(round(v) if v is not None else '—')}</b><br><small>{e(k)}</small></td>" for k, v in p["lenses"].items())
    trend = p.get("trend") or []
    trend_txt = (f"{trend[0]['overall']} → {trend[-1]['overall']} since {trend[0]['day']}" if len(trend) > 1 and trend[0]["overall"] is not None
                 else "Trend appears after scores are recorded on two or more days.")
    risks = "".join(f"<tr><td><b>{e(x['severity'].upper())}</b></td><td>{e(x['title'])}<br><small>{e(x['where'])}</small></td><td>{e(x['impact'])}</td></tr>"
                    for x in r["top_risks"]) or "<tr><td colspan=3>No confirmed critical or high-severity issues in the latest assessments.</td></tr>"
    paths = "".join(f"<li><b>{e(x['status'])}</b> · {e(x['title'])} <small>({e(' → '.join(x.get('domains') or []))})</small></li>" for x in r["attack_paths"]) or "<li>None found.</li>"
    recs = "".join(f"<li>{e(x)}</li>" for x in r["recommendations"]) or "<li>No urgent actions.</li>"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Security posture · {e(r['org'])}</title>
<style>body{{font:15px/1.55 system-ui,Segoe UI,sans-serif;color:#13201c;margin:0}}.wrap{{max-width:900px;margin:0 auto;padding:40px 28px}}
h1{{font-size:28px;margin:0;color:{e(b['color'])}}}h2{{font-size:17px;margin:30px 0 10px;padding-bottom:6px;border-bottom:2px solid {e(b['color'])}}}
.score{{font-size:56px;font-weight:800;color:{e(b['color'])}}}table{{width:100%;border-collapse:collapse}}td,th{{padding:8px;border-bottom:1px solid #dde3da;vertical-align:top;text-align:left}}
small{{color:#56655e}}.brand{{font-weight:800;letter-spacing:.14em;text-transform:uppercase;font-size:12px;color:{e(b['color'])}}}footer{{margin-top:36px;font-size:12px;color:#56655e}}
@media print{{.wrap{{padding:0}}}}</style></head><body><div class="wrap">
<div class="brand">{e(b['name'])}</div><h1>Security posture: {e(r['org'])}</h1><small>Executive summary · {time.strftime('%d %B %Y', time.gmtime(r['generated']))}</small>
<h2>Overall posture</h2><div class="score">{e(round(p['overall']) if p['overall'] is not None else '—')}<small style="font-size:16px">/100</small></div>
<table><tr>{lens}</tr></table><p><small>{e(trend_txt)} · Scored from the latest assessment of each asset; re-running scans does not change it.</small></p>
<h2>What needs attention</h2><p>{e(p['critical_unresolved'])} critical issue(s) unresolved · {e(r['risk_count'])} confirmed high-impact issue(s) · {e(p.get('verified_fixed', 0))} fix(es) verified on the live systems · {e(p['fixed_last_30d'])} fixed in the last 30 days</p>
<h2>Top business risks</h2><table><tr><th>Severity</th><th>Issue</th><th>Business impact</th></tr>{risks}</table>
<h2>How an attacker could combine them</h2><ul>{paths}</ul>
<h2>Recommended next actions</h2><ol>{recs}</ol>
<footer>{e(b['footer']) or 'Prepared with Cataphract.'} Findings come from automated, authorised, non-destructive testing; "confirmed" issues were verified with evidence. This summary is not a certification of security or compliance.</footer>
</div></body></html>"""
