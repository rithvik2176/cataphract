"""Report generation: standalone HTML (print-to-PDF ready), JSON, CSV and SARIF 2.1.0."""
import csv
import datetime as dt
import html
import io
import json
from typing import Dict

from . import config
from .checks import catalog

SEV_COLORS = {"critical": "#c1121f", "high": "#e85d04", "medium": "#d4a106", "low": "#2a7fff", "info": "#6b7280"}
STATUS_LABEL = {"confirmed": "Confirmed", "potential": "Needs verification", "not_assessable": "Not externally assessable",
                "informational": "Informational"}


def _catalog(doc):
    if doc.get("kind") == "api":
        from .apisec import API_CATALOG
        return API_CATALOG
    if doc.get("kind") == "llm":
        from .aisec import LLM_CATALOG
        return LLM_CATALOG
    return catalog()


def _std(doc):
    return {"api": "OWASP API Security Top 10:2023", "llm": "OWASP Top 10 for LLM Applications 2025"}.get(doc.get("kind"), "OWASP Top 10:2025")


def _ts(t):
    return dt.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") if t else "—"


def to_json(doc):
    out = {k: v for k, v in doc.items() if k != "events"}
    out["report_generated"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    out["owasp_catalog"] = _catalog(doc)
    return json.dumps(out, indent=2, default=str)


def to_csv(doc):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "owasp", "check_id", "title", "severity", "cvss_score", "cvss_vector", "status", "confidence",
                "url", "parameter", "cwe", "affected_count", "description", "remediation"])
    for f in doc.get("findings", []):
        w.writerow([f["id"], f["owasp"], f["check_id"], f["title"], f["severity"], f["cvss_score"] or "", f["cvss_vector"],
                    f["status"], f["confidence"], f["url"], f["parameter"], f["cwe"], len(f.get("affected", [])),
                    f["description"], f["remediation"]])
    return buf.getvalue()


def to_html(doc, brand=None):
    e = lambda s: html.escape(str(s if s is not None else ""))
    s = doc.get("summary", {})
    sc = s.get("severity_counts", {})
    st = s.get("status_counts", {})
    findings = doc.get("findings", [])
    actionable = [f for f in findings if f["status"] in ("confirmed", "potential")]
    other = [f for f in findings if f["status"] not in ("confirmed", "potential")]
    cat = _catalog(doc)
    mods = {m["id"]: m for m in doc.get("modules", [])}
    dur = (doc.get("finished") or 0) - (doc.get("started") or 0)

    def sev_badge(sev):
        return f'<span class="sev" style="background:{SEV_COLORS.get(sev, "#666")}">{e(sev.upper())}</span>'

    rows = []
    for c in cat:
        bc = s.get("by_category", {}).get(c["id"], {})
        n = sum(bc.values()) if bc else 0
        m = mods.get(c["id"], {})
        rows.append(f"<tr><td><b>{e(c['id'])}</b> {e(c['name'])}</td><td>{e(m.get('status', '—'))}</td>"
                    + "".join(f"<td class='num'>{bc.get(k, 0) or ''}</td>" for k in ("critical", "high", "medium", "low"))
                    + f"<td class='num'>{n}</td><td class='small'>{len(c['tests'])} tests</td></tr>")

    def finding_html(f, i):
        ev = f.get("evidence") or {}
        evh = ""
        if ev.get("payload") or ev.get("true_payload"):
            evh += f"<div class='lbl'>Payload</div><pre>{e(ev.get('payload') or ev.get('true_payload'))}</pre>"
        if ev.get("request"):
            evh += f"<div class='lbl'>Request</div><pre>{e(ev['request'][:2500])}</pre>"
        if ev.get("response"):
            evh += f"<div class='lbl'>Response headers</div><pre>{e(ev['response'][:2500])}</pre>"
        if ev.get("snippet"):
            evh += f"<div class='lbl'>Evidence</div><pre>{e(ev['snippet'][:2500])}</pre>"
        if ev.get("advisories"):
            evh += "<div class='lbl'>Advisories</div><pre>" + e("\n".join(ev["advisories"])) + "</pre>"
        aff = f.get("affected") or []
        affh = ""
        if len(aff) > 1:
            affh = "<div class='lbl'>Affected locations (" + str(len(aff)) + ")</div><pre>" + e("\n".join(aff[:50])) + "</pre>"
        # References can come from external advisory feeds: only http(s) URLs become links (no javascript: or data:).
        refs = "".join(f"<li><a href='{e(r)}' rel='noopener noreferrer'>{e(r)}</a></li>" if str(r).lower().startswith(("https://", "http://"))
                       else f"<li>{e(r)}</li>" for r in f.get("references", []))
        repro = "".join(f"<li>{e(x)}</li>" for x in (f.get("repro") or []))
        how = e(ev.get("how_detected") or "")
        ver = {"reproduced": "reproduced on replay", "repeated_in_test": "repeated within the test", "single_observation": "single observation",
               "not_reproduced": "did not reproduce on replay (downgraded)", "indicator": "indicator"}.get(f.get("verification"), "")
        return f"""
<section class="finding">
  <h3>{i}. {sev_badge(f['severity'])} {e(f['title'])}</h3>
  <table class="meta">
    <tr><th>OWASP</th><td>{e(f['owasp'])}</td><th>Status</th><td>{e(STATUS_LABEL.get(f['status'], f['status']))}</td></tr>
    <tr><th>CVSS 3.1</th><td>{e(f['cvss_score'] if f['cvss_score'] is not None else 'n/a')} <span class="small">{e(f['cvss_vector'])}</span></td><th>Confidence</th><td>{e(f['confidence'])}</td></tr>
    <tr><th>Location</th><td colspan="3" class="mono">{e(f['url'] or '—')}{(' · parameter <b>' + e(f['parameter']) + '</b>') if f['parameter'] else ''}</td></tr>
    <tr><th>CWE</th><td>{e(f['cwe'] or '—')}</td><th>Check</th><td class="mono">{e(f['check_id'])}</td></tr>
    {f"<tr><th>Verification</th><td>{e(ver)}</td><th>Confidence score</th><td>{e(f.get('confidence_score'))}/100</td></tr>" if ver else ''}
  </table>
  <div class="lbl">Description</div><p>{e(f['description']).replace(chr(10), '<br>')}</p>
  {f"<div class='lbl'>Impact</div><p>{e(f['impact'])}</p>" if f.get('impact') else ''}
  {f"<div class='lbl'>Remediation</div><p>{e(f['remediation'])}</p>" if f.get('remediation') else ''}
  {f"<div class='lbl'>How it was detected</div><p>{how}</p>" if how else ''}
  {affh}{evh}
  {f"<div class='lbl'>Reproduction steps</div><ol class='refs'>{repro}</ol>" if repro else ''}
  {f"<div class='lbl'>References</div><ul class='refs'>{refs}</ul>" if refs else ''}
</section>"""

    other_rows = "".join(
        f"<tr><td>{e(f['owasp'])}</td><td>{e(STATUS_LABEL.get(f['status']))}</td><td>{e(f['title'])}</td><td class='small'>{e(f['description'][:300])}</td></tr>"
        for f in other)
    na_rows = "".join(f"<tr><td><b>{e(c['id'])}</b></td><td>{'<br>'.join(e(x) for x in c['not_assessable'])}</td></tr>" for c in cat)
    top = actionable[:5]
    exec_lines = "".join(f"<li>{sev_badge(f['severity'])} {e(f['title'])}</li>" for f in top) or "<li>No actionable findings.</li>"
    ti = doc.get("target_info", {})
    tls = (doc.get("extra") or {}).get("tls") or {}
    grade = s.get("grade", "?")
    grade_color = {"A": "#16a34a", "B": "#65a30d", "C": "#d4a106", "D": "#e85d04", "F": "#c1121f"}.get(grade, "#666")

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Assessment – {e(ti.get('host') or doc['target'])}</title>
<style>
:root{{--fg:#111827;--muted:#6b7280;--line:#e5e7eb;--bg:#fff;--soft:#f9fafb}}
*{{box-sizing:border-box}} body{{font:14px/1.55 -apple-system,Segoe UI,Inter,Roboto,sans-serif;color:var(--fg);background:var(--bg);margin:0}}
.wrap{{max-width:980px;margin:0 auto;padding:40px 28px}}
h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:18px;margin:34px 0 12px;padding-bottom:6px;border-bottom:2px solid {e((brand or {}).get("color") or "#111827")}}}
h3{{font-size:15px;margin:0 0 10px}} .small{{color:var(--muted);font-size:12px}} .mono,pre{{font-family:ui-monospace,Consolas,monospace}}
.cover{{border:1px solid var(--line);border-radius:12px;padding:24px;display:flex;gap:28px;align-items:center;background:var(--soft)}}
.grade{{width:96px;height:96px;border-radius:16px;color:#fff;font-size:52px;font-weight:800;display:flex;align-items:center;justify-content:center;background:{grade_color};flex:none}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:18px}} .kpi{{border:1px solid var(--line);border-radius:10px;padding:12px;text-align:center}}
.kpi b{{display:block;font-size:24px}} table{{width:100%;border-collapse:collapse}} td,th{{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}}
th{{font-size:12px;color:var(--muted);font-weight:600}} .num{{text-align:center}}
.sev{{display:inline-block;color:#fff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:4px;letter-spacing:.04em;vertical-align:middle}}
.finding{{border:1px solid var(--line);border-radius:10px;padding:18px;margin:14px 0;page-break-inside:avoid}}
.meta th{{width:90px}} .lbl{{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin-top:12px}}
pre{{background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:8px;white-space:pre-wrap;word-break:break-all;font-size:11.5px;max-height:none}}
.refs{{margin:4px 0;padding-left:18px;font-size:12px}} a{{color:#2563eb}}
.disclaimer{{font-size:12px;color:var(--muted);border-left:3px solid var(--line);padding-left:12px}}
.btn{{position:fixed;right:20px;top:20px;background:#111827;color:#fff;border:0;border-radius:8px;padding:9px 14px;cursor:pointer;font-weight:600}}
@media print{{.btn{{display:none}} .wrap{{padding:0}} pre{{background:#f3f4f6;color:#111}} h2{{page-break-after:avoid}}}}
</style></head><body><button class="btn" onclick="window.print()">Save as PDF</button><div class="wrap">
<div class="small">{(e(brand["name"]) + " · ") if brand else ""}{e(_std(doc))} Automated Security Assessment</div>
<h1>{e(ti.get('host') or doc['target'])}</h1>
<div class="small mono">{e(doc['target'])} · Scan {e(doc['id'])} · {e(_ts(doc.get('started')))} · duration {dur:.0f}s · {e(doc.get('requests', 0))} requests</div>
<h2>1. Executive summary</h2>
<div class="cover"><div class="grade">{e(grade)}</div><div>
<div><b>Overall risk score: {e(s.get('risk_score', 0))}/100</b> — status <b>{e(doc['status'])}</b></div>
<div class="small">{st.get('confirmed', 0)} confirmed · {st.get('potential', 0)} require manual verification · {st.get('not_assessable', 0)} not externally assessable · {st.get('informational', 0)} informational</div>
<div style="margin-top:8px"><b>Top issues</b><ul style="margin:4px 0;padding-left:18px">{exec_lines}</ul></div></div></div>
<div class="kpis">{''.join(f"<div class='kpi'><b style='color:{SEV_COLORS[k]}'>{sc.get(k, 0)}</b><span class='small'>{k.title()}</span></div>" for k in ('critical', 'high', 'medium', 'low', 'info'))}</div>
<h2>2. Target & scope</h2>
<table><tr><th>Target URL</th><td class="mono">{e(doc['target'])}</td></tr>
<tr><th>Resolved IPs</th><td class="mono">{e(', '.join(ti.get('ips', [])))}</td></tr>
<tr><th>Server</th><td>{e(ti.get('server') or 'undisclosed')} {e(ti.get('powered_by') or '')}</td></tr>
<tr><th>TLS</th><td>{e(tls.get('version', 'n/a'))} {e(tls.get('cipher', ''))} {('· cert expires in ' + str(tls.get('expires_days')) + ' days') if tls.get('expires_days') is not None else ''}</td></tr>
<tr><th>Crawl</th><td>{len((doc.get('site') or {}).get('pages', []))} pages · {len((doc.get('site') or {}).get('forms', []))} forms · {len((doc.get('site') or {}).get('scripts', []))} external/linked scripts · {len((doc.get('site') or {}).get('endpoints', []))} endpoints</td></tr>
<tr><th>Config</th><td class="small mono">depth {doc['config']['max_depth']} · pages {doc['config']['max_pages']} · budget {doc['config']['max_requests']} · form submission {'on' if doc['config']['submit_forms'] else 'off'}</td></tr></table>
<h2>3. {e(_std(doc))} coverage</h2>
<table><tr><th>Category</th><th>Module</th><th class="num">Crit</th><th class="num">High</th><th class="num">Med</th><th class="num">Low</th><th class="num">Total</th><th>Coverage</th></tr>{''.join(rows)}</table>
<h2>4. Findings ({len(actionable)})</h2>
{''.join(finding_html(f, i + 1) for i, f in enumerate(actionable)) or '<p>No confirmed or potential vulnerabilities were identified.</p>'}
{_chains_html(doc, e)}{_controls_html(doc, e)}{_simulation_html(doc, e)}
<h2>5. Informational observations & non-assessable controls</h2>
<table><tr><th>OWASP</th><th>Type</th><th>Observation</th><th>Detail</th></tr>{other_rows}</table>
<h3 style="margin-top:20px">Controls requiring manual / internal assessment</h3>
<table>{na_rows}</table>
<h2>6. Methodology & limitations</h2>
<p class="disclaimer">This report was produced by an automated, non-destructive external scanner. Payloads are inert markers, syntax probes and arithmetic canaries; time-based SQL injection probes (a few seconds of delay, sequential, on at most six inputs) are the only timing tests, and no data-modifying or denial-of-service tests were executed. Confirmed findings whose proof is a response indicator were replayed once at the end of the scan and downgraded if the indicator did not return. Attack chains are correlations of this scan's findings; steps marked hypothesis were not performed. <b>Confirmed</b> findings were verified automatically with evidence. <b>Needs verification</b> findings are indicators that require manual confirmation. Automated scanning cannot prove the absence of vulnerabilities; business-logic, authorization between roles and internal controls require manual testing. CVSS v3.1 base scores are estimates for the observed issue class and should be adjusted to the environment. Only scan systems you own or are explicitly authorised to test.</p>
<p class="small">{(e(brand.get("footer") or ("Prepared by " + brand["name"])) + " · ") if brand else ""}Generated {e(dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))}</p>
</div></body></html>"""


def _chains_html(doc, e) -> str:
    chains = (doc.get("extra") or {}).get("chains") or []
    if not chains:
        return ""
    out = ["<h2>4a. Attack chains</h2><p class='small'>How findings combine. Steps marked <i>hypothesis</i> were not observed or not performed.</p>"]
    for c in chains:
        steps = "".join(f"<li><b>{e(s['title'])}</b> <span class='small'>({e(s['status'])})</span><br><span class='small'>{e(s['detail'])}</span></li>"
                        for s in c["steps"])
        out.append(f"<section class='finding'><h3>{e(c['title'])} <span class='small'>· {e(c['severity'])} · "
                   f"{'every step evidenced' if c['status'] == 'confirmed' else 'hypothesis'}</span></h3><p>{e(c['impact'])}</p>"
                   f"<ol class='refs'>{steps}</ol><p class='small'><b>Fix first:</b> {e(c['fix_first'])}</p></section>")
    return "".join(out)


def _controls_html(doc, e) -> str:
    ctl = (doc.get("extra") or {}).get("controls")
    if not ctl:
        return ""
    label = {"bypassed": "Bypassed", "absent": "Absent", "weak": "Weak", "present": "Present (not attacked)", "not_testable": "Not testable",
             "correct": "Correct", "tested": "Held under test"}
    rows = "".join(f"<tr><td>{e(c['name'])}</td><td><b>{e(label.get(c['state'], c['state']))}</b></td><td class='small'>{e(c['detail'])}</td></tr>"
                   for c in ctl["controls"])
    return f"<h2>4b. Security control effectiveness</h2><table><tr><th>Defence</th><th>State</th><th>Observation</th></tr>{rows}</table>"


def _simulation_html(doc, e) -> str:
    sim = (doc.get("extra") or {}).get("simulation")
    if not sim:
        return ""
    m = sim.get("model", {})
    c = m.get("counts", {})
    out = [f"<h2>4c. Attack simulation</h2><p class='small'>Prioritised attack hypotheses derived from an "
           f"application model ({c.get('routes', 0)} routes, {c.get('object_routes', 0)} object resources, "
           f"{c.get('admin_routes', 0)} admin routes, {c.get('identities', 0)} identities) and confirmed or refuted "
           f"with deterministic, read-only, origin-pinned probes. Confirmations below are proven by the recorded "
           f"requests; probed hypotheses that were not confirmed are not findings.</p>"]
    for p in sim.get("paths", []):
        out.append(f"<section class='finding'><h3>{e(p['title'])} <span class='small'>· path score {p['score']}</span></h3>"
                   f"<p class='small'><b>{e(p['entry'])}</b> &rarr; {e(p['goal'])} ({e(p['boundary'])})</p>"
                   f"<p class='small'>{e(p['detail'])}</p></section>")
    for r in sim.get("confirmed", []):
        o = r["outcome"]
        rows = "".join(f"<li class='small'>{e(ev['identity'])}: {e(ev['method'])} {e(ev['url'])} &rarr; "
                       f"{ev['status']} ({ev['length']} bytes)</li>" for ev in o.get("evidence", []))
        out.append(f"<section class='finding'><h3>{e(r['hypothesis']['title'])} <span class='small'>· confirmed</span></h3>"
                   f"<p>{e(o['detail'])}</p><ol class='refs'>{rows}</ol></section>")
    return "".join(out)


def to_sarif(d: Dict) -> str:
    """SARIF 2.1.0 for code-scanning tools (GitHub, GitLab). Only actionable findings (confirmed / potential).
    Locations are the tested URLs; security-severity carries the CVSS base score so platforms rank them."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    actionable = [f for f in d.get("findings") or [] if f.get("status") in ("confirmed", "potential")]
    rules, seen = [], {}
    for f in actionable:
        if f["check_id"] in seen:
            continue
        seen[f["check_id"]] = len(rules)
        rules.append({"id": f["check_id"], "name": f["check_id"].replace("-", ""), "shortDescription": {"text": f.get("title", "")[:200]},
                      "fullDescription": {"text": (f.get("description") or "")[:1000]},
                      "help": {"text": (f.get("remediation") or "")[:2000]},
                      **({"helpUri": f["references"][0]} if f.get("references") else {}),
                      "properties": {"tags": ["security", f.get("owasp", "")] + ([f["cwe"]] if f.get("cwe") else []),
                                     "security-severity": str(f.get("cvss_score") or {"critical": 9.5, "high": 7.5, "medium": 5.0,
                                                                                     "low": 2.5}.get(f.get("severity"), 0.0))}})
    results = [{"ruleId": f["check_id"], "ruleIndex": seen[f["check_id"]], "level": level.get(f.get("severity"), "note"),
                "message": {"text": f"{f.get('title', '')}" + (f" (parameter {f['parameter']})" if f.get("parameter") else "")
                            + (" [verified]" if f["status"] == "confirmed" else " [needs verification]")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.get("url") or d.get("target", "")}}}],
                "partialFingerprints": {"cataphract/v1": f.get("fingerprint") or f.get("id", "")},
                "properties": {"status": f["status"], "confidence": f.get("confidence"), "cataphract_id": f.get("id")}} for f in actionable]
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Cataphract", "informationUri": config.PUBLIC_URL.rstrip("/") + "/docs", "rules": rules}},
        "automationDetails": {"id": f"cataphract/{d.get('id', '')}"}, "results": results}]}, indent=1)


def code_sarif(findings) -> str:
    """SARIF 2.1.0 for repository code findings, with file/line regions and taint traces as codeFlows, so GitHub and
    GitLab code scanning show them inline on the source."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    sec = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
    rules, seen, results = [], {}, []
    for f in findings:
        cid = f.get("check_id") or f.get("rule") or "CATAPHRACT"
        if cid not in seen:
            seen[cid] = len(rules)
            rules.append({"id": cid, "name": cid.replace("-", ""), "shortDescription": {"text": (f.get("title") or "")[:200]},
                          "fullDescription": {"text": (f.get("description") or "")[:1000]},
                          "help": {"text": ((f.get("remediation") or "") + ("\n\nSecure example:\n" + f["secure_example"] if f.get("secure_example") else ""))[:3000]},
                          **({"helpUri": f["references"][0]} if f.get("references") else {}),
                          "properties": {"tags": ["security", f.get("owasp", "")] + ([f["cwe"]] if f.get("cwe") else []),
                                         "security-severity": str(sec.get(f.get("severity"), 0.0))}})
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.get("file") or ""},
                                    **({"region": {"startLine": int(f["line"]), "endLine": int(f.get("end_line") or f["line"])}} if f.get("line") else {})}}
        r = {"ruleId": cid, "ruleIndex": seen[cid], "level": level.get(f.get("severity"), "note"),
             "message": {"text": (f.get("title") or "") + (f" — {f['description']}" if f.get("description") else "")[:900]},
             "locations": [loc], "partialFingerprints": {"cataphract/v1": f.get("fingerprint", "")},
             "properties": {"engines": f.get("engines") or [f.get("engine")], "confidence": f.get("confidence"),
                            "baseline": f.get("baseline", "new")}}
        if f.get("trace"):
            r["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": s.get("file") or ""},
                                                   "region": {"startLine": int(s.get("line") or 1)}},
                              "message": {"text": s.get("note") or s.get("code") or ""}}} for s in f["trace"]]}]}]
        results.append(r)
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Cataphract Code", "informationUri": config.PUBLIC_URL.rstrip("/") + "/docs/code-security", "rules": rules}},
        "results": results}]}, indent=1)
