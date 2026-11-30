"""Compliance evidence center: map technical findings and test coverage onto control frameworks.

Cataphract supports technical security assessment and evidence gathering. It does not certify compliance: a control
is only ever shown as "issues found", "tested: no open issues" or "not assessed by Cataphract", and every framework
report says so. Mappings are deliberately kept at the requirement / control level that is widely used for these
check categories; organisations should review them with their auditor.

Evidence comes from the latest assessment of each asset (web, API, AI scans and cloud assessments), plus remediation
records (fixes verified on the live target, linked tickets).
"""
from __future__ import annotations

import html
import time
from typing import Dict, List

from . import db, store

DISCLAIMER = ("Cataphract supports technical security assessments and evidence gathering. It does not certify compliance; "
              "map these results to your controls with your auditor.")

# category -> {framework: [control ids]}
W, API, LLM = "web", "api", "llm"
MAP: Dict[str, Dict[str, List[str]]] = {
    "A01": {"owasp": ["A01:2025"], "asvs": ["V4"], "pci": ["7", "6.2.4"], "soc2": ["CC6.1"], "iso": ["A.5.15", "A.8.26"], "gdpr": ["Art.32"]},
    "A02": {"owasp": ["A02:2025"], "asvs": ["V14"], "pci": ["2.2", "6.4.1"], "soc2": ["CC7.1"], "iso": ["A.8.9"], "gdpr": ["Art.32"]},
    "A03": {"owasp": ["A03:2025"], "asvs": ["V10", "V14"], "pci": ["6.3.3"], "soc2": ["CC7.1"], "iso": ["A.8.8"], "gdpr": ["Art.32"]},
    "A04": {"owasp": ["A04:2025"], "asvs": ["V6", "V9"], "pci": ["4.2.1"], "soc2": ["CC6.7"], "iso": ["A.8.24"], "gdpr": ["Art.32"]},
    # check-level refinements (a category is too broad for these controls)
    "SECRETS": {"owasp": ["A04:2025"], "asvs": ["V6"], "pci": ["8", "3"], "soc2": ["CC6.1"], "iso": ["A.5.17"], "gdpr": ["Art.32"]},
    "SRI": {"owasp": ["A08:2025"], "asvs": ["V10"], "pci": ["6.4.3"], "soc2": ["CC8.1"], "iso": ["A.8.25"], "gdpr": ["Art.32"]},
    "A05": {"owasp": ["A05:2025"], "asvs": ["V5"], "pci": ["6.2.4"], "soc2": ["CC6.6", "CC7.1"], "iso": ["A.8.28", "A.8.26"], "gdpr": ["Art.32"]},
    "A06": {"owasp": ["A06:2025"], "asvs": ["V1", "V11"], "pci": ["6.2.4"], "soc2": ["CC8.1"], "iso": ["A.8.25", "A.8.27"], "gdpr": ["Art.25"]},
    "A07": {"owasp": ["A07:2025"], "asvs": ["V2", "V3"], "pci": ["8"], "soc2": ["CC6.1"], "iso": ["A.8.5"], "gdpr": ["Art.32"]},
    "A08": {"owasp": ["A08:2025"], "asvs": ["V10"], "pci": ["6.2.4"], "soc2": ["CC8.1"], "iso": ["A.8.25"], "gdpr": ["Art.32"]},
    "A09": {"owasp": ["A09:2025"], "asvs": ["V7"], "pci": ["10"], "soc2": ["CC7.2"], "iso": ["A.8.15", "A.8.16"], "gdpr": ["Art.32"]},
    "A10": {"owasp": ["A10:2025"], "asvs": ["V7"], "pci": ["6.2.4"], "soc2": ["CC7.1"], "iso": ["A.8.28"], "gdpr": ["Art.32"]},
    "API": {"asvs": ["V13"], "pci": ["6.2.4", "6.4.1"], "soc2": ["CC6.1", "CC6.6"], "iso": ["A.8.26"], "gdpr": ["Art.32"]},
    "LLM": {"asvs": ["V5"], "soc2": ["CC6.6", "CC7.1"], "iso": ["A.8.26", "A.8.28"], "gdpr": ["Art.25", "Art.32"]},
    "AWS-IAM": {"pci": ["7", "8"], "soc2": ["CC6.1", "CC6.3"], "iso": ["A.5.15", "A.5.18", "A.8.2"], "gdpr": ["Art.32"]},
    "AWS-NET": {"pci": ["1"], "soc2": ["CC6.6"], "iso": ["A.8.20", "A.8.22"], "gdpr": ["Art.32"]},
    "AWS-DATA": {"pci": ["3"], "soc2": ["CC6.1", "CC6.7"], "iso": ["A.8.24", "A.5.33"], "gdpr": ["Art.32"]},
    "AWS-LOG": {"pci": ["10"], "soc2": ["CC7.2"], "iso": ["A.8.15", "A.8.16"], "gdpr": ["Art.32"]},
}
FRAMEWORKS = {
    "soc2": ("SOC 2 (Trust Services Criteria)", {"CC6.1": "Logical access security", "CC6.3": "Access authorization and removal",
                                                "CC6.6": "Protection against threats from outside the system boundary",
                                                "CC6.7": "Protection of data in transmission", "CC7.1": "Detection of vulnerabilities and configuration changes",
                                                "CC7.2": "Monitoring for anomalies and security events", "CC8.1": "Change management"}),
    "iso": ("ISO/IEC 27001:2022 Annex A", {"A.5.15": "Access control", "A.5.17": "Authentication information", "A.5.18": "Access rights", "A.5.33": "Protection of records",
                                         "A.8.2": "Privileged access rights", "A.8.5": "Secure authentication", "A.8.8": "Management of technical vulnerabilities",
                                         "A.8.9": "Configuration management", "A.8.15": "Logging", "A.8.16": "Monitoring activities",
                                         "A.8.20": "Network security", "A.8.22": "Segregation of networks", "A.8.24": "Use of cryptography",
                                         "A.8.25": "Secure development life cycle", "A.8.26": "Application security requirements",
                                         "A.8.27": "Secure system architecture and engineering principles", "A.8.28": "Secure coding"}),
    "pci": ("PCI DSS v4.0", {"1": "Network security controls", "2.2": "System components are configured securely",
                             "3": "Protect stored account data", "4.2.1": "Strong cryptography for transmission over open networks",
                             "6.2.4": "Software engineering techniques prevent common attacks", "6.3.3": "Known vulnerabilities in components are patched",
                             "6.4.1": "Public-facing web applications are protected against attacks", "6.4.3": "Payment page scripts are managed",
                             "7": "Restrict access by business need to know", "8": "Identify users and authenticate access", "10": "Log and monitor all access"}),
    "gdpr": ("GDPR (technical measures)", {"Art.25": "Data protection by design and by default", "Art.32": "Security of processing"}),
    "asvs": ("OWASP ASVS 4.0", {"V1": "Architecture, design and threat modeling", "V2": "Authentication", "V3": "Session management",
                                "V4": "Access control", "V5": "Validation, sanitization and encoding", "V6": "Stored cryptography",
                                "V7": "Error handling and logging", "V9": "Communication", "V10": "Malicious code", "V11": "Business logic",
                                "V13": "API and web service", "V14": "Configuration"}),
    "owasp": ("OWASP Top 10:2025", {f"A{i:02d}:2025": n for i, n in enumerate(["Broken Access Control", "Security Misconfiguration",
                                     "Software Supply Chain Failures", "Cryptographic Failures", "Injection", "Insecure Design",
                                     "Authentication Failures", "Software or Data Integrity Failures", "Security Logging and Alerting Failures",
                                     "Mishandling of Exceptional Conditions"], 1)}),
}


def _aws_cat(check_id: str, service: str) -> str:
    if service == "iam":
        return "AWS-IAM"
    if check_id.startswith(("AWS-EC2-SG", "AWS-RDS-PUBLIC")):
        return "AWS-NET"
    if check_id.startswith("AWS-CT"):
        return "AWS-LOG"
    return "AWS-DATA" if service in ("s3", "rds", "kms", "ec2") else "AWS-NET"


def _category(f: Dict, kind: str) -> str:
    cid = f.get("check_id") or ""
    if "SECRET" in cid:
        return "SECRETS"
    if cid.startswith("A08-SRI"):
        return "SRI"
    if kind == "api":
        return "API"
    if kind == "llm":
        return "LLM"
    return (f.get("owasp") or "")[:3]


def gather(org_id: str) -> Dict:
    """Latest assessment per asset: tested categories, open findings per category."""
    tested, issues = set(), {}
    seen = set()
    for r in db.database().query("SELECT id, asset_id FROM scans WHERE org_id=? AND status='completed' ORDER BY created DESC", (org_id,)):
        key = r["asset_id"] or r["id"]
        if key in seen:
            continue
        seen.add(key)
        doc = db.get(r["id"], org_id) or {}
        kind = doc.get("kind") or "web"
        if kind == "web":
            ran = {m["id"] for m in doc.get("modules") or [] if m.get("status") == "completed"}
            tested |= ran | ({"SECRETS"} if "A04" in ran else set()) | ({"SRI"} if "A08" in ran else set())
        else:
            tested.add("API" if kind == "api" else "LLM")
        for f in doc.get("findings") or []:
            if f.get("status") in ("confirmed", "potential"):
                issues.setdefault(_category(f, kind), []).append({"title": f.get("title"), "severity": f.get("severity"),
                                                                    "status": f.get("status"), "scan": r["id"], "target": doc.get("target")})
    cseen = set()
    for r in store.q("SELECT asset_id, doc FROM cloud_assessments WHERE org_id=? AND status='completed' ORDER BY finished DESC", (org_id,)):
        if r["asset_id"] in cseen:
            continue
        cseen.add(r["asset_id"])
        doc = store.jload(r["doc"], {})
        tested |= {"AWS-IAM", "AWS-NET", "AWS-DATA", "AWS-LOG"}
        for f in doc.get("findings") or []:
            issues.setdefault(_aws_cat(f["check_id"], f.get("service", "")), []).append(
                {"title": f["title"], "severity": f["severity"], "status": "confirmed", "scan": "cloud", "target": f.get("resource")})
    fixed = store.q("SELECT COUNT(DISTINCT fingerprint) AS n FROM finding_verifications WHERE org_id=? AND result='fixed'", (org_id,), one=True)["n"]
    tickets = store.q("SELECT COUNT(*) AS n FROM finding_tickets WHERE org_id=?", (org_id,), one=True)["n"]
    return {"tested": tested, "issues": issues, "verified_fixes": fixed, "tickets": tickets}


def report(org_id: str, framework: str) -> Dict:
    if framework not in FRAMEWORKS:
        raise KeyError(framework)
    title, controls = FRAMEWORKS[framework]
    g = gather(org_id)
    out = []
    for cid, name in controls.items():
        cats = [c for c, m in MAP.items() if cid in m.get(framework, [])]
        found = [i for c in cats for i in g["issues"].get(c, [])]
        uniq = list({i["title"]: i for i in found}.values())   # the same issue on several assets counts once in examples
        covered = [c for c in cats if c in g["tested"]]
        status = "issues_found" if found else "tested_no_open_issues" if covered else "not_assessed"
        out.append({"control": cid, "name": name, "status": status, "categories": cats, "tested_categories": covered,
                    "open_issues": len(found), "distinct_issues": len(uniq), "examples": sorted(uniq, key=lambda x: ["critical", "high", "medium", "low", "info"].index(x["severity"] or "info"))[:5]})
    return {"framework": framework, "title": title, "generated": time.time(), "disclaimer": DISCLAIMER, "controls": out,
            "summary": {s: sum(1 for c in out if c["status"] == s) for s in ("issues_found", "tested_no_open_issues", "not_assessed")},
            "remediation_records": {"fixes_verified_on_live_target": g["verified_fixes"], "tickets_created": g["tickets"]},
            "frameworks": {k: v[0] for k, v in FRAMEWORKS.items()}}


def to_html(r: Dict, org_name: str) -> str:
    e = html.escape
    label = {"issues_found": "Issues found", "tested_no_open_issues": "Tested: no open issues", "not_assessed": "Not assessed by Cataphract"}
    def ex(c):
        return "<br>".join(e("[" + str(x["severity"]) + "] " + str(x["title"])) for x in c["examples"])
    rows = "".join(f"<tr><td><b>{e(c['control'])}</b><br><small>{e(c['name'])}</small></td><td>{e(label[c['status']])}</td>"
                   f"<td>{c['open_issues']}</td><td>{ex(c)}</td></tr>" for c in r["controls"])
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{e(r['title'])} evidence · {e(org_name)}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:32px;color:#13201c}}h1{{color:#0f3b33}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #cfd6cc;padding:8px;vertical-align:top;text-align:left}}small{{color:#56655e}}.note{{border:1px solid #b6c1b7;padding:10px;background:#f1f4ee}}</style></head>
<body><h1>{e(r['title'])}: technical evidence</h1><p>{e(org_name)} · generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(r['generated']))}</p>
<p class="note">{e(r['disclaimer'])}</p>
<p>Fixes verified on the live target: {r['remediation_records']['fixes_verified_on_live_target']} · tickets created: {r['remediation_records']['tickets_created']}</p>
<table><thead><tr><th>Control</th><th>Status</th><th>Open issues</th><th>Examples</th></tr></thead><tbody>{rows}</tbody></table></body></html>"""
