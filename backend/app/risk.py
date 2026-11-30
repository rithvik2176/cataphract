"""Risk assessment: CVSS v3.1 base score calculator, severity mapping, scan grade."""
from __future__ import annotations

import math
from typing import Dict, List, Optional

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> Optional[float]:
    """Compute a CVSS 3.0/3.1 base score from a vector string."""
    try:
        parts = dict(p.split(":", 1) for p in vector.strip().split("/") if ":" in p)
        if not parts.get("CVSS", "").startswith("3"):
            return None
        s = parts["S"]
        iss = 1 - (1 - _CIA[parts["C"]]) * (1 - _CIA[parts["I"]]) * (1 - _CIA[parts["A"]])
        impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _AV[parts["AV"]] * _AC[parts["AC"]] * _PR[s][parts["PR"]] * _UI[parts["UI"]]
        if impact <= 0:
            return 0.0
        if s == "U":
            return _roundup(min(impact + expl, 10))
        return _roundup(min(1.08 * (impact + expl), 10))
    except (KeyError, ValueError):
        return None


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


# Reusable vectors for common finding classes.
V = {
    "rce": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "sqli_potential": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "xss_reflected": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "xss_stored": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
    "traversal": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "secret_exposure": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "source_exposure": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "info_disclosure": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "cors_creds": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
    "clickjacking": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "open_redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "csrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "cleartext_creds": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "secret_critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
    "version_disclosure": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "confidentiality_h": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "compromised_cdn": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N",
    "availability_low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "no_https": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "tls_cert": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
    "weak_tls": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "cookie_flag": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "session_cookie": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "missing_header_low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "no_csp": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "stack_trace": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "debug_mode": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "debug_console": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "dir_listing": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "sri": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:N",  # 5.4
    "insecure_script": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N",
    "deserialization": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "no_rate_limit": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "brute_force": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "admin_exposed": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "header_injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "xxe": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
    "nosqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "jwt_weak_secret": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "email_spoofing": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "jwt_none": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "error_500": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "graphql_introspection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
}

SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 1.5, "info": 0}


def summarize(findings: List[Dict]) -> Dict:
    counts = {s: 0 for s in SEV_WEIGHT}
    by_status = {"confirmed": 0, "potential": 0, "not_assessable": 0, "informational": 0}
    by_cat: Dict[str, Dict[str, int]] = {}
    by_class: Dict[str, Dict[str, int]] = {}
    score = 0.0
    from .taxonomy import classify
    for f in findings:
        sev, st = f["severity"], f["status"]
        f["vuln_class"] = classify(f)  # framework-neutral class; OWASP stays a mapping on the finding
        if st in ("confirmed", "potential"):
            by_class.setdefault(f["vuln_class"], {s: 0 for s in SEV_WEIGHT})[sev] += 1
        by_status[st] = by_status.get(st, 0) + 1
        cat = by_cat.setdefault(f["owasp"], {s: 0 for s in SEV_WEIGHT})
        if st in ("confirmed", "potential"):
            counts[sev] += 1
            cat[sev] += 1
            score += SEV_WEIGHT[sev] * (1.0 if st == "confirmed" else 0.6)
    score = round(min(100.0, score), 1)
    if score < 3:
        grade = "A"
    elif score < 12:
        grade = "B"
    elif score < 30:
        grade = "C"
    elif score < 55:
        grade = "D"
    else:
        grade = "F"
    tiers = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    kev = 0
    for f in findings:
        i = f.get("intel") or {}
        if i.get("tier") in tiers:
            tiers[i["tier"]] += 1
        kev += bool(i.get("kev"))
    return {"severity_counts": counts, "status_counts": by_status, "by_category": by_cat, "by_class": by_class,
            "risk_score": score, "grade": grade, "total": len(findings),
            "priority": {"tiers": tiers, "kev_findings": kev}}
