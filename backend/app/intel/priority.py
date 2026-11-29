"""Risk-based prioritization: combines what the scanner proved with what attackers are doing.

score (0-100) =
    base severity (CVSS, x6, max 60)
    x  evidence weight (confirmed 1.0, potential 0.7, not assessable 0.25) x confidence
  + 30  CVE is in CISA KEV (exploited in the wild), +5 more if used in ransomware campaigns
  + 25 x EPSS probability (likelihood of exploitation in the next 30 days)
  + 10  the scanner itself proved exploitability (confirmed, certain, medium or above)
  +  4  weakness is in the CWE Top 25 most dangerous list
  x 0.75 dependency not referenced by any import in the code (heuristic; never lowers a KEV item below P1)

Tiers: P1 (fix now) >= 70 or any KEV match on a real finding, P2 >= 55, P3 >= 30, P4 otherwise.
Every point added is explained in `reasons`, so the order is auditable rather than a black box.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from .feeds import cves_in

# 2024 CWE Top 25 Most Dangerous Software Weaknesses (MITRE).
CWE_TOP25 = {"CWE-79", "CWE-787", "CWE-89", "CWE-352", "CWE-22", "CWE-125", "CWE-78", "CWE-416", "CWE-862", "CWE-434",
             "CWE-94", "CWE-20", "CWE-77", "CWE-287", "CWE-269", "CWE-502", "CWE-200", "CWE-863", "CWE-918", "CWE-119",
             "CWE-476", "CWE-798", "CWE-190", "CWE-400", "CWE-306"}
SEV_BASE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
STATUS_W = {"confirmed": 1.0, "potential": 0.7, "not_assessable": 0.25, "informational": 0.0}
CONF_W = {"certain": 1.0, "firm": 0.95, "tentative": 0.8}
TIERS = ("P1", "P2", "P3", "P4")


def finding_cves(f: Dict) -> List[str]:
    ev = f.get("evidence") or {}
    return cves_in(ev.get("cves"), f.get("references"), f.get("title"), f.get("description"))[:50]


def tier_of(score: float, kev: bool, actionable: bool) -> Optional[str]:
    if not actionable:
        return None
    if kev or score >= 70:
        return "P1"
    if score >= 55:
        return "P2"
    if score >= 30:
        return "P3"
    return "P4"


def prioritize(f: Dict, kev: Dict[str, Dict], epss: Dict[str, Dict], reachable: Optional[bool] = None) -> Dict:
    status = f.get("status", "potential")
    actionable = status in ("confirmed", "potential")
    cves = finding_cves(f)
    base = f.get("cvss_score")
    if base is None:
        base = SEV_BASE.get(f.get("severity", "info"), 0.0)
    reasons: List[str] = []
    score = float(base) * 6.0
    reasons.append(f"Base severity {f.get('severity', 'info')} (CVSS {base:g}) → {score:.0f}")
    w = STATUS_W.get(status, 0.5) * CONF_W.get(f.get("confidence", "firm"), 0.9)
    if w < 1:
        score *= w
        reasons.append(f"Evidence weight ×{w:.2f} ({status}, {f.get('confidence', 'firm')} confidence)")

    kev_hits = [kev[c] for c in cves if c in kev]
    if kev_hits and actionable:
        score += 30
        k = kev_hits[0]
        reasons.append(f"+30 {k['cve']} is in CISA KEV: exploited in the wild (added {k['date_added']}, federal due date {k['due_date']})")
        if any(k["ransomware"] for k in kev_hits):
            score += 5
            reasons.append("+5 known use in ransomware campaigns")
    ep = max((epss[c] for c in cves if c in epss), key=lambda r: r["epss"], default=None)
    if ep and actionable:
        add = 25 * ep["epss"]
        score += add
        reasons.append(f"+{add:.1f} EPSS" if add < 1 else f"+{add:.0f} EPSS")
        reasons[-1] += (f" {ep['epss']:.1%} probability of exploitation in 30 days ({ep['cve']}, "
                       f"percentile {ep['percentile']:.0%})")
    if status == "confirmed" and f.get("confidence") == "certain" and SEV_BASE.get(f.get("severity"), 0) >= 5:
        score += 10
        reasons.append("+10 exploitability proven by Cataphract's own verified test")
    if f.get("cwe") in CWE_TOP25 and actionable:
        score += 4
        reasons.append(f"+4 {f['cwe']} is in the CWE Top 25 most dangerous weaknesses")
    if reachable is False and actionable:
        score *= 0.75
        reasons.append("×0.75 no import of this package was found in the code (heuristic, verify before deprioritizing)")
    elif reachable is True:
        reasons.append("Package is imported by the code")

    score = round(max(0.0, min(100.0, score)), 1) if actionable else 0.0
    out = {"score": score, "tier": tier_of(score, bool(kev_hits), actionable), "reasons": reasons, "cves": cves,
           "kev": [{k2: k[k2] for k2 in ("cve", "name", "date_added", "due_date", "ransomware", "action")} for k in kev_hits],
           "epss": ({"cve": ep["cve"], "epss": ep["epss"], "percentile": ep["percentile"], "day": ep.get("day")} if ep else None)}
    if reachable is not None:
        out["reachable"] = reachable
    return out


def tier_counts(findings: List[Dict]) -> Dict:
    counts = {t: 0 for t in TIERS}
    kev = 0
    for f in findings:
        i = f.get("intel") or {}
        if i.get("tier") in counts:
            counts[i["tier"]] += 1
        if i.get("kev"):
            kev += 1
    return {"tiers": counts, "kev_findings": kev}
