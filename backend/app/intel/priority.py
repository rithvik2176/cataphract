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

v2 (SI-S4, design section 3.2 C9): when a finding has an assessment, the evidence weight above is replaced by what
the assessment established:
    base impact (as above, max 60)
    x  exploitability (proven 1.0, likely 0.9, possible 0.65, unknown 0.65, theoretical 0.25)
    x  exposure (public 1.0, authenticated 0.8, internal 0.55, unknown 0.85, test_only 0.1, unreachable 0.1)
    x  detection confidence / 100 (floor 0.5)
  + the threat and CWE terms above, unchanged
  + an attack-path term (path_term(), used by validation.chain_priority)
Guardrails: a KEV match is P1; runtime proof is never below P2; `unknown` never scores below `possible` (its weight is
raised from the design's 0.6 to 0.65 for exactly that reason). Without an assessment, scoring is exactly v1.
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


EXPLOIT_W = {"proven": 1.0, "likely": 0.9, "possible": 0.65, "unknown": 0.65, "theoretical": 0.25}
EXPOSURE_W = {"reachable_public": 1.0, "reachable_authenticated": 0.8, "reachable_internal": 0.55, "unknown": 0.85,
              "test_only": 0.1, "unreachable": 0.1}
P2_FLOOR = 55.0
PATH_RANK = {"critical": 12, "high": 8, "medium": 4, "low": 1}


def _assessed_weight(a: Dict, reasons: List[str]) -> float:
    ex = (a.get("exploitability") or {}).get("verdict") or "unknown"
    reach = (a.get("reachability") or {}).get("verdict") or "unknown"
    det = (a.get("confidence") or {}).get("detection")
    ew, xw = EXPLOIT_W.get(ex, 0.65), EXPOSURE_W.get(reach, 0.85)
    dw = max(0.5, (det if isinstance(det, (int, float)) else 50) / 100)
    rule = (a.get("exploitability") or {}).get("rule")
    reasons.append(f"Exploitability {ex} ×{ew:g}" + (f" ({rule})" if rule else ""))
    reasons.append(f"Exposure {reach.replace('_', ' ')} ×{xw:g}")
    reasons.append(f"Detection confidence {det if det is not None else 'n/a'} ×{dw:.2f}")
    return ew * xw * dw


def runtime_proven(a: Optional[Dict]) -> bool:
    if not a:
        return False
    ex = a.get("exploitability") or {}
    return ex.get("verdict") == "proven" or (ex.get("factors") or {}).get("runtime_proof") == "proven"


def path_term(severity: str, status: str) -> float:
    """Points for being a link in an attack path or chain: proven 1.0, hypothesis 0.5, times the path's severity rank."""
    return PATH_RANK.get(severity, 0) * (1.0 if status in ("confirmed", "proven") else 0.5)


def prioritize(f: Dict, kev: Dict[str, Dict], epss: Dict[str, Dict], reachable: Optional[bool] = None,
               assessment: Optional[Dict] = None) -> Dict:
    status = f.get("status", "potential")
    actionable = status in ("confirmed", "potential")
    cves = finding_cves(f)
    base = f.get("cvss_score")
    if base is None:
        base = SEV_BASE.get(f.get("severity", "info"), 0.0)
    reasons: List[str] = []
    score = float(base) * 6.0
    reasons.append(f"Base severity {f.get('severity', 'info')} (CVSS {base:g}) → {score:.0f}")
    if assessment:
        score *= _assessed_weight(assessment, reasons)
    else:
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
    if actionable and runtime_proven(assessment) and score < P2_FLOOR:
        score = P2_FLOOR
        reasons.append(f"Raised to {P2_FLOOR:g}: a runtime test proved it, so it is never below P2")

    score = round(max(0.0, min(100.0, score)), 1) if actionable else 0.0
    out = {"score": score, "tier": tier_of(score, bool(kev_hits), actionable), "reasons": reasons, "cves": cves,
           "kev": [{k2: k[k2] for k2 in ("cve", "name", "date_added", "due_date", "ransomware", "action")} for k in kev_hits],
           "epss": ({"cve": ep["cve"], "epss": ep["epss"], "percentile": ep["percentile"], "day": ep.get("day")} if ep else None)}
    if reachable is not None:
        out["reachable"] = reachable
    if assessment:
        out["model"] = "priority-v2"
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
