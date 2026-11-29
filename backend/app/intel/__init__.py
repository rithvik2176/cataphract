"""Vulnerability intelligence: threat feeds (KEV, EPSS, OSV), risk-based prioritization,
dependency scanning of connected repositories, and alerts when a CVE that affects an
organization starts being exploited in the wild."""
from __future__ import annotations

import logging
from typing import Dict, List

from . import feeds
from .priority import finding_cves, prioritize, tier_counts

log = logging.getLogger("cataphract.intel")


def _epss_cached(cves: List[str]) -> Dict[str, Dict]:
    return {c: r for c, r in feeds._epss_cached(list(dict.fromkeys(cves))).items() if r.get("epss") is not None}


def score_findings(findings: List[Dict], kev: Dict, epss: Dict) -> Dict:
    for f in findings:
        prev = f.get("intel") or {}
        f["intel"] = prioritize(f, kev, epss, prev.get("reachable"))
    return tier_counts(findings)


async def enrich_findings(findings: List[Dict], fetch: bool = True) -> Dict:
    """Attach `intel` (score, tier, reasons, KEV, EPSS) to finding dicts in place."""
    cves = [c for f in findings for c in finding_cves(f)]
    kev = feeds.kev_lookup(cves)
    try:
        epss = await feeds.epss_lookup(cves, fetch=fetch)
    except Exception:  # never fail a scan over threat intel
        log.exception("EPSS lookup failed")
        epss = _epss_cached(cves)
    return score_findings(findings, kev, epss)


def rescore(findings: List[Dict]) -> Dict:
    """Re-prioritize stored findings against the current cached feeds (no network), so a CVE
    added to KEV after the scan raises the priority of findings that are already stored."""
    cves = [c for f in findings for c in finding_cves(f)]
    return score_findings(findings, feeds.kev_lookup(cves), _epss_cached(cves))


async def enrich_scan(scan) -> None:
    """Called when a scan completes: score every finding and record CVE exposures."""
    dicts = [f.to_dict() for f in scan.findings]
    await enrich_findings(dicts)
    for obj, d in zip(scan.findings, dicts):
        obj.intel = d["intel"]
    items = [{"cve": c, "title": d["title"], "ref": scan.id, "severity": d["severity"]}
             for d in dicts if d["status"] in ("confirmed", "potential") for c in d["intel"]["cves"]]
    feeds.record_exposures(scan.org_id, "target", scan.target, items)


def init():
    from .. import db
    from . import sca
    feeds.init()
    db.database().script(sca.SCHEMA)
