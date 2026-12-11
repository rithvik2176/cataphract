"""Finding lifecycle diff between consecutive monitor runs.

States per fingerprint: open | fixed | accepted.
Transitions per run:
  new        not seen before                         -> open
  regressed  previously fixed, observed again        -> open (reopened += 1)
  persisting open and observed again                 -> open
  fixed      open, not observed, AND the scan completed and the module (or tool: Nuclei, browser) that reports it ran
  unverified open, not observed, but coverage was incomplete -> stays open (never silently "fixed")
  accepted   risk accepted and observed again        -> stays accepted (no alert) until it expires
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Set

from ..coverage import tool_of

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
ACTIONABLE = ("confirmed", "potential")


def _brief(f: Dict) -> Dict:
    return {k: f.get(k) for k in ("fingerprint", "check_id", "owasp", "title", "severity", "status", "url", "parameter",
                                  "cvss_score", "id")}


def compute(prev: Dict[str, Dict], findings: Iterable[Dict], scan_complete: bool, ran_modules: Set[str],
            now: float, scan_id: str, ran_tools: Set[str] = frozenset()) -> Dict:
    out: Dict[str, List] = {k: [] for k in ("new", "regressed", "persisting", "fixed", "unverified", "accepted",
                                            "acceptance_expired", "severity_changed")}
    updates: Dict[str, Dict] = {}
    seen = set()
    for f in findings:
        if f.get("status") not in ACTIONABLE or not f.get("fingerprint"):
            continue
        fp = f["fingerprint"]
        if fp in seen:
            continue
        seen.add(fp)
        st = prev.get(fp)
        row = {"fingerprint": fp, "check_id": f.get("check_id"), "owasp": f.get("owasp"), "title": f.get("title"),
               "severity": f.get("severity"), "url": f.get("url"), "parameter": f.get("parameter"),
               "last_seen": now, "last_scan_id": scan_id, "finding_id": f.get("id")}
        b = _brief(f)
        if st is None:
            out["new"].append(b)
            updates[fp] = {**row, "status": "open", "first_seen": now, "fixed_at": None, "reopened": 0}
            continue
        base = {**row, "first_seen": st["first_seen"], "reopened": st.get("reopened") or 0, "fixed_at": st.get("fixed_at"),
                "accepted_by": st.get("accepted_by"), "accepted_reason": st.get("accepted_reason"), "accepted_until": st.get("accepted_until")}
        if st["status"] == "accepted":
            if st.get("accepted_until") and st["accepted_until"] < now:
                out["acceptance_expired"].append(b)
                updates[fp] = {**base, "status": "open", "accepted_by": None, "accepted_reason": None, "accepted_until": None}
            else:
                out["accepted"].append(b)
                updates[fp] = {**base, "status": "accepted"}
            continue
        if st["status"] == "fixed":
            out["regressed"].append({**b, "fixed_at": st.get("fixed_at")})
            updates[fp] = {**base, "status": "open", "reopened": base["reopened"] + 1, "fixed_at": None}
            continue
        if st.get("severity") and st["severity"] != f.get("severity"):
            out["severity_changed"].append({**b, "from": st["severity"]})
        out["persisting"].append(b)
        updates[fp] = {**base, "status": "open"}
    for fp, st in prev.items():
        if fp in seen or st["status"] == "fixed":
            continue
        b = {k: st.get(k) for k in ("fingerprint", "check_id", "owasp", "title", "severity", "url", "parameter")}
        tool = tool_of(st.get("check_id"))
        if scan_complete and (tool in ran_tools if tool else st.get("owasp") in ran_modules):
            out["fixed"].append({**b, "first_seen": st["first_seen"], "time_to_fix_s": now - st["first_seen"]})
            updates[fp] = {**st, "status": "fixed", "fixed_at": now, "accepted_by": None, "accepted_reason": None, "accepted_until": None}
        elif st["status"] == "open":
            out["unverified"].append(b)
    counts = {k: len(v) for k, v in out.items()}
    return {"diff": out, "counts": counts, "updates": list(updates.values())}


def alertable(diff: Dict, min_severity: str, events: List[str]) -> Dict[str, List[Dict]]:
    """Subset of the diff a channel should be told about."""
    floor = SEV_RANK.get(min_severity, 3)
    sel = {}
    for ev in ("new", "regressed", "acceptance_expired"):
        if ev in events or (ev == "acceptance_expired" and "regressed" in events):
            items = [f for f in diff.get(ev, []) if SEV_RANK.get(f.get("severity") or "info", 0) >= floor]
            if items:
                sel[ev] = items
    if "fixed" in events:
        items = [f for f in diff.get("fixed", []) if SEV_RANK.get(f.get("severity") or "info", 0) >= floor]
        if items:
            sel["fixed"] = items
    return sel
