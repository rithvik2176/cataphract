"""Finding reads shared by the console and /api/v1: plan gating, tenancy-scoped lookups, ID resolution.

Plan gating is applied on read, so a plan change takes effect immediately and the stored data stays complete:
  * code findings need web.sast; IaC findings also need web.iac_scan; step-by-step traces need web.sast_deep;
  * dependency findings need web.dependency_scan;
  * web findings are visible on every plan that can run the scan that produced them.
"""
from __future__ import annotations

import base64
import json
from typing import Dict, List, Optional, Tuple

from fastapi import HTTPException

from .. import entitlements, store
from ..findings_index import SEV_RANK


# ------------------------------------------------------------------ code findings (repository blob)
def gate_code_findings(org_id: str, intel: dict) -> None:
    """Withhold what the plan does not include. The analysis itself runs the same for everyone."""
    cf = intel.get("code_findings")
    if not cf:
        return
    if not entitlements.has(org_id, "web.sast"):
        intel["code_findings"] = {"findings": [], "summary": {}, "not_in_plan": True}
        return
    if not entitlements.has(org_id, "web.iac_scan"):
        cf["findings"] = [f for f in cf["findings"] if f.get("engine") != "iac"]
    if not entitlements.has(org_id, "web.sast_deep"):
        for f in cf["findings"]:
            _strip_trace(f)
        cf["deep_not_in_plan"] = True
    from ..codeintel.code_findings import summarize
    cf["summary"] = summarize(cf["findings"])


def _strip_trace(f: Dict) -> None:
    if f.get("trace"):
        f["trace_steps"] = len(f["trace"])
        f["trace"] = []  # the sink and source are shown; the step-by-step path is a Professional feature


def code_rules(org_id: str) -> list:
    row = store.q("SELECT settings FROM orgs WHERE id=?", (org_id,), one=True)
    return list((store.jload(row["settings"], {}) if row else {}).get("code_rules") or [])


def gate_list(org_id: str, findings: List[Dict]) -> Tuple[List[Dict], Dict]:
    """Gate a list of code findings (an analysis result). Returns (visible, notes)."""
    notes: Dict = {}
    if not entitlements.has(org_id, "web.sast"):
        return [], {"not_in_plan": True}
    out = findings
    if not entitlements.has(org_id, "web.iac_scan"):
        out = [f for f in out if f.get("engine") != "iac"]
        notes["iac_not_in_plan"] = True
    if not entitlements.has(org_id, "web.sast_deep"):
        out = [dict(f) for f in out]
        for f in out:
            _strip_trace(f)
        notes["deep_not_in_plan"] = True
    return out, notes


# ------------------------------------------------------------------ the finding index
def _hidden(org_id: str) -> Tuple[List[str], bool, bool]:
    """(sources hidden, iac hidden, traces hidden) for this org's plan."""
    hidden = []
    if not entitlements.has(org_id, "web.sast"):
        hidden.append("code")
    if not entitlements.has(org_id, "web.dependency_scan"):
        hidden.append("dep")
    return hidden, not entitlements.has(org_id, "web.iac_scan"), not entitlements.has(org_id, "web.sast_deep")


def _cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(json.dumps({"o": offset}).encode()).decode().rstrip("=")


def _offset(cursor: Optional[str]) -> int:
    if not cursor:
        return 0
    try:
        return max(0, int(json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))["o"]))
    except (ValueError, KeyError, TypeError):
        raise HTTPException(400, "Invalid cursor")


EXPLOITABILITY = ("proven", "likely", "possible", "theoretical", "unknown")
# priority: the v2 score (SI-S4) where a finding has one; unscored findings follow, most severe first.
SORTS = {"severity": "sev_rank, last_seen DESC, id",
         "priority": "COALESCE(priority_score, -1) DESC, sev_rank, last_seen DESC, id"}


def public(row: Dict, full: bool = False, strip_trace: bool = False, assessed: bool = False) -> Dict:
    out = {"id": row["id"], "source": row["source"], "project": row["repo_id"], "asset": row["asset"], "check_id": row["check_id"],
           "engine": row["engine"], "title": row["title"], "severity": row["severity"], "confidence": row["confidence"],
           "status": row["status"], "tier": row["tier"], "location": store.jload(row["location"], {}),
           "first_seen": row["first_seen"], "last_seen": row["last_seen"], "fixed_at": row["fixed_at"]}
    if assessed:
        out["exploitability"] = row.get("exploitability")
    out["priority_score"] = row.get("priority_score")
    if full:
        d = store.jload(row["detail"], {}) or {}
        if strip_trace:
            _strip_trace(d)
        out["detail"] = d
        out["tier_reasons"] = store.jload(row["tier_reasons"], None)
        out["last_ref"], out["last_origin"] = row["last_ref"], row["last_origin"]
    return out


def list_findings(org_id: str, project: Optional[str] = None, status: str = "open", min_severity: Optional[str] = None,
                  source: Optional[str] = None, limit: int = 50, cursor: Optional[str] = None,
                  exploitability: Optional[str] = None, sort: str = "severity") -> Dict:
    hidden, no_iac, _ = _hidden(org_id)
    assessed = entitlements.has(org_id, "intel.reachability")
    where, args = ["org_id=?"], [org_id]
    if exploitability:
        wanted = [v.strip() for v in exploitability.split(",") if v.strip()]
        if not wanted or any(v not in EXPLOITABILITY for v in wanted):
            raise HTTPException(400, "exploitability must be a comma-separated list of " + ", ".join(EXPLOITABILITY))
        if not assessed:
            raise HTTPException(402, "Filtering by exploitability needs assessments, which are not included in your plan. "
                                     "See Settings → Plan & usage.")
        where.append(f"exploitability IN ({','.join('?' * len(wanted))})")
        args += wanted
    if project:
        where.append("repo_id=?")
        args.append(project[:40])
    if status != "all":
        if status not in ("open", "fixed"):
            raise HTTPException(400, "status must be open, fixed or all")
        where.append("status=?")
        args.append(status)
    if min_severity:
        if min_severity not in SEV_RANK:
            raise HTTPException(400, "severity must be critical, high, medium, low or info")
        where.append("sev_rank<=?")
        args.append(SEV_RANK[min_severity])
    if source:
        if source not in ("code", "dep", "web"):
            raise HTTPException(400, "source must be code, dep or web")
        where.append("source=?")
        args.append(source)
    for s in hidden:
        where.append("source<>?")
        args.append(s)
    if no_iac:
        where.append("NOT (source='code' AND COALESCE(engine,'')='iac')")
    limit = max(1, min(int(limit), 200))
    off = _offset(cursor)
    if sort not in SORTS:
        raise HTTPException(400, "sort must be " + " or ".join(SORTS))
    rows = store.q(f"SELECT * FROM findings WHERE {' AND '.join(where)} ORDER BY {SORTS[sort]} LIMIT ? OFFSET ?",
                   (*args, limit + 1, off))
    more = len(rows) > limit
    return {"findings": [public(r, assessed=assessed) for r in rows[:limit]], "next_cursor": _cursor(off + limit) if more else None,
            "hidden_by_plan": hidden + (["iac"] if no_iac else [])}


def open_code_details(org_id: str, repo_id: str, limit: int = 5000) -> List[Dict]:
    """Every open code finding of a project as the engine reported it (plan-gated), for reports."""
    rows = store.q("SELECT id, detail FROM findings WHERE org_id=? AND repo_id=? AND source='code' AND status='open' "
                   "ORDER BY sev_rank, last_seen DESC LIMIT ?", (org_id, repo_id, limit))
    details = []
    for r in rows:
        d = store.jload(r["detail"], {}) or {}
        d["id"] = r["id"]
        details.append(d)
    return gate_list(org_id, details)[0]


def resolve(org_id: str, ident: str) -> Dict:
    """A finding by ID or unique ID prefix (at least 6 characters after `fnd_`), within this organization only."""
    ident = (ident or "").strip()[:40]
    if not ident.startswith("fnd_"):
        ident = "fnd_" + ident
    if len(ident) < 10 or not all(c in "0123456789abcdef" for c in ident[4:]):
        raise HTTPException(404, "Finding not found")
    rows = store.q("SELECT * FROM findings WHERE org_id=? AND id LIKE ? ORDER BY id LIMIT 3", (org_id, ident + "%"))
    exact = [r for r in rows if r["id"] == ident]
    if exact:
        rows = exact
    if not rows:
        raise HTTPException(404, "Finding not found")
    if len(rows) > 1:
        raise HTTPException(409, f"'{ident}' matches several findings; use more characters")
    return rows[0]


def get(org_id: str, ident: str) -> Dict:
    row = resolve(org_id, ident)
    hidden, no_iac, no_trace = _hidden(org_id)
    if row["source"] in hidden or (no_iac and row["source"] == "code" and row["engine"] == "iac"):
        raise HTTPException(402, "This finding's source is not included in your plan. See Settings → Plan & usage.")
    out = public(row, full=True, strip_trace=no_trace and row["source"] == "code", assessed=entitlements.has(org_id, "intel.reachability"))
    if "exploitability" in out:
        from . import assessment_service
        out["assessment"] = assessment_service.summary_for(org_id, row["id"])
    if row["repo_id"]:
        r = store.q("SELECT full_name FROM repositories WHERE id=? AND org_id=?", (row["repo_id"], org_id), one=True)
        out["project_name"] = r["full_name"] if r else None
    return out
