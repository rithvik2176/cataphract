"""API schema drift: what changed in an API asset's specification since its previous completed scan.

Compares operation sets (METHOD path) and their declared authentication. Reported:
  * API9-DRIFT-AUTH-REMOVED  an operation that used to declare authentication no longer does      (potential, medium)
  * API9-DRIFT-ADDED-PUBLIC  a newly added operation declares no authentication                     (potential, low)
  * API9-REMOVED-STILL-LIVE  an operation removed from the spec still answers 2xx (GETs only)       (confirmed, medium)
  * API9-DRIFT               informational summary of added / removed operations
Nothing is reported on an asset's first scan: there is no baseline.
"""
from __future__ import annotations

import json
from typing import Dict, List, Optional

from ..models import CONFIRMED, INFORMATIONAL, POTENTIAL

REF = "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"


def previous_operations(org_id: str, asset_id: Optional[str], scan_id: str) -> Optional[Dict]:
    if not asset_id:
        return None
    from .. import db
    rows = db.database().query("SELECT id, doc FROM scans WHERE org_id=? AND asset_id=? AND status='completed' AND id<>? "
                               "ORDER BY created DESC LIMIT 5", (org_id, asset_id, scan_id))
    for r in rows:
        doc = json.loads(r["doc"])
        ops = (doc.get("site") or {}).get("operations")
        if doc.get("kind") == "api" and ops is not None:
            return {"scan_id": r["id"], "ops": {f"{o['method']} {o['path']}": o for o in ops}}
    return None


def diff(prev: Dict[str, Dict], cur: Dict[str, Dict]) -> Dict[str, List]:
    added = sorted(set(cur) - set(prev))
    removed = sorted(set(prev) - set(cur))
    auth_removed = sorted(k for k in set(prev) & set(cur) if prev[k].get("auth") and not cur[k].get("auth"))
    return {"added": added, "removed": removed, "auth_removed": auth_removed,
            "added_public": [k for k in added if not cur[k].get("auth")]}


async def run(scan, ctx, tester, spec) -> Optional[Dict]:
    base = previous_operations(scan.org_id, scan.meta.get("asset_id"), scan.id)
    if base is None:
        return None
    cur = {o.key(): o.to_dict() for o in spec.operations}
    d = diff(base["ops"], cur)
    d["baseline_scan"] = base["scan_id"]
    url0 = tester.base + spec.base_path
    if d["added"] or d["removed"]:
        ctx.add(check_id="API9-DRIFT", owasp="API9", url=url0, status=INFORMATIONAL, severity="info", confidence="certain", dedupe="site",
                title=f"API specification changed: {len(d['added'])} added, {len(d['removed'])} removed",
                description="Compared with the previous scan of this API asset. Added: " + (", ".join(d["added"][:20]) or "none")
                            + ". Removed: " + (", ".join(d["removed"][:20]) or "none") + ".",
                remediation="Review new operations for authentication and authorization; retire removed ones on the server too.",
                references=[REF], evidence={"baseline_scan": base["scan_id"], **{k: d[k] for k in ("added", "removed")}})
    for k in d["auth_removed"]:
        ctx.add(check_id="API9-DRIFT-AUTH-REMOVED", owasp="API9", url=url0 + k.split(" ", 1)[1], parameter=k, status=POTENTIAL,
                confidence="firm", severity="medium", title=f"{k} no longer declares authentication",
                description=f"In the previous scan's specification {k} required authentication; the current one declares none. "
                            "Confirm this is intentional: the API1/API2 results of this scan show whether it is actually enforced.",
                remediation="Restore the security requirement in the specification and in the implementation if the change was unintended.",
                cwe="CWE-306", references=[REF], evidence={"baseline_scan": base["scan_id"], "before": base["ops"][k], "after": cur[k]})
    for k in d["added_public"]:
        ctx.add(check_id="API9-DRIFT-ADDED-PUBLIC", owasp="API9", url=url0 + k.split(" ", 1)[1], parameter=k, status=POTENTIAL,
                confidence="tentative", severity="low", title=f"New operation without authentication: {k}",
                description=f"{k} appeared since the previous scan and declares no security requirement.",
                remediation="Confirm the operation is meant to be public.", references=[REF], evidence={"operation": cur[k]})
    for k in d["removed"]:
        method, path = k.split(" ", 1)
        if method != "GET" or "{" in path:
            continue  # only parameterless GETs are probed: no guessing of IDs, no state-changing calls
        r = await ctx.get(url0 + path, follow_redirects=False, max_body=50_000)
        if r is not None and 200 <= r.status < 300 and len(r.body or b"") > 2 and not tester.soft404_like(r):
            ctx.add(check_id="API9-REMOVED-STILL-LIVE", owasp="API9", url=r.url, parameter=k, status=CONFIRMED, confidence="firm",
                    severity="medium", title=f"Operation removed from the specification is still served: {k}",
                    description=f"{k} was in the previous scan's specification, is absent from the current one, and still answers "
                                f"HTTP {r.status}. Undocumented endpoints drop out of testing and monitoring.",
                    remediation="Remove the route from the deployed API, or document and test it.", cwe="CWE-1059", references=[REF],
                    evidence=r.evidence())
    scan.extra["api_drift"] = d
    return d
