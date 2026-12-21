"""Repository findings that steer the attack simulation (the code agent, agents.CodeAgent).

A web asset linked to a repository (PUT /api/v1/assets/{id}/repositories; never by name) lends the simulation that
repository's open access-control findings: a route without the authentication its siblings use, an object loaded by a
client-supplied id without an ownership check, authorization decided from client input. Each is matched to a crawled
route template and makes the matching live test run earlier, with the file and line in its rationale. A route the code
flags as unauthenticated is tested for unauthenticated access even when it does not look administrative. Nothing is
confirmed from code: only a live probe confirms.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

MAX_HINTS = 200

# Rule -> what the live test checks. Rules not listed fall back on their vclass.
KIND_OF_RULE = {
    "route-missing-auth": "missing_auth",
    "auth-skip-by-path-substring": "missing_auth",
    "object-without-ownership-check": "ownership",
    "admin-route-without-role-check": "role",
    "role-check-skipped-without-session": "missing_auth",
    "authz-client-supplied-role": "role",
    "authz-client-storage": "role",
}
KIND_OF_VCLASS = {"bola": "ownership", "idor": "ownership", "authz": "role"}

_CODE_ROUTE = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|ROUTE|ALL)\s+(/[^\s→]*)", re.I)
_PARAM_SEG = re.compile(r"<[^>]+>|\{[^}]+\}|:\w+\??|\[[^\]]+\]|\*")


def _route_of(d: Dict) -> Optional[Dict]:
    r = d.get("route") or {}
    if isinstance(r, dict) and r.get("path"):
        return {"method": (r.get("method") or "").upper() or None, "path": r["path"]}
    if isinstance(r, str) and r.startswith("/"):
        return {"method": None, "path": r}
    m = _CODE_ROUTE.match(d.get("code") or "")
    if m:
        method = m.group(1).upper()
        return {"method": None if method in ("ROUTE", "ALL") else method, "path": m.group(2)}
    return None


def normalize(d: Dict, finding_id: str = "", repo_id: str = "") -> Optional[Dict]:
    """A code finding as a hint, or None when it is not an access-control finding with a route."""
    rule = str(d.get("rule") or "")
    kind = KIND_OF_RULE.get(rule) or KIND_OF_VCLASS.get(str(d.get("vclass") or "").lower())
    if not kind:
        cid = str(d.get("check_id") or "").upper()      # older callers pass only a check id
        kind = "missing_auth" if "MISSING-AUTH" in cid or "UNAUTH" in cid else "ownership" if "BOLA" in cid or "OWNERSHIP" in cid else None
    route = _route_of(d)
    if not kind or not route:
        return None
    return {"id": finding_id or d.get("id") or "", "repo_id": repo_id, "rule": rule or d.get("check_id") or "", "kind": kind,
            "method": route["method"], "path": route["path"], "file": d.get("file"), "line": d.get("line"),
            "title": d.get("title") or ""}


def _segs(path: str) -> List[str]:
    return [s for s in (path or "/").split("?")[0].strip("/").split("/") if s != ""]


def matches(code_path: str, template: str) -> bool:
    """Does a route declared in code serve a crawled route template (/orders/{id})? A parameter segment in code matches
    any segment; a crawled {id} matches only a parameter. A router mounted under a prefix (/api) is allowed when the
    declared route has at least two segments, so a bare /{id} never matches everything."""
    code, live = _segs(code_path), _segs(template)
    if not code:
        return not live
    if len(live) < len(code) or (len(live) > len(code) and len(code) < 2):
        return False
    tail = live[len(live) - len(code):]
    for c, w in zip(code, tail):
        if _PARAM_SEG.fullmatch(c):
            continue
        if w == "{id}" or c.lower() != w.lower():
            return False
    return True


def load(org_id: Optional[str], asset_id: Optional[str]) -> Dict:
    """{repositories, hints} for the asset's linked repositories. Empty without an explicit link."""
    if not (org_id and asset_id):
        return {"repositories": [], "hints": []}
    from .. import store
    from ..services.graph_service import asset_repositories
    repos = asset_repositories(org_id, asset_id)
    hints: List[Dict] = []
    if repos:
        marks = ",".join("?" * len(repos))
        for r in store.q(f"SELECT id, repo_id, detail FROM findings WHERE org_id=? AND source='code' AND status='open' "
                         f"AND repo_id IN ({marks}) ORDER BY sev_rank DESC, id LIMIT 2000", (org_id, *repos)):
            h = normalize(store.jload(r["detail"], {}) or {}, r["id"], r["repo_id"])
            if h:
                hints.append(h)
                if len(hints) >= MAX_HINTS:
                    break
    return {"repositories": repos, "hints": hints}
