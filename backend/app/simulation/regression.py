"""Security regression testing by replaying confirmed probe recipes.

A "recipe" is the minimal description of a confirmation the simulation made earlier: the probe kind,
the URL, and the identities involved. Replaying a recipe on a later scan re-runs the exact
deterministic probe and reports whether the issue is still confirmed (a regression) or now refuted
(fixed). This makes confirmations reproducible and lets a scan assert that a previously-fixed flaw
has not come back.
"""
from __future__ import annotations

from typing import Dict, List, Optional
from urllib.parse import urlsplit

from . import probes
from .hypotheses import CROSS_IDENTITY, ROLE_RULE, UNAUTH_ACCESS, VERTICAL_ESC


def recipes_from(simulation_result: Dict) -> List[Dict]:
    """Extract replayable recipes from a simulation result's confirmed records."""
    out: List[Dict] = []
    for rec in simulation_result.get("confirmed", []):
        h = rec["hypothesis"]
        out.append({"kind": h["kind"], "route": h.get("route", ""), "title": h["title"],
                    "params": _params_of(rec)})
    return out


def _params_of(rec: Dict) -> Dict[str, str]:
    # Reconstruct identity roles from the recorded evidence labels.
    ev = rec["outcome"].get("evidence", [])
    p: Dict[str, str] = {}
    for e in ev:
        if e["label"] in ("owner", "authenticated", "non-admin", "not allowed"):
            p.setdefault("primary", e["identity"])
        if e["label"] == "attacker":
            p["attacker"] = e["identity"]
        if e["label"] in ("admin", "allowed"):
            p["admin"] = e["identity"]
        if e["url"]:
            p["url"] = e["url"]
    return p


async def replay(ctx, recipes: List[Dict], identities: List, cfg_headers: Optional[Dict] = None) -> Dict:
    """Re-run each recipe. Returns {regressions, fixed, inconclusive, results}."""
    cfg_headers = cfg_headers if cfg_headers is not None else (ctx.session_headers() if hasattr(ctx, "session_headers") else dict(getattr(ctx.cfg, "custom_headers", {}) or {}))
    by_name = {getattr(i, "name", None): i for i in identities}
    results: List[Dict] = []
    for r in recipes:
        url = r["params"].get("url")
        if not url:
            continue
        outcome = await _run_recipe(ctx, r, by_name, cfg_headers)
        if outcome is None:
            continue
        state = "regression" if outcome.confirmed else ("inconclusive" if outcome.result == probes.INCONCLUSIVE
                                                         else "fixed")
        results.append({"title": r["title"], "route": r["route"], "kind": r["kind"],
                        "state": state, "detail": outcome.detail})
    return {
        "regressions": sum(1 for x in results if x["state"] == "regression"),
        "fixed": sum(1 for x in results if x["state"] == "fixed"),
        "inconclusive": sum(1 for x in results if x["state"] == "inconclusive"),
        "results": results,
    }


async def _run_recipe(ctx, r: Dict, by_name: Dict, cfg_headers: Dict):
    p = r["params"]
    url = p["url"]
    if r["kind"] == UNAUTH_ACCESS:
        idents = [i for i in by_name.values() if i is not None and getattr(i, "headers", None)]
        return await probes.probe_unauth_access(ctx, url, idents, cfg_headers) if idents else None
    if r["kind"] == CROSS_IDENTITY:
        owner, attacker = by_name.get(p.get("primary")), by_name.get(p.get("attacker"))
        return await probes.probe_cross_identity(ctx, url, owner, attacker, cfg_headers) if owner and attacker else None
    if r["kind"] == ROLE_RULE:
        high, name = by_name.get(p.get("admin")), p.get("primary")
        low = by_name.get(name)
        if high is None or (low is None and name != "anonymous"):
            return None
        from . import roles
        from .model import template_of
        rule = roles.rule_for(getattr(ctx.cfg, "role_rules", None) or [], template_of(urlsplit(url).path or "/"))
        if rule is None or roles.allows(rule, low.role if low else roles.ANONYMOUS):
            return None                      # the rule was changed or dropped: this is no longer an issue to re-test
        return await probes.probe_role_rule(ctx, url, high, low, cfg_headers)
    if r["kind"] == VERTICAL_ESC:
        low = by_name.get(p.get("primary"))
        admin = by_name.get(p.get("admin")) if p.get("admin") else None
        return await probes.probe_vertical_escalation(ctx, url, low, admin, cfg_headers) if low else None
    return None
