"""Rank confirmed simulation outcomes into prioritised attack paths.

A path runs from an entry point (an anonymous internet user) through confirmed authorization failures
to a goal (another user's data, an administrative function). Paths are scored by
impact x evidence x exposure so the console and reports can lead with the attack that matters most.
Only confirmed steps contribute to a path's score; hypotheses are reported separately and never
inflate a path.
"""
from __future__ import annotations

from typing import Dict, List

from .hypotheses import CROSS_IDENTITY, ROLE_RULE, UNAUTH_ACCESS, VERTICAL_ESC

# impact weight by what the confirmed outcome achieves
_IMPACT = {UNAUTH_ACCESS: 0.7, CROSS_IDENTITY: 0.85, VERTICAL_ESC: 1.0, ROLE_RULE: 0.9}
_GOAL = {UNAUTH_ACCESS: "Protected data/function without credentials",
         CROSS_IDENTITY: "Another user's objects",
         VERTICAL_ESC: "Administrative functions",
         ROLE_RULE: "A page the access rules reserve for another role"}
_ENTRY = {UNAUTH_ACCESS: "Anonymous internet user",
          CROSS_IDENTITY: "Any authenticated user",
          VERTICAL_ESC: "A low-privilege authenticated user",
          ROLE_RULE: "A role the access rules keep out"}


def build_paths(confirmed: List[Dict]) -> List[Dict]:
    """confirmed: records [{hypothesis, outcome}] whose outcome.result == 'confirmed'."""
    paths: List[Dict] = []
    for rec in confirmed:
        h = rec["hypothesis"]
        kind = h["kind"]
        impact = _IMPACT.get(kind, 0.6)
        evidence = min(1.0, len(rec["outcome"].get("evidence", [])) / 3.0)   # recorded request pairs
        # exposure: an anonymous entry point is more exposed than one needing a session
        exposure = 1.0 if kind == UNAUTH_ACCESS else 0.75
        score = round(impact * (0.5 + 0.5 * evidence) * exposure * 100)
        paths.append({
            "kind": kind,
            "title": h["title"],
            "entry": _ENTRY.get(kind, "Attacker"),
            "goal": _GOAL.get(kind, "Sensitive resource"),
            "boundary": h.get("boundary", ""),
            "route": h.get("route", ""),
            "score": score,
            "evidence_steps": len(rec["outcome"].get("evidence", [])),
            "detail": rec["outcome"].get("detail", ""),
        })
    paths.sort(key=lambda p: -p["score"])
    return paths
