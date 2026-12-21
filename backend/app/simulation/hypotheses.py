"""Hypotheses the simulation reasons over.

A hypothesis is a *candidate* attack derived from the application model. It is not a finding and is
never shown to a customer as confirmed. Probes (probes.py) turn a hypothesis into an Outcome backed
by a real request/response; only then does the engine emit or upgrade a finding.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

# Hypothesis kinds the deterministic agents raise.
UNAUTH_ACCESS = "unauth_access"          # an authenticated route is reachable with no session
CROSS_IDENTITY = "cross_identity"        # identity A can read identity B's object (IDOR)
VERTICAL_ESC = "vertical_escalation"     # a non-admin identity reaches an admin route
ROLE_PAGE = "role_page"                  # a page only one role is linked to opens for another (never confirmed: review)
ROLE_RULE = "role_rule"                  # a role opens a page an access rule keeps from it
ROLE_TAMPER = "role_tamper"              # a role/permission field is client-controllable (write; opt-in)

SOURCE_DETERMINISTIC = "deterministic"   # derived from model facts; probe can confirm
SOURCE_LLM = "llm"                       # AI-suggested; informative only, never auto-confirmed


@dataclass
class Hypothesis:
    kind: str
    title: str
    route_template: str
    rationale: str                       # why the model suggests this is worth probing
    priority: int = 50                    # 0..100; the planner probes highest first
    source: str = SOURCE_DETERMINISTIC
    writes: bool = False                  # requires an opt-in (submit_forms); default-safe otherwise
    params: Dict[str, str] = field(default_factory=dict)   # probe-specific context (identity names, ids)
    boundary: str = ""
    code: Dict = field(default_factory=dict)   # the repository finding that raised its priority (code_hints.py)

    def to_dict(self) -> Dict:
        d = {"kind": self.kind, "title": self.title, "route": self.route_template,
             "rationale": self.rationale, "priority": self.priority, "source": self.source,
             "writes": self.writes, "boundary": self.boundary}
        if self.code:
            d["code"] = self.code
        return d


def dedupe(hyps: List[Hypothesis]) -> List[Hypothesis]:
    """Keep the highest-priority hypothesis per (kind, route, identities)."""
    best: Dict[tuple, Hypothesis] = {}
    for h in hyps:
        key = (h.kind, h.route_template, h.params.get("low_role", ""), h.params.get("victim", ""))
        cur = best.get(key)
        if cur is None or h.priority > cur.priority:
            best[key] = h
    return sorted(best.values(), key=lambda h: -h.priority)
