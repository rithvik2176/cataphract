"""Extensible agent layer for the simulation.

Each agent inspects the ApplicationModel and proposes hypotheses; the planner probes them with real
traffic. Agents do NOT generate free text and are not disconnected "AI" — every proposal is grounded
in a model fact and is confirmed only by a deterministic probe. The registry is open so specialised
agents (recon, auth, API, source-code correlation, exploitation validation, remediation) can be added
without touching the planner.
"""
from __future__ import annotations

from typing import Dict, List, Protocol

from .hypotheses import (CROSS_IDENTITY, UNAUTH_ACCESS, VERTICAL_ESC, Hypothesis)
from .model import ApplicationModel


class Agent(Protocol):
    name: str
    division: str

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        ...


class ReconAgent:
    """Maps the attack surface. It contributes no probes of its own; the model is its product, so it
    raises no hypotheses — it exists so the surface step is a first-class, named stage."""
    name = "recon"
    division = "recon"

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        return []


class AuthzAgent:
    """Unauthenticated access to protected resources and vertical privilege escalation."""
    name = "authz"
    division = "auth"

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        hyps: List[Hypothesis] = []
        non_anon = model.non_anon_identities()
        admins = [i for i in non_anon if i.role in ("admin", "administrator", "superuser", "root", "staff")]
        non_admins = [i for i in non_anon if i not in admins]
        for r in model.routes.values():
            for url in _samples(model, r):
                if (r.is_admin or r.is_api) and non_anon:
                    hyps.append(Hypothesis(
                        UNAUTH_ACCESS, f"Unauthenticated access to {r.template}", r.template,
                        rationale=("Administrative route; test whether it is served without a session."
                                   if r.is_admin else "API route; test whether it enforces authentication."),
                        priority=80 if r.is_admin else 65, boundary="anonymous->authenticated",
                        params={"url": url, "authed": non_anon[0].name}))
                if r.is_admin and non_admins:
                    hyps.append(Hypothesis(
                        VERTICAL_ESC, f"Vertical privilege escalation to {r.template}", r.template,
                        rationale="Administrative route; test whether a non-administrative identity can reach it.",
                        priority=90, boundary="user->admin",
                        params={"url": url, "low": non_admins[0].name,
                                "admin": admins[0].name if admins else ""}))
        return hyps


class ApiAgent:
    """Object-level authorization (IDOR) across identities on object-bearing routes.

    For spec-based API scans the dedicated apisec engine already performs BOLA/BFLA; this agent covers
    the object routes the crawler discovered on a web application, which apisec never saw."""
    name = "api"
    division = "api"

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        hyps: List[Hypothesis] = []
        non_anon = model.non_anon_identities()
        if len(non_anon) < 2:
            return hyps
        owner, attacker = non_anon[0], non_anon[1]
        for r in model.routes.values():
            if not (r.has_path_id or r.id_params):
                continue
            for url in _samples(model, r):
                hyps.append(Hypothesis(
                    CROSS_IDENTITY, f"Object-level authorization on {r.template}", r.template,
                    rationale="Route exposes an object identifier; test whether one identity can read another's object.",
                    priority=85, boundary="user->admin" if r.is_admin else "anonymous->authenticated",
                    params={"url": url, "owner": owner.name, "attacker": attacker.name}))
        return hyps


class CodeAgent:
    """Correlates repository SAST access-control findings to live routes to raise their probe priority.

    It confirms nothing on its own; it only reprioritises hypotheses the other agents already raised,
    keeping source-code hypotheses distinct from confirmed results."""
    name = "code"
    division = "source"

    def __init__(self, code_findings: List[Dict] | None = None):
        self.code_findings = code_findings or []

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        return []   # influence is applied in boost(), not by adding hypotheses

    def boost(self, hyps: List[Hypothesis]) -> List[Hypothesis]:
        hints = {str(f.get("route") or f.get("url") or "") for f in self.code_findings
                 if "AUTH" in str(f.get("check_id", "")).upper() or "BOLA" in str(f.get("check_id", "")).upper()}
        for h in hyps:
            if any(hint and hint in h.route_template for hint in hints):
                h.priority = min(100, h.priority + 10)
                h.rationale += " Repository analysis flagged a missing authorization check on this route."
        return hyps


def default_agents(code_findings: List[Dict] | None = None) -> List[Agent]:
    return [ReconAgent(), AuthzAgent(), ApiAgent(), CodeAgent(code_findings)]


def collect_hypotheses(model: ApplicationModel, agents: List[Agent] | None = None,
                       code_findings: List[Dict] | None = None) -> List[Hypothesis]:
    from .hypotheses import dedupe
    agents = agents or default_agents(code_findings)
    hyps: List[Hypothesis] = []
    for a in agents:
        hyps.extend(a.propose(model))
    for a in agents:
        if hasattr(a, "boost"):
            hyps = a.boost(hyps)
    return dedupe(hyps)


def _samples(model: ApplicationModel, route) -> List[str]:
    urls = route.sample_urls or [route.template]
    return [u if "://" in u else model.origin + (u if u.startswith("/") else "/" + u) for u in urls[:3]]
