"""Extensible agent layer for the simulation.

Each agent inspects the ApplicationModel and proposes hypotheses; the planner probes them with real
traffic. Agents do NOT generate free text and are not disconnected "AI" — every proposal is grounded
in a model fact and is confirmed only by a deterministic probe. The registry is open so specialised
agents (recon, auth, API, source-code correlation, exploitation validation, remediation) can be added
without touching the planner.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Protocol

from .hypotheses import (CROSS_IDENTITY, ROLE_PAGE, UNAUTH_ACCESS, VERTICAL_ESC, Hypothesis)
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


# Roles with nothing special about them. A page linked only for one of these and open to, say, a manager is ordinary.
BASIC_ROLES = {"user", "customer", "member", "viewer", "guest", "client", "reader"}


class AuthzAgent:
    """Unauthenticated access to protected resources and vertical privilege escalation."""
    name = "authz"
    division = "auth"

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        hyps: List[Hypothesis] = []
        non_anon = model.non_anon_identities()
        admins, users = model.admin_identities(), model.user_identities()
        for r in model.routes.values():
            for url in _samples(model, r):
                if (r.is_admin or r.is_api) and non_anon:
                    hyps.append(Hypothesis(
                        UNAUTH_ACCESS, f"Unauthenticated access to {r.template}", r.template,
                        rationale=("Administrative route; test whether it is served without a session while signed-in "
                                   "identities are refused." if r.is_admin else
                                   "API route; test whether it is served without a session while signed-in identities are refused."),
                        priority=80 if r.is_admin else 65, boundary="anonymous->authenticated",
                        params={"url": url}))
                if r.is_admin and users:
                    hyps.append(Hypothesis(
                        VERTICAL_ESC, f"Vertical privilege escalation to {r.template}", r.template,
                        rationale="Administrative route; test whether a non-administrative identity receives the "
                                  "administrator's view.",
                        priority=90, boundary="user->admin",
                        params={"url": url, "low": users[0].name, "admin": admins[0].name if admins else ""}))
        return hyps + self._from_access(model)

    def _from_access(self, model: ApplicationModel) -> List[Hypothesis]:
        """Pages whose restriction shows in what the identities saw, not in the path (recon.crawl_as_identities)."""
        hyps: List[Hypothesis] = []
        by_name = {i.name: i for i in model.non_anon_identities()}
        for t, a in model.uneven_access().items():
            r = model.routes.get(t)
            if r is None or r.is_admin or not a.url:
                continue                       # administrative paths are tested above
            if a.refused and not r.is_api:
                hyps.append(Hypothesis(
                    UNAUTH_ACCESS, f"Unauthenticated access to {t}", t,
                    rationale=f"The application refuses {min(a.refused)} but serves {min(a.opened)}, so the page is protected; "
                              "test whether it is served without a session.",
                    priority=75, boundary="anonymous->authenticated", params={"url": a.url}))
            if r.has_path_id or not a.shown:
                continue                       # objects are tested through their owner (ApiAgent)
            roles = {by_name[n].role.lower() for n in a.shown}
            high = next((by_name[n] for n in sorted(a.shown & a.opened)), None)
            low = None if roles & BASIC_ROLES else next(
                (i for i in model.user_identities()
                 if i.name in a.opened and i.name not in a.shown and i.role.lower() in BASIC_ROLES), None)
            if high and low:
                hyps.append(Hypothesis(
                    ROLE_PAGE, f"Page linked only for {high.role} opens for {low.role}: {t}", t,
                    rationale=f"Only {', '.join(sorted(a.shown))} is shown a link to this page, yet {low.name} can open it.",
                    priority=70, boundary=f"{low.role}->{high.role}",
                    params={"url": a.url, "low": low.name, "high": high.name}))
        return hyps


class ApiAgent:
    """Object-level authorization (IDOR) across identities on object-bearing routes.

    For spec-based API scans the dedicated apisec engine already performs BOLA/BFLA; this agent covers
    the object routes the crawler discovered on a web application, which apisec never saw."""
    name = "api"
    division = "api"

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        """Only objects with ownership evidence (recon.crawl_as_identities) are tested, and only between two
        non-administrative identities: an administrator may legitimately read everyone's objects, and an object every
        user is shown may be shared by design, so neither can demonstrate broken object-level authorization."""
        hyps: List[Hypothesis] = []
        users = model.user_identities()
        if len(users) < 2:
            return hyps
        from .model import template_of
        from urllib.parse import urlsplit
        for owner in users:
            attacker = next(u for u in users if u is not owner)
            per_route: Dict[str, int] = {}
            for url in sorted(model.owned_objects.get(owner.name, ())):
                tmpl = template_of(urlsplit(url).path or "/")
                if per_route.get(tmpl, 0) >= 2:
                    continue
                per_route[tmpl] = per_route.get(tmpl, 0) + 1
                hyps.append(Hypothesis(
                    CROSS_IDENTITY, f"Object-level authorization on {tmpl}", tmpl,
                    rationale=f"{url.rsplit('/', 1)[-1]} was shown only to {owner.name}; test whether {attacker.name} can read it.",
                    priority=85, boundary="user->user",
                    params={"url": url, "owner": owner.name, "attacker": attacker.name}))
        return hyps


class CodeAgent:
    """Steers live tests with the linked repository's access-control findings (code_hints.py).

    A route the code declares without authentication gets an unauthenticated-access test even when it does not look
    administrative; a matching hypothesis of the related kind runs earlier and names the file and line. It confirms
    nothing on its own: only a probe confirms, so source-code hypotheses stay distinct from confirmed results."""
    name = "code"
    division = "source"
    BOOST = 15
    TESTS = {"missing_auth": UNAUTH_ACCESS, "ownership": CROSS_IDENTITY, "role": VERTICAL_ESC}

    def __init__(self, code_findings: List[Dict] | None = None):
        from .code_hints import normalize
        hints = []
        for f in code_findings or []:
            h = f if f.get("kind") in self.TESTS and f.get("path") else normalize(f)
            if h and h.get("method") in (None, "", "GET"):   # probes only read: a POST-only route is not testable here
                hints.append(h)
        self.hints = hints

    def _hint(self, template: str, kind: str) -> Optional[Dict]:
        from .code_hints import matches
        return next((h for h in self.hints if self.TESTS[h["kind"]] == kind and matches(h["path"], template)), None)

    def propose(self, model: ApplicationModel) -> List[Hypothesis]:
        hyps: List[Hypothesis] = []
        if not self.hints or not model.non_anon_identities():
            return hyps
        for r in model.routes.values():
            if r.is_admin or r.is_api:
                continue   # AuthzAgent already tests these; boost() raises them
            h = self._hint(r.template, UNAUTH_ACCESS)
            if h:
                for url in _samples(model, r)[:1]:
                    hyps.append(Hypothesis(
                        UNAUTH_ACCESS, f"Unauthenticated access to {r.template}", r.template,
                        rationale="Repository analysis found this route declared without the authentication its sibling "
                                  "routes use; test whether it is served without a session while signed-in identities are.",
                        priority=60, boundary="anonymous->authenticated", params={"url": url}))
        return hyps

    def boost(self, hyps: List[Hypothesis]) -> List[Hypothesis]:
        for hyp in hyps:
            h = self._hint(hyp.route_template, hyp.kind)
            if not h:
                continue
            hyp.priority = min(100, hyp.priority + self.BOOST)
            where = f"{h['file']}:{h['line']}" if h.get("file") else "the linked repository"
            hyp.rationale += f" Repository analysis flagged this route ({h.get('title') or h.get('rule')}, {where})."
            hyp.code = {k: h.get(k) for k in ("id", "repo_id", "rule", "file", "line", "path", "title") if h.get(k) is not None}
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
