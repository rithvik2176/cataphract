"""Turn an ApplicationModel into a prioritised list of hypotheses, and run them within budget.

The planner is deterministic: the same model yields the same hypotheses in the same order. Each
hypothesis is probed by the matching probe; a confirmed outcome can unlock follow-up hypotheses
(e.g. a confirmed unauthenticated admin page makes its state-changing actions worth testing).
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

from . import probes
from .agents import collect_hypotheses
from .hypotheses import CROSS_IDENTITY, ROLE_PAGE, ROLE_RULE, UNAUTH_ACCESS, VERTICAL_ESC, Hypothesis
from .model import ApplicationModel


def plan_hypotheses(model: ApplicationModel, code_findings=None, rules=None) -> List[Hypothesis]:
    """Derive deterministic, prioritised hypotheses from model facts via the agent layer. Sends nothing."""
    return collect_hypotheses(model, code_findings=code_findings, rules=rules)


class Planner:
    def __init__(self, ctx, model: ApplicationModel, budget: int, code_findings=None, rules=None):
        self.ctx = ctx
        self.model = model
        self.budget = budget                  # max requests this simulation may send
        self.code_findings = code_findings
        self.rules = rules
        self.cfg_headers = ctx.session_headers() if hasattr(ctx, "session_headers") else dict(getattr(ctx.cfg, "custom_headers", {}) or {})
        self._by_name = {i.name: i for i in model.identities}
        self.used = 0

    def _ident(self, name: str):
        return self._by_name.get(name)

    async def run(self, on_outcome: Callable[[Hypothesis, probes.Outcome], None]) -> List[Dict]:
        """Probe hypotheses highest-priority first until the budget is spent. Returns a record list."""
        queue = plan_hypotheses(self.model, self.code_findings, self.rules)
        records: List[Dict] = []
        for h in queue:
            # A probe sends at most one request per identity plus one anonymous request; stop before either budget runs out.
            cost = len(self.model.identities) + 1
            if self.used + cost > self.budget or self.ctx.client.remaining() < cost + 3:
                break
            outcome = await self._probe(h)
            if outcome is None:
                continue
            self.used += len(outcome.evidence)
            records.append({"hypothesis": h.to_dict(), "outcome": outcome.to_dict()})
            on_outcome(h, outcome)
        return records

    async def _probe(self, h: Hypothesis) -> Optional[probes.Outcome]:
        url = h.params.get("url")
        if not url:
            return None
        if h.kind == UNAUTH_ACCESS:
            return await probes.probe_unauth_access(self.ctx, url, self.model.non_anon_identities(), self.cfg_headers)
        if h.kind == CROSS_IDENTITY:
            owner, attacker = self._ident(h.params["owner"]), self._ident(h.params["attacker"])
            if owner is None or attacker is None:
                return None
            return await probes.probe_cross_identity(self.ctx, url, owner, attacker, self.cfg_headers)
        if h.kind == ROLE_RULE:
            high, low = self._ident(h.params["high"]), self._ident(h.params["low"]) if h.params["low"] else None
            return await probes.probe_role_rule(self.ctx, url, high, low, self.cfg_headers) if high else None
        if h.kind == ROLE_PAGE:
            high, low = self._ident(h.params["high"]), self._ident(h.params["low"])
            return await probes.probe_role_page(self.ctx, url, high, low, self.cfg_headers) if high and low else None
        if h.kind == VERTICAL_ESC:
            low = self._ident(h.params["low"])
            admin = self._ident(h.params.get("admin")) if h.params.get("admin") else None
            if low is None:
                return None
            return await probes.probe_vertical_escalation(self.ctx, url, low, admin, self.cfg_headers)
        return None
