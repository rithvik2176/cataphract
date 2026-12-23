"""The simulation engine: build the model, probe prioritised hypotheses, emit evidence-backed findings.

Runs inside the scan pipeline (orchestrator `_validate`) while the SafeClient is still open, gated on
the `web.attack_simulation` capability. A confirmed probe either emits a SIM-* finding or upgrades an
existing indicator (e.g. a potential A01-IDOR becomes confirmed) — never both. Hypotheses that were
not confirmed are reported separately so confirmed and hypothetical stay distinct.
"""
from __future__ import annotations

from typing import Dict, List, Optional
from urllib.parse import urlsplit

from ..models import CONFIRMED
from ..net import ScanCancelled
from . import probes, roles
from .hypotheses import CROSS_IDENTITY, ROLE_RULE, UNAUTH_ACCESS, VERTICAL_ESC, Hypothesis
from .model import build_model
from .planner import Planner

# How many requests the simulation may spend, carved from the scan's remaining budget: probes, and before them the
# per-identity crawl, which never takes more than half of what is available.
SIM_BUDGET = 120
CRAWL_BUDGET = 150

_FINDING = {
    UNAUTH_ACCESS: dict(
        check_id="SIM-UNAUTH-ACCESS", owasp="A01", cwe="CWE-306",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        title="Protected resource served without authentication (confirmed)",
        remediation="Require and verify an authenticated session on this route server-side; do not rely on the "
                    "UI hiding it."),
    CROSS_IDENTITY: dict(
        check_id="SIM-IDOR-CONFIRMED", owasp="A01", cwe="CWE-639",
        vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        title="Broken object-level authorization confirmed with two identities (IDOR)",
        remediation="Check object ownership on every request in the data-access layer; never trust a client-supplied "
                    "identifier alone."),
    VERTICAL_ESC: dict(
        check_id="SIM-PRIV-ESC-VERTICAL", owasp="A01", cwe="CWE-269",
        vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        title="Vertical privilege escalation confirmed (non-admin reached an admin function)",
        remediation="Enforce role checks server-side on every administrative route and action."),
}

_FINDING[ROLE_RULE] = {**_FINDING[VERTICAL_ESC], "title": "Page opened by a role the access rules keep out (confirmed)",
                       "remediation": "Check the caller's role on the server for this route; hiding the link is not enough. If the role "
                                      "should have access, correct the scan's access rule."}
_RULE_ANONYMOUS = {**_FINDING[UNAUTH_ACCESS], "title": "Page the access rules protect is served without authentication (confirmed)"}

# Existing indicator findings a confirmed probe upgrades, by hypothesis kind.
_UPGRADES = {
    CROSS_IDENTITY: ("A01-IDOR",),
    UNAUTH_ACCESS: ("A01-ADMIN-EXPOSED", "A01-API-UNAUTH"),
    VERTICAL_ESC: ("A01-ADMIN-EXPOSED",),
    ROLE_RULE: ("A01-ADMIN-EXPOSED",),
}


def _path(url: str) -> str:
    return urlsplit(url).path or "/"


class Simulation:
    def __init__(self, ctx):
        self.ctx = ctx
        self.emitted: List[str] = []
        self.upgraded: List[str] = []

    def _upgrade_existing(self, kind: str, url: str, outcome: probes.Outcome, code: Optional[Dict] = None) -> bool:
        """If a potential indicator for this route already exists, confirm it instead of adding a new finding."""
        path = _path(url)
        for f in self.ctx.findings.values():
            if f.check_id in _UPGRADES.get(kind, ()) and _path(f.url) == path and f.status != CONFIRMED:
                f.status = CONFIRMED
                f.confidence = "certain"
                f.evidence = dict(f.evidence or {})
                f.evidence["simulation"] = {"detail": outcome.detail,
                                            "probes": [e.to_dict() for e in outcome.evidence],
                                            **({"code": code} if code else {})}
                f.description = (f.description.rstrip() + " "
                                 "Attack simulation confirmed this with live requests across identities.")
                # The finding object is already in the scan's list; upgrading it in place must not add it again
                # (scan.on_finding appends), or it would appear twice in results, reports and exports.
                self.ctx.log(f"Attack simulation confirmed {f.check_id} at {path}", "info")
                self.upgraded.append(f.check_id)
                return True
        return False

    def _on_outcome(self, h: Hypothesis, outcome: probes.Outcome):
        if not outcome.confirmed:
            return
        url = h.params.get("url", self.ctx.origin)
        if self._upgrade_existing(h.kind, url, outcome, h.code):
            return
        spec = _RULE_ANONYMOUS if h.kind == ROLE_RULE and not h.params.get("low") else _FINDING.get(h.kind)
        if not spec:
            return
        for f in self.ctx.findings.values():       # a second role getting into the same page adds to the same finding
            if f.check_id == spec["check_id"] and f.url == url and "probes" in (f.evidence or {}):
                f.evidence["probes"] += [e.to_dict() for e in outcome.evidence]
                f.description = f.description.rstrip() + " " + outcome.detail
                return
        self.ctx.add(
            status=CONFIRMED, confidence="certain", url=url,
            description=(outcome.detail + " The finding is backed by the recorded requests below; it was proven "
                         "with real traffic, not inferred."),
            impact="An attacker can access data or functions that authorization should have prevented.",
            evidence={"detail": outcome.detail, "boundary": h.boundary,
                      "probes": [e.to_dict() for e in outcome.evidence],
                      **({"code": h.code} if h.code else {})},
            references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
            **spec)
        self.emitted.append(spec["check_id"])

    async def run(self, identities: Optional[List] = None, previous_recipes: Optional[List[Dict]] = None,
                  code: Optional[Dict] = None) -> Dict:
        """`code`: code_hints.load() for the asset's linked repositories, which steers the hypotheses (agents.CodeAgent)."""
        rules = list(getattr(self.ctx.cfg, "role_rules", None) or [])
        code = code or {"repositories": [], "hints": []}
        ctx = self.ctx
        regression: Optional[Dict] = None
        model = build_model(ctx.origin, getattr(ctx.scan, "site_summary", None) or {},
                            [f.to_dict() for f in ctx.findings.values()], identities=identities, shared=ctx.shared)
        budget = min(SIM_BUDGET + CRAWL_BUDGET, max(0, ctx.client.remaining() - 10))
        records: List[Dict] = []
        used = 0
        skipped = ""
        notes: List[str] = []
        crawl: Optional[Dict] = None
        if not model.non_anon_identities():
            skipped = "no_identities"
            ctx.log("Attack simulation: no test identities configured; built the surface model only.", "info")
        elif budget < 6:
            skipped = "budget"
            ctx.log("Attack simulation skipped: the scan's request budget is spent; built the surface model only.", "warn")
        else:
            from .recon import crawl_as_identities
            cfg_headers = ctx.session_headers() if hasattr(ctx, "session_headers") else dict(getattr(ctx.cfg, "custom_headers", {}) or {})
            planner = None
            try:
                seen = await crawl_as_identities(ctx, model, cfg_headers, min(CRAWL_BUDGET, budget // 2),
                                                 seeds=roles.seeds(model, rules))
                used = seen.requests
                ctx.shared["identity_pages"] = seen.found
                crawl = {"pages": seen.pages, "requests": seen.requests, "not_visited": seen.left, "new_routes": seen.new_routes[:100]}
                ctx.log(f"Attack simulation: loaded {seen.pages} pages as each of {len(model.non_anon_identities())} identities; "
                        f"{len(seen.new_routes)} routes the scan's own crawl had not reached.", "info")
                if seen.left:
                    notes.append(f"{seen.left} pages linked for the test identities were not visited: the crawl's page or request "
                                 "limit was reached.")
                planner = Planner(ctx, model, min(SIM_BUDGET, budget - used), code_findings=code["hints"], rules=rules)
                records = await planner.run(self._on_outcome)
            except ScanCancelled:
                raise  # the user cancelled: stop now, like every other scan phase
            except Exception as e:  # a probe failure must never fail a finished scan
                ctx.log(f"Attack simulation stopped: {type(e).__name__}: {e}", "warn")
            used += planner.used if planner else 0
            # Security regression testing: re-run the confirmations the previous scan of this asset made.
            if previous_recipes:
                if ctx.client.remaining() > 10 + 4 * min(len(previous_recipes), MAX_REPLAYS):
                    from .regression import replay
                    try:
                        regression = await replay(ctx, previous_recipes[:MAX_REPLAYS], identities or [], cfg_headers)
                        regression["previous_scan"] = (previous_recipes[0] or {}).get("scan_id")
                        ctx.log(f"Attack simulation regression check: {regression['regressions']} still present, "
                                f"{regression['fixed']} fixed, {regression['inconclusive']} inconclusive.", "info")
                    except ScanCancelled:
                        raise
                    except Exception as e:
                        ctx.log(f"Attack simulation regression check stopped: {type(e).__name__}: {e}", "warn")
                else:
                    notes.append("The previous scan's confirmations were not re-tested: the request budget was spent.")
            if model.object_routes() and len(model.user_identities()) < 2:
                notes.append("Object-level authorization (IDOR) needs two non-administrative identities; it was not tested.")
            elif model.object_routes() and not model.owned_objects:
                notes.append("Object-level authorization (IDOR) was not tested: no object was shown to only one identity, so "
                             "ownership could not be established (objects every user sees may be shared by design).")
            missing = roles.unknown_roles(model, rules)
            if missing:
                notes.append(f"The access rules name roles no test identity has: {', '.join(missing)}. Pages only for those roles "
                             "could not be compared.")
            unused = roles.unused_rules(model, rules)
            if unused:
                notes.append(f"No page was reached for these access rules, so they were not tested: {', '.join(unused[:10])}"
                             + (f" and {len(unused) - 10} more." if len(unused) > 10 else "."))
            if code["repositories"] and not code["hints"]:
                notes.append("The linked repository has no open access-control finding with a route, so repository "
                             "analysis did not change what was tested.")
            if any(r.is_admin for r in model.routes.values()) and not model.admin_identities():
                notes.append("Vertical privilege escalation needs an identity with an administrative role to compare against; "
                             "it was not confirmed.")

        confirmed = [r for r in records if r["outcome"]["result"] == probes.CONFIRMED]
        hypothetical = [r for r in records if r["outcome"]["result"] != probes.CONFIRMED]
        from .paths import build_paths
        return {
            "model": model.to_dict(),
            "confirmed": confirmed,
            "hypothetical": hypothetical,
            "paths": build_paths(confirmed),
            "counts": {"hypotheses": len(records), "confirmed": len(confirmed),
                       "findings_added": len(self.emitted), "findings_upgraded": len(self.upgraded)},
            "requests": used,
            "identity_crawl": crawl,
            "role_matrix": roles.matrix(model, rules) if crawl else None,
            "skipped": skipped,
            "notes": notes,
            "regression": regression,
            "code": {"repositories": len(code["repositories"]), "findings": len(code["hints"]),
                     "hypotheses_raised": sum(1 for r in records if r["hypothesis"].get("code"))},
        }


MAX_REPLAYS = 10  # confirmations from the previous scan re-tested per scan


async def run_simulation(ctx, identities: Optional[List] = None, previous_recipes: Optional[List[Dict]] = None,
                         code: Optional[Dict] = None) -> Dict:
    return await Simulation(ctx).run(identities=identities, previous_recipes=previous_recipes, code=code)


def previous_recipes(org_id: str, asset_id: Optional[str], scan_id: str) -> List[Dict]:
    """Replayable recipes from the most recent earlier completed scan of the same asset that confirmed anything."""
    if not (org_id and asset_id):
        return []
    import json
    from .. import db
    from .regression import recipes_from
    rows = db.database().query("SELECT id, doc FROM scans WHERE org_id=? AND id<>? AND status='completed' "
                               "ORDER BY created DESC LIMIT 25", (org_id, scan_id))
    for r in rows:
        doc = json.loads(r["doc"] or "{}")
        if (doc.get("meta") or {}).get("asset_id") != asset_id and doc.get("asset_id") != asset_id:
            continue
        sim = (doc.get("extra") or {}).get("simulation") or {}
        if sim.get("confirmed"):
            return [dict(rec, scan_id=r["id"]) for rec in recipes_from(sim)]
    return []
