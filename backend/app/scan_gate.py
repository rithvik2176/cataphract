"""The single server-side gate every scan passes through, whether started from the API or by a schedule:
capability for the requested depth, depth limits, the division's monthly quota and its concurrency limit."""
from __future__ import annotations

from typing import Dict, Optional

from fastapi import HTTPException

from . import assets, db, entitlements


AI_REDTEAM_PROBES = 60  # AI assessments above this many probes are billed as extended red-team assessments


def plan_scan(org_id: str, cfg, profile: Optional[str] = None, quota: bool = True) -> Dict:
    """Server-side gate for every scan (API-started or scheduled): capability, depth limits, monthly quota and
    concurrency for the scan's division. Returns division, asset kind, profile and the metered operation.
    Mutates `cfg` where the plan bounds it (Basic profile modules)."""
    if cfg.llm:
        entitlements.require(org_id, "ai.llm_testing")
        if cfg.llm.document_template or cfg.llm.url_ingestion:
            entitlements.require(org_id, "ai.indirect_injection")
        cap = entitlements.limit(org_id, "ai", "ai_max_probes")
        if cap is not None and cfg.llm.max_probes > cap:
            raise HTTPException(402, f"Your plan allows up to {int(cap)} probes per AI assessment (requested {cfg.llm.max_probes}).")
        out = {"division": "ai", "asset_kind": "ai_app", "profile": "ai",
               "op": "ai_redteam" if cfg.llm.max_probes > AI_REDTEAM_PROBES else "ai_assessment"}
    elif cfg.api:
        entitlements.require(org_id, "web.api_basic")
        n = len(cfg.api.identities)
        if n > 1 or cfg.api.allow_write_tests:
            entitlements.require(org_id, "web.api_advanced")
        cap = entitlements.limit(org_id, "web", "api_max_identities")
        if cap is not None and n > cap:
            raise HTTPException(402, f"Your plan allows {int(cap)} identities per API scan (requested {n}).")
        out = {"division": "web", "asset_kind": "api", "profile": "api_multi_identity" if n > 1 else "api", "op": "api_scan"}
    else:
        prof = assets.web_profile(cfg, profile, org_id)
        entitlements.require(org_id, assets.PROFILES[prof]["capability"])
        out = {"division": "web", "asset_kind": "website", "profile": prof, "op": assets.PROFILES[prof]["op"], "tools": []}
        out["features"] = [c for c in ("web.control_validation", "web.attack_chains",
                                        "web.attack_surface_map", "web.attack_simulation")
                            if entitlements.has(org_id, c)]
        from .tools import nuclei
        if prof in ("advanced", "authenticated") and nuclei.available() and entitlements.has(org_id, "web.nuclei"):
            out["tools"].append("nuclei")
        from . import browser
        if prof in ("advanced", "authenticated") and browser.available() and entitlements.has(org_id, "web.browser_testing"):
            out["tools"].append("browser")
    if not quota:
        return out
    entitlements.check_scan_quota(org_id, out["division"])
    running = db.database().query("SELECT COUNT(*) AS n FROM scans WHERE org_id=? AND division=? AND status IN ('queued','running')",
                                  (org_id, out["division"]))[0]["n"]
    entitlements.check_limit(org_id, out["division"], "concurrent_scans", running)
    return out
