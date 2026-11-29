"""Per-repository remediation policy: who may run and approve fixes, whether LLM agents may
touch the code, how an approved fix is delivered, and which paths agents must never modify.

The policy is enforced server-side at every boundary (job start, agent edit tools, the
orchestrator's post-patch check, and approval/publication), not only shown in the UI.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Dict, List

from ..security import ROLES

DELIVERY = ("pull_request", "branch_only", "patch_only")
# suggestion: explain and recommend only, no remediation jobs · assisted: patch + tests, a human approves publication
# autonomous: when the regression test proves the fix and the security review approves, a DRAFT pull request is opened
#             without waiting (Enterprise; delivery must be pull_request). Nothing is ever merged or deployed.
MODES = ("suggestion", "assisted", "autonomous")
DEFAULT: Dict = {
    "run_min_role": "member",          # start remediation jobs
    "approve_min_role": "admin",       # approve and publish a verified fix
    "allow_llm": True,                 # still requires the organization-level opt-in
    "delivery": "pull_request",        # pull_request | branch_only | patch_only (nothing is pushed)
    "mode": "assisted",                # suggestion | assisted | autonomous
    "protected_paths": [".github/workflows/**", "**/migrations/**"],
}
GLOB_RX = re.compile(r"^[A-Za-z0-9_.*?/\-\[\]{}!]+$")


def get(repo: Dict) -> Dict:
    meta = repo.get("meta") or {}
    stored = meta.get("policy") or {}
    out = {**DEFAULT, **{k: v for k, v in stored.items() if k in DEFAULT}}
    out["protected_paths"] = list(out.get("protected_paths") or [])
    return out


def validate(p: Dict) -> Dict:
    clean = {}
    if "run_min_role" in p:
        if p["run_min_role"] not in ("member", "admin", "owner"):
            raise ValueError("run_min_role must be member, admin or owner")
        clean["run_min_role"] = p["run_min_role"]
    if "approve_min_role" in p:
        if p["approve_min_role"] not in ("admin", "owner"):
            raise ValueError("approve_min_role must be admin or owner")
        clean["approve_min_role"] = p["approve_min_role"]
    if "allow_llm" in p:
        clean["allow_llm"] = bool(p["allow_llm"])
    if "delivery" in p:
        if p["delivery"] not in DELIVERY:
            raise ValueError("delivery must be pull_request, branch_only or patch_only")
        clean["delivery"] = p["delivery"]
    if "mode" in p:
        if p["mode"] not in MODES:
            raise ValueError("mode must be suggestion, assisted or autonomous")
        clean["mode"] = p["mode"]
    if "protected_paths" in p:
        globs = [str(g).strip().lstrip("/") for g in (p["protected_paths"] or []) if str(g).strip()]
        if len(globs) > 50 or any(len(g) > 200 or not GLOB_RX.match(g) or ".." in g for g in globs):
            raise ValueError("protected_paths must be up to 50 repository-relative glob patterns")
        clean["protected_paths"] = globs
    return clean


def role_allows(role: str, minimum: str) -> bool:
    return ROLES.index(role) >= ROLES.index(minimum)


def protected_hits(policy: Dict, files: List[str]) -> List[str]:
    globs = policy.get("protected_paths") or []
    hits = []
    for f in files:
        f = f.replace("\\", "/")
        for g in globs:
            if fnmatch.fnmatch(f, g) or (g.startswith("**/") and fnmatch.fnmatch(f, g[3:])):
                hits.append(f)
                break
    return hits
