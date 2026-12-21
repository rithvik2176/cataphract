"""Product catalog: the single source of truth for plans, capabilities, limits, credit costs and add-ons.

Nothing else in the code base may hardcode a price, a plan limit or which plan unlocks what. Server-side
enforcement (entitlements.py), the pricing page and the admin dashboard all read the *effective catalog*:
the defaults below, replaced by the copy a platform administrator saved (table `catalog`, versioned).

Two kinds of data live here and are treated differently:
  * CAPABILITIES is code. A capability exists because code implements it, so its `implemented` flag is not
    editable by an administrator. The pricing page never advertises a capability whose flag is False.
  * Everything under DEFAULT_CATALOG (prices, which tier includes which capability, limits, credit weights,
    bundles, add-ons, trial settings) is commercial configuration, editable at runtime and validated on save.

All prices are initial pricing hypotheses in INR, not validated market prices.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import time
from typing import Any, Dict, List, Optional

from . import config

DIVISIONS = ("web", "cloud", "ai")
TIERS = ("free", "essential", "professional", "enterprise")

# ------------------------------------------------------------------ capabilities (code, not configuration)
# key -> division ("platform" = cross-division), label, what it actually does, implemented (by this code base).
CAPABILITIES: Dict[str, Dict[str, Any]] = {
    # Web: depth of testing
    "web.passive_scan": {"division": "web", "label": "Basic scan profile",
                         "detail": "Security headers, TLS and certificate, cookies, technology fingerprinting, exposed files, "
                                   "vulnerable JavaScript libraries and passive error/debug disclosure. No attack payloads.",
                         "implemented": True},
    "web.active_scan": {"division": "web", "label": "Advanced scan profile",
                        "detail": "Active testing: SQL injection (error, boolean and time-based), XSS, command and template injection, "
                                  "SSRF, path traversal, open redirects, CORS, access control and error-handling probes with safe, "
                                  "non-destructive payloads.", "implemented": True},
    "web.control_validation": {"division": "web", "label": "Security control effectiveness testing",
                               "detail": "Tests whether defences hold, not just whether they exist: rate-limit bypass with spoofed "
                                         "client-IP headers, 401/403 bypass through proxy/path tricks, input-filter bypass, CSRF token "
                                         "enforcement (opt-in) and, on authenticated scans, JWT signature/algorithm/expiry enforcement. "
                                         "Each control is reported as absent, weak, present, correct, tested, bypassed or not testable.",
                               "implemented": True},
    "web.attack_chains": {"division": "web", "label": "Attack-chain correlation",
                          "detail": "Joins a scan's findings into multi-step attack chains (e.g. XSS + readable session cookie → "
                                    "session hijack), each step marked as evidenced or hypothesis, and raises the priority of "
                                    "findings that are links in a chain.", "implemented": True},
    "web.sast": {"division": "web", "label": "Code security scan (SAST and secrets)",
                 "detail": "Repository code checked by Cataphract's rules for insecure use of security controls (JWT, CORS, "
                           "sessions, crypto, auth middleware, LLM output handling), request-to-sink taint findings, secrets in "
                           "the working tree, IaC, baseline comparison and SARIF export.", "implemented": True},
    "web.sast_deep": {"division": "web", "label": "Deep code analysis",
                      "detail": "Step-by-step inter-procedural source-to-sink traces, secrets that survive in git history, and "
                                "organization-defined custom rules.", "implemented": True},
    "intel.reachability": {"division": "web", "label": "Reachability and exploitability assessment",
                           "detail": "For every code finding: whether a deployed entry point reaches it (public or behind "
                                     "authentication, with the call path as evidence), how exploitable it is (a deterministic "
                                     "decision table that names the row it used), detection and assessment confidence, and what "
                                     "information is missing.", "implemented": True},
    "intel.attack_graph": {"division": "web", "label": "Code attack graphs",
                           "detail": "How a project's weaknesses combine into paths from an entry point to a database, secret, "
                                     "admin function or host, with runtime findings of linked assets correlated to their code. "
                                     "Every step cites evidence or says it is inferred; a path is proven only when every step is.",
                           "implemented": True},
    "intel.ai_reasoning": {"division": "web", "label": "AI reasoning about assessments",
                           "detail": "On request: an explanation in which every sentence cites verified evidence, proposed "
                                     "sanitizer adjudications, questions that would settle missing information, and attack-path "
                                     "hypotheses. Never changes a verdict; a monthly token budget per organization. "
                                     "Beta: not yet tried with a live model.",
                           "implemented": True},
    "web.authenticated_scan": {"division": "web", "label": "Authenticated testing",
                               "detail": "Crawl and test behind login with a customer-supplied test session (cookie or bearer token), or sign in with a test account and sign in again when the session ends.",
                               "implemented": True},
    "web.api_basic": {"division": "web", "label": "API security testing",
                      "detail": "OpenAPI/Swagger import and OWASP API Top 10 checks with a single identity: auth enforcement, "
                                "data exposure, rate limiting, security misconfiguration.", "implemented": True},
    "web.api_advanced": {"division": "web", "label": "Advanced API authorization testing",
                         "detail": "Cross-user BOLA and BFLA testing with two to five identities, mass assignment and opt-in "
                                   "write-method replay.", "implemented": True},
    "web.attack_surface_map": {"division": "web", "label": "Attack surface mapping",
                               "detail": "Builds an application model from the scan — route templates, parameters, object "
                                         "resources, user roles, authentication mechanisms and trust boundaries "
                                         "(anonymous↔authenticated, user↔admin, origin↔third-party, client↔internal API) — "
                                         "so attacks are reasoned about in context. Passive: builds the model from data the "
                                         "scan already gathered, sending no extra requests.", "implemented": True},
    "web.attack_simulation": {"division": "web", "label": "Advanced attack simulation",
                              "detail": "Derives prioritised attack hypotheses from the application model and confirms or "
                                        "refutes each with deterministic, read-only, origin-pinned probes: unauthenticated "
                                        "access to protected resources, object-level authorization (IDOR) confirmed across two "
                                        "test identities, and vertical privilege escalation. Confirmations carry the recorded "
                                        "request/response evidence and stay distinct from hypotheses. The site is crawled as every "
                                        "test identity, a role matrix shows what each role can open, and access rules you "
                                        "declare are checked against it. Read-only: changes are not tested.",
                              "implemented": True},
    "web.autonomous_pentest": {"division": "web", "label": "Attack-path validation",
                               "detail": "Re-exploits proven findings and chains them into end-to-end attack paths with evidence "
                                         "(file read, database access, secret harvesting), within the scanned origin.",
                               "implemented": True},
    "web.pentest_high_impact": {"division": "web", "label": "High-impact validation opt-ins",
                                "detail": "Explicitly approved steps: forging session tokens with harvested keys, read-only OS "
                                          "commands through proven command injection, cloud credential requests through proven SSRF.",
                                "implemented": True},
    "web.asm_discovery": {"division": "web", "label": "Attack surface discovery",
                          "detail": "Verified-domain subdomain discovery (certificate transparency, DNS), DNS and TLS analysis, "
                                    "exposed services and forgotten staging/dev hosts.", "implemented": True},
    "web.license_risk": {"division": "web", "label": "Licence risk",
                         "detail": "Every dependency's licence, flagging network copyleft (AGPL, SSPL), GPL, non-commercial and "
                                   "unlicensed packages, with licences in the CycloneDX SBOM.", "implemented": True},
    "web.iac_scan": {"division": "web", "label": "Infrastructure-as-code scanning",
                     "detail": "Terraform, CloudFormation, Kubernetes manifests, Dockerfiles and docker-compose checked for public "
                               "storage, open ports, unencrypted data, wildcard IAM, privileged containers and hard-coded secrets.",
                     "implemented": True},
    "web.container_scan": {"division": "web", "label": "Container image scanning",
                           "detail": "Public container images pulled layer by layer from their registry; Debian, Ubuntu and Alpine "
                                     "packages plus Python and npm packages inside the image matched against OSV, with KEV and EPSS context.",
                           "implemented": True},
    "web.dependency_scan": {"division": "web", "label": "Dependency vulnerability detection",
                            "detail": "Repository manifests and lockfiles checked against OSV, with CISA KEV and EPSS context and an SBOM.",
                            "implemented": True},
    "web.nuclei": {"division": "web", "label": "Known-exposure template checks (Nuclei)",
                   "detail": "Curated, non-intrusive Nuclei templates (exposures, misconfigurations, CVEs, panels, takeovers) on "
                             "Advanced and Authenticated scans; results are reported as unverified signature matches. "
                             "Beta: not yet tried with the real Nuclei program.",
                   "implemented": bool(config.NUCLEI_BIN)},  # available only where the operator installed Nuclei
    "web.browser_testing": {"division": "web", "label": "Browser-based testing",
                            "detail": "Headless Chromium proves DOM XSS by execution, finds JavaScript-rendered routes and API calls, "
                                      "and flags session tokens kept in web storage; every browser request is pinned to the scanned origin.",
                            "implemented": importlib.util.find_spec("playwright") is not None},
    "web.scheduled_scans": {"division": "web", "label": "Scheduled scans",
                            "detail": "Recurring scans with new/fixed/regressed finding tracking. Minimum interval set by plan.",
                            "implemented": True},
    "web.continuous_monitoring": {"division": "web", "label": "Continuous monitoring",
                                  "detail": "Short-interval monitoring with alerting on new and regressed findings.", "implemented": True},
    "web.remediation_suggest": {"division": "web", "label": "Remediation recommendations",
                                "detail": "Per-finding fix guidance and framework-specific playbooks.", "implemented": True},
    "web.source_correlation": {"division": "web", "label": "Source-code correlation",
                               "detail": "Maps runtime findings to routes, parameters and taint paths in a connected repository.",
                               "implemented": True},
    "web.remediation_assisted": {"division": "web", "label": "Assisted remediation",
                                 "detail": "Six-agent pipeline generates a patch and a regression test in an isolated worktree, "
                                           "verifies the fix and waits for human approval before a branch or pull request. "
                                           "Beta: publishing not yet tried on live GitHub or GitLab.",
                                 "implemented": True},
    "web.remediation_autonomous": {"division": "web", "label": "Autonomous remediation mode",
                                   "detail": "Per-repository policy: when a fix's regression test fails before and passes after and the "
                                             "security review approves, a draft pull request is opened without waiting. Never merged. "
                                             "Beta: not yet tried on live GitHub or GitLab.",
                                   "implemented": True},
    "web.remediation_ai": {"division": "web", "label": "AI-assisted patch generation",
                           "detail": "LLM-assisted root-cause analysis and patch writing (requires the organization's AI opt-in). "
                                     "Beta: not yet tried with a live model.",
                           "implemented": True},
    # Cloud
    "cloud.posture_basic": {"division": "cloud", "label": "Cloud configuration checks",
                            "detail": "Read-only AWS posture checks: root and user MFA, old keys, public S3, internet-open security "
                                      "groups, IMDSv1, public or unencrypted databases and volumes, CloudTrail, KMS rotation. "
                                      "Beta: tested on a simulated AWS, not yet a live account.",
                            "implemented": True},
    "cloud.iam_analysis": {"division": "cloud", "label": "IAM analysis",
                           "detail": "Effective-permission analysis: administrator principals, privilege-escalation primitives, "
                                     "publicly assumable roles, cross-account trust without external IDs, wildcard policies. "
                                     "Beta: tested on a simulated AWS, not yet a live account.",
                           "implemented": True},
    "cloud.attack_paths": {"division": "cloud", "label": "Cloud attack-path analysis",
                           "detail": "Evidence-backed paths from the internet or any AWS account to data stores or account control, "
                                     "through exposed instances, instance roles and trust policies. "
                                     "Beta: tested on a simulated AWS, not yet a live account.", "implemented": True},
    "cloud.scheduled_monitoring": {"division": "cloud", "label": "Scheduled cloud monitoring",
                                   "detail": "Recurring read-only assessments with new-finding alerts to e-mail, Slack or "
                                             "webhook channels. Beta: tested on a simulated AWS, not yet a live account.", "implemented": True},
    # AI
    "ai.llm_testing": {"division": "ai", "label": "LLM application testing",
                       "detail": "OWASP Top 10 for LLM Applications probes: direct prompt injection, system prompt leakage, "
                                 "sensitive information disclosure, insecure output handling.", "implemented": True},
    "ai.indirect_injection": {"division": "ai", "label": "Indirect prompt injection and RAG testing",
                              "detail": "Poisoned documents and canary web pages test retrieval and URL-ingestion paths.",
                              "implemented": True},
    "ai.agent_security": {"division": "ai", "label": "AI agent and tool-use testing",
                          "detail": "Excessive agency, unauthorized tool calls and tool-argument manipulation.", "implemented": True},
    "ai.redteam_advanced": {"division": "ai", "label": "Extended AI red teaming",
                            "detail": "Larger probe budgets for deeper jailbreak and leakage coverage.", "implemented": True},
    # Platform (cross-division)
    "platform.sso": {"division": "platform", "label": "Single sign-on (OIDC)", "detail": "Org-enforced OIDC sign-in. Beta: not yet tried with a live identity provider.",
                     "implemented": True},
    "platform.cross_domain_paths": {"division": "platform", "label": "Cross-domain attack-path intelligence",
                                    "detail": "Web, API, cloud and AI results joined on hard facts (resolved IPs, hosts) into one graph; "
                                              "chains such as SSRF in a web app → its EC2 instance → instance role → data store.",
                                    "implemented": True},
    "platform.ticketing": {"division": "platform", "label": "Ticketing integrations",
                           "detail": "Create GitHub Issues, Jira or Linear tickets from findings, with ticket status synced back. "
                                     "Beta: not yet tried with live trackers.",
                           "implemented": True},
    "platform.compliance": {"division": "platform", "label": "Compliance evidence center",
                            "detail": "Findings and test coverage mapped to SOC 2, ISO 27001, PCI DSS, GDPR, OWASP ASVS and the OWASP "
                                      "Top 10, with downloadable evidence reports. Supports audits; does not certify compliance.",
                            "implemented": True},
    "platform.white_label": {"division": "platform", "label": "White-label reports",
                             "detail": "Your brand name, colour and footer on scan and executive reports; client organizations "
                                       "of an agency inherit it.", "implemented": True},
    "platform.agency": {"division": "platform", "label": "Agency mode",
                        "detail": "Create and manage client organizations, each with separate assets, history and billing, from "
                                  "one agency dashboard.", "implemented": True},
    "platform.executive_reports": {"division": "platform", "label": "Executive reports",
                                   "detail": "A management summary: posture, top business risks, attack paths, remediation progress "
                                             "and recommended next actions.", "implemented": True},
    "platform.cicd": {"division": "platform", "label": "CI/CD security gates",
                      "detail": "Organization API keys, a GitHub Action and a GitLab CI template that scan on deploy, fail the "
                                "pipeline at a severity threshold and upload SARIF. Beta: not yet tried in a live pipeline.", "implemented": True},
}

# ------------------------------------------------------------------ limits (code defines the keys; values are config)
LIMITS: Dict[str, str] = {
    "assets": "Registered assets in this division",
    "scans_per_month": "Scans started per month in this division",
    "history_days": "Days of scan history shown",
    "concurrent_scans": "Scans running at the same time",
    "monitor_min_interval_minutes": "Shortest scheduled-scan interval",
    "ai_max_probes": "Probes per AI assessment",
    "api_max_identities": "Identities per API scan",
    "repositories": "Connected code repositories",
    "credits_monthly": "Usage credits included per month",
}

# Credit-weighted operations (keys are code; weights are config).
OPERATIONS: Dict[str, str] = {
    "passive_scan": "Basic web scan",
    "advanced_web_scan": "Advanced web scan",
    "authenticated_scan": "Authenticated web scan",
    "api_scan": "API security scan",
    "autonomous_pentest": "Attack-path validation run",
    "ai_assessment": "AI application assessment",
    "ai_redteam": "Extended AI red-team assessment",
    "remediation_agent": "Remediation agent run",
    "cloud_assessment": "Cloud posture assessment",
}


def _tier(price, caps, **limits):
    return {"price_inr_monthly": price, "capabilities": caps, "limits": limits}


# Free matches the basics competitors give away (dependencies, licences, IaC, container images, one active scan a
# month through credits, weekly rescans), using checks that are cheap to run. Depth stays paid.
_WEB_FREE = ["web.passive_scan", "web.remediation_suggest", "web.active_scan", "web.dependency_scan", "web.license_risk",
             "web.iac_scan", "web.container_scan", "web.scheduled_scans", "web.sast", "web.control_validation", "web.attack_chains",
             "web.attack_surface_map"]
_WEB_ESS = _WEB_FREE + ["web.api_basic", "web.asm_discovery", "web.nuclei", "intel.reachability"]
_WEB_PRO = _WEB_ESS + ["web.authenticated_scan", "web.api_advanced", "web.autonomous_pentest", "web.attack_simulation", "web.continuous_monitoring",
                       "web.browser_testing",
                       "web.source_correlation", "web.remediation_assisted", "web.remediation_ai", "web.sast_deep",
                       "intel.attack_graph", "intel.ai_reasoning"]
_WEB_ENT = _WEB_PRO + ["web.pentest_high_impact", "web.remediation_autonomous"]
_AI_FREE = ["ai.llm_testing"]
_AI_ESS = _AI_FREE
_AI_PRO = _AI_ESS + ["ai.indirect_injection", "ai.agent_security"]
_AI_ENT = _AI_PRO + ["ai.redteam_advanced"]
_CLOUD_FREE = ["cloud.posture_basic"]
_CLOUD_PRO = _CLOUD_FREE + ["cloud.iam_analysis", "cloud.attack_paths", "cloud.scheduled_monitoring"]

DEFAULT_CATALOG: Dict[str, Any] = {
    "currency": "INR",
    "annual_discount": 0.15,
    "divisions": {
        "web": {
            "free": _tier(0, _WEB_FREE, assets=1, scans_per_month=10, history_days=30, concurrent_scans=1,
                          monitor_min_interval_minutes=10080, api_max_identities=0, repositories=1, credits_monthly=10),
            "essential": _tier(1999, _WEB_ESS, assets=1, scans_per_month=30, history_days=90, concurrent_scans=1,
                               monitor_min_interval_minutes=10080, api_max_identities=1, repositories=1, credits_monthly=100),
            "professional": _tier(5999, _WEB_PRO, assets=3, scans_per_month=150, history_days=365, concurrent_scans=3,
                                  monitor_min_interval_minutes=60, api_max_identities=5, repositories=5, credits_monthly=400),
            "enterprise": _tier(17999, _WEB_ENT, assets=10, scans_per_month=600, history_days=730, concurrent_scans=6,
                                monitor_min_interval_minutes=15, api_max_identities=5, repositories=25, credits_monthly=1500),
        },
        "cloud": {
            "free": _tier(0, _CLOUD_FREE, assets=1, scans_per_month=2, history_days=7, concurrent_scans=1, credits_monthly=2),
            "essential": _tier(2499, _CLOUD_FREE, assets=1, scans_per_month=30, history_days=90, concurrent_scans=1, credits_monthly=60),
            "professional": _tier(7999, _CLOUD_PRO, assets=3, scans_per_month=150, history_days=365, concurrent_scans=2,
                                  monitor_min_interval_minutes=360, credits_monthly=250),
            "enterprise": _tier(21999, _CLOUD_PRO, assets=10, scans_per_month=600, history_days=730, concurrent_scans=4,
                                monitor_min_interval_minutes=60, credits_monthly=900),
        },
        "ai": {
            "free": _tier(0, _AI_FREE, assets=1, scans_per_month=2, history_days=7, concurrent_scans=1, ai_max_probes=15,
                          credits_monthly=6),
            "essential": _tier(2999, _AI_ESS, assets=1, scans_per_month=20, history_days=90, concurrent_scans=1, ai_max_probes=40,
                               credits_monthly=80),
            "professional": _tier(9999, _AI_PRO, assets=3, scans_per_month=100, history_days=365, concurrent_scans=2,
                                  ai_max_probes=120, credits_monthly=350),
            "enterprise": _tier(24999, _AI_ENT, assets=10, scans_per_month=400, history_days=730, concurrent_scans=4,
                                ai_max_probes=200, credits_monthly=1200),
        },
    },
    # Platform capabilities are granted by the highest tier held in any division.
    "platform": {"free": [], "essential": [], "professional": ["platform.cross_domain_paths", "platform.ticketing", "platform.compliance", "platform.executive_reports"],
                 "enterprise": ["platform.sso", "platform.white_label", "platform.cicd", "platform.cross_domain_paths",
                                "platform.ticketing", "platform.compliance", "platform.executive_reports", "platform.agency"]},
    "seats": {"free": 2, "essential": 3, "professional": 10, "enterprise": 50},
    # A plan is either a single division tier ("web:professional") or a bundle of division tiers.
    "bundles": {
        "developer": {"name": "Developer", "price_inr_monthly": 3999,
                      "tiers": {"web": "essential", "cloud": "essential", "ai": "essential"},
                      "overrides": {"cloud": {"scans_per_month": 10, "credits_monthly": 20},
                                    "ai": {"scans_per_month": 8, "credits_monthly": 30}}},
        "business": {"name": "Business", "price_inr_monthly": 12999,
                     "tiers": {"web": "professional", "cloud": "professional", "ai": "essential"}},
        "business_plus": {"name": "Business Plus", "price_inr_monthly": 29999,
                          "tiers": {"web": "enterprise", "cloud": "professional", "ai": "professional"}},
        "enterprise_unified": {"name": "Enterprise Unified", "price_inr_monthly": None, "custom": True,
                               "tiers": {"web": "enterprise", "cloud": "enterprise", "ai": "enterprise"}},
    },
    "credit_costs": {"passive_scan": 1, "advanced_web_scan": 5, "authenticated_scan": 8, "api_scan": 5,
                     "autonomous_pentest": 20, "ai_assessment": 3, "ai_redteam": 15, "remediation_agent": 10,
                     "cloud_assessment": 5},
    "trial": {"enabled": True, "days": 14, "tier": "professional", "credits": 300},
    "addons": {
        "web_pentest": {"name": "Web penetration test", "price_inr_min": 7500, "price_inr_max": 25000, "billing": "one_time",
                        "human_delivered": True},
        "api_assessment": {"name": "API security assessment", "price_inr_min": 15000, "price_inr_max": 40000,
                           "billing": "one_time", "human_delivered": True},
        "cloud_assessment": {"name": "Cloud security assessment", "price_inr_min": 15000, "price_inr_max": 50000,
                             "billing": "one_time", "human_delivered": True},
        "ai_redteam": {"name": "AI red-team assessment", "price_inr_min": 20000, "price_inr_max": 60000, "billing": "one_time",
                       "human_delivered": True},
        "human_pentest": {"name": "Human-verified penetration test", "price_inr_min": None, "price_inr_max": None,
                          "billing": "custom", "human_delivered": True},
        "credit_pack_500": {"name": "500 usage credits", "price_inr_min": 2499, "price_inr_max": 2499, "billing": "one_time",
                            "credits": 500},
    },
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS catalog (
  version {ID_PK}, doc TEXT NOT NULL, saved_by TEXT, saved {FLOAT} NOT NULL, note TEXT)
"""


class CatalogError(ValueError):
    pass


def init():
    from . import db
    db.database().script(SCHEMA)


# ------------------------------------------------------------------ validation
def _num(v, name, allow_none=True, minimum=0):
    if v is None and allow_none:
        return
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v < minimum:
        raise CatalogError(f"{name} must be a number >= {minimum}" + (" or null" if allow_none else ""))


def validate(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Raise CatalogError unless `doc` is a complete, internally consistent catalog. Returns a normalized copy."""
    if not isinstance(doc, dict):
        raise CatalogError("catalog must be an object")
    d = copy.deepcopy(doc)
    _num(d.get("annual_discount"), "annual_discount", allow_none=False)
    if d["annual_discount"] >= 0.9:
        raise CatalogError("annual_discount must be below 0.9")
    divs = d.get("divisions")
    if not isinstance(divs, dict) or set(divs) != set(DIVISIONS):
        raise CatalogError(f"divisions must define exactly {', '.join(DIVISIONS)}")
    for div in DIVISIONS:
        if set(divs[div]) != set(TIERS):
            raise CatalogError(f"division {div} must define tiers {', '.join(TIERS)}")
        for t in TIERS:
            tier = divs[div][t]
            _num(tier.get("price_inr_monthly"), f"{div}.{t}.price_inr_monthly")
            caps = tier.get("capabilities")
            if not isinstance(caps, list):
                raise CatalogError(f"{div}.{t}.capabilities must be a list")
            for c in caps:
                if c not in CAPABILITIES or CAPABILITIES[c]["division"] != div:
                    raise CatalogError(f"{div}.{t}: unknown or cross-division capability {c!r}")
            lim = tier.get("limits")
            if not isinstance(lim, dict):
                raise CatalogError(f"{div}.{t}.limits must be an object")
            for k, v in lim.items():
                if k not in LIMITS:
                    raise CatalogError(f"{div}.{t}: unknown limit {k!r}")
                _num(v, f"{div}.{t}.limits.{k}")
        # depth must be monotonic: a higher tier never loses a capability a lower tier has
        for lo, hi in zip(TIERS, TIERS[1:]):
            missing = set(divs[div][lo]["capabilities"]) - set(divs[div][hi]["capabilities"])
            if missing:
                raise CatalogError(f"{div}.{hi} lacks capabilities that {div}.{lo} includes: {', '.join(sorted(missing))}")
    plat = d.get("platform") or {}
    if set(plat) != set(TIERS):
        raise CatalogError("platform must map every tier to a capability list")
    for t, caps in plat.items():
        for c in caps:
            if c not in CAPABILITIES or CAPABILITIES[c]["division"] != "platform":
                raise CatalogError(f"platform.{t}: unknown platform capability {c!r}")
    seats = d.get("seats") or {}
    if set(seats) != set(TIERS):
        raise CatalogError("seats must define every tier")
    for t, v in seats.items():
        _num(v, f"seats.{t}")
    for key, b in (d.get("bundles") or {}).items():
        if not key.replace("_", "").isalnum() or len(key) > 40:
            raise CatalogError(f"bad bundle key {key!r}")
        if not isinstance(b.get("tiers"), dict) or set(b["tiers"]) - set(DIVISIONS):
            raise CatalogError(f"bundle {key}: tiers must map divisions to tiers")
        for div, t in b["tiers"].items():
            if t not in TIERS:
                raise CatalogError(f"bundle {key}: unknown tier {t!r} for {div}")
        _num(b.get("price_inr_monthly"), f"bundle {key}.price_inr_monthly")
        for div, ov in (b.get("overrides") or {}).items():
            if div not in DIVISIONS:
                raise CatalogError(f"bundle {key}: override for unknown division {div!r}")
            for k, v in ov.items():
                if k not in LIMITS:
                    raise CatalogError(f"bundle {key}: unknown limit {k!r}")
                _num(v, f"bundle {key}.overrides.{div}.{k}")
    costs = d.get("credit_costs") or {}
    if set(costs) != set(OPERATIONS):
        raise CatalogError(f"credit_costs must define exactly: {', '.join(OPERATIONS)}")
    for k, v in costs.items():
        _num(v, f"credit_costs.{k}", allow_none=False)
    tr = d.get("trial") or {}
    if tr.get("tier") not in TIERS or not isinstance(tr.get("enabled"), bool):
        raise CatalogError("trial needs enabled (bool) and a valid tier")
    _num(tr.get("days"), "trial.days", allow_none=False, minimum=1)
    _num(tr.get("credits"), "trial.credits", allow_none=False)
    if tr["days"] > 60:
        raise CatalogError("trial.days must be at most 60")
    for key, a in (d.get("addons") or {}).items():
        if a.get("billing") not in ("one_time", "subscription", "custom"):
            raise CatalogError(f"addon {key}: billing must be one_time, subscription or custom")
        _num(a.get("price_inr_min"), f"addon {key}.price_inr_min")
        _num(a.get("price_inr_max"), f"addon {key}.price_inr_max")
        _num(a.get("credits"), f"addon {key}.credits")
    post = d.get("posture")
    if post is not None:
        if not isinstance(post, dict):
            raise CatalogError("posture must be an object")
        for k, v in post.items():
            for kk, vv in (v.items() if isinstance(v, dict) else [(k, v)]):
                _num(vv, f"posture.{kk}", allow_none=False)
        if "k" in post and post["k"] <= 0:
            raise CatalogError("posture.k must be positive")
    if len(json.dumps(d)) > 200_000:
        raise CatalogError("catalog too large")
    return d


# ------------------------------------------------------------------ effective catalog
_cache: Dict[str, Any] = {"doc": None, "version": None, "at": 0.0}


def current() -> Dict[str, Any]:
    """The effective catalog (latest saved version, else defaults). Cached for 10 seconds across requests."""
    if _cache["doc"] is not None and time.time() - _cache["at"] < 10:
        return _cache["doc"]
    from . import store
    row = store.q("SELECT version, doc FROM catalog ORDER BY version DESC LIMIT 1", one=True)
    doc, version = DEFAULT_CATALOG, 0
    if row:
        try:
            doc, version = with_new_capabilities(validate(json.loads(row["doc"]))), row["version"]
        except (CatalogError, ValueError):
            doc, version = DEFAULT_CATALOG, 0  # a corrupt row never takes the platform down
    _cache.update(doc=doc, version=version, at=time.time())
    return doc


def with_new_capabilities(doc: Dict[str, Any]) -> Dict[str, Any]:
    """A catalog saved before a capability existed never mentions it, so no tier would grant it. For capabilities
    absent from *every* tier of a division (an administrator never decided about them), apply the default tiers.
    A capability an administrator removed from some tiers but kept in others is left exactly as saved."""
    for div, tiers in DEFAULT_CATALOG["divisions"].items():
        saved = doc["divisions"].get(div) or {}
        mentioned = {c for t in saved.values() for c in t.get("capabilities", [])}
        for t, tier in tiers.items():
            if t in saved:
                new = [c for c in tier["capabilities"] if c not in mentioned]
                if new:
                    saved[t]["capabilities"] = list(saved[t]["capabilities"]) + new
    return doc


def version() -> int:
    current()
    return _cache["version"] or 0


def save(doc: Dict[str, Any], user_id: Optional[str], note: str = "") -> int:
    from . import store
    clean = validate(doc)
    store.x("INSERT INTO catalog (doc, saved_by, saved, note) VALUES (?,?,?,?)", (json.dumps(clean), user_id, time.time(), note[:200]))
    invalidate()
    return version()


def history(limit: int = 20) -> List[Dict]:
    from . import store
    return store.q("SELECT version, saved_by, saved, note FROM catalog ORDER BY version DESC LIMIT ?", (limit,))


def invalidate():
    _cache.update(doc=None, version=None, at=0.0)


def plan_keys(cat: Optional[Dict] = None) -> List[str]:
    """Every purchasable plan key: bundles plus 'division:tier' singles (free tiers excluded)."""
    cat = cat or current()
    singles = [f"{d}:{t}" for d in DIVISIONS for t in TIERS if t != "free"]
    return list(cat["bundles"]) + singles


def plan_tiers(plan_key: str, cat: Optional[Dict] = None) -> Optional[Dict[str, str]]:
    """Division tiers granted by a plan key, or None if unknown."""
    cat = cat or current()
    if plan_key in cat["bundles"]:
        b = cat["bundles"][plan_key]
        return {d: b["tiers"].get(d, "free") for d in DIVISIONS}
    if ":" in plan_key:
        div, t = plan_key.split(":", 1)
        if div in DIVISIONS and t in TIERS:
            return {d: (t if d == div else "free") for d in DIVISIONS}
    return None


def plan_price(plan_key: str, cat: Optional[Dict] = None) -> Optional[float]:
    cat = cat or current()
    if plan_key in cat["bundles"]:
        return cat["bundles"][plan_key].get("price_inr_monthly")
    tiers = plan_tiers(plan_key, cat)
    if not tiers:
        return None
    div = plan_key.split(":", 1)[0]
    return cat["divisions"][div][tiers[div]]["price_inr_monthly"]


def plan_name(plan_key: str, cat: Optional[Dict] = None) -> str:
    cat = cat or current()
    if plan_key in cat["bundles"]:
        return cat["bundles"][plan_key]["name"]
    if ":" in plan_key:
        d, t = plan_key.split(":", 1)
        return f"{ {'web': 'Web', 'cloud': 'Cloud', 'ai': 'AI'}.get(d, d)} {t.capitalize()}".strip()
    return {"free": "Free", "unlimited": "Self-hosted", "trial": "Professional trial"}.get(plan_key, plan_key)


def public(cat: Optional[Dict] = None) -> Dict[str, Any]:
    """What the pricing page may show: the commercial catalog plus capability metadata, with every capability's
    real implementation status, so unimplemented functionality is never advertised as available."""
    cat = cat or current()
    return {"currency": cat["currency"], "annual_discount": cat["annual_discount"], "divisions": cat["divisions"],
            "platform": cat["platform"], "seats": cat["seats"], "bundles": cat["bundles"], "credit_costs": cat["credit_costs"],
            "operations": OPERATIONS, "limits": LIMITS, "trial": cat["trial"], "addons": cat["addons"],
            "capabilities": CAPABILITIES, "version": version()}
