"""Regenerate docs/reference/api.md and docs/reference/plans.md from the running code.

    cd backend && ..\\.venv\\Scripts\\python ..\\docs\\generate_reference.py

Everything in those two files comes from the application itself: the FastAPI routes (method, path, request body
models, query parameters), the role each handler requires, the plan capability it checks, the CI key allow-list and
the product catalog. Re-run it after changing routes or the catalog; CI-style check: `--check` exits 1 if the files
are out of date.
"""
from __future__ import annotations

import importlib
import inspect
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("CATAPHRACT_DATA_DIR", tempfile.mkdtemp(prefix="cataphract-docs-"))

from fastapi.routing import APIRoute  # noqa: E402

from app import api_keys, catalog, store  # noqa: E402
from app.main import app  # noqa: E402

store.init()
OUT = ROOT / "docs" / "reference"

AREAS = [  # (module suffix, title, intro)
    ("api_auth", "Accounts, organizations and members", "Sign-up, sign-in, organization switching, members and roles, organization settings and the audit log."),
    ("api_sso", "Single sign-on (OIDC)", "Per-organization OIDC configuration and the sign-in flow."),
    ("main", "Scans, findings and reports", "Start and manage web, API and AI-application scans; retest findings; download reports."),
    ("api_assets", "Assets, posture, graph and compliance", "The asset inventory, the posture score, the unified attack graph, compliance evidence and scan profiles."),
    ("api_asm", "Attack surface management", "Verified domains, subdomain and service discovery."),
    ("api_cloud", "Cloud security (AWS)", "Read-only AWS account connections, assessments and schedules."),
    ("api_agents", "Autonomous agent runs", "Multi-agent assessments with budgets and human approvals."),
    ("api_pentest", "Attack-path validation", "Chaining a scan's proven findings into evidence-backed attack paths."),
    ("api_intel", "Threat intelligence and dependencies", "KEV/EPSS/OSV feeds, CVE lookup and repository dependency scans."),
    ("api_repos", "Repositories", "GitHub/GitLab/local repositories, branches, access review and remediation policy."),
    ("api_remediation", "Remediation", "Fix jobs: analysis, verified patches, approval and delivery."),
    ("api_monitoring", "Monitoring and alerts", "Scheduled re-scans, finding lifecycle and alert channels."),
    ("api_keys", "API keys and the CI/CD gate", "Organization keys for pipelines and the pass/fail gate."),
    ("api_v1", "CLI API (v1) and CLI devices", "The versioned API the `cataphract` CLI uses: device sign-in (RFC 8628), "
     "token refresh and revocation, and console management of signed-in CLI devices."),
    ("api_ticketing", "Ticketing", "GitHub Issues, Jira and Linear."),
    ("api_agency", "Agency, branding and executive reports", "Client organizations, white-label branding and the management summary."),
    ("api_billing", "Plans, credits and billing", "The public catalog, the organization's plan and credits, trials, checkout and webhooks."),
    ("api_admin", "Platform administration", "Operator-only endpoints for accounts listed in CATAPHRACT_PLATFORM_ADMINS."),
]
SKIP = {"/{slug}", "/{path:path}", "/docs/{guide}"}


def _routes(rs):
    for r in rs:
        if type(r).__name__ == "_IncludedRouter":
            yield from _routes(r.original_router.routes)
        elif isinstance(r, APIRoute):
            yield r


def _sig(fn):
    try:
        return inspect.signature(fn, eval_str=True)
    except Exception:
        return inspect.signature(fn)


def _tname(t) -> str:
    s = getattr(t, "__name__", None) if not getattr(t, "__args__", None) else None
    s = s or str(t)
    s = s.replace("typing.", "").replace("app.models.", "").replace("app.api_agents.", "").replace("NoneType", "None")
    return re.sub(r"<class '([\w.]+)'>", r"\1", s)


def _fields(model, prefix="") -> list:
    rows = []
    for k, f in model.model_fields.items():
        t = f.annotation
        default = "required" if f.is_required() else repr(f.get_default(call_default_factory=True))
        if len(default) > 60:
            default = default[:57] + "..."
        rows.append((prefix + k, _tname(t), default))
        if hasattr(t, "model_fields"):
            rows += _fields(t, prefix + k + ".")
        for a in getattr(t, "__args__", ()) or ():
            if hasattr(a, "model_fields"):
                rows += _fields(a, prefix + k + "[].")
    return rows


def _access(r, src: str, module: str) -> str:
    if module == "api_admin":
        return "platform admin"
    from app import cli_auth
    s = re.findall(r"scoped\(request,\s*\"(\w+)\"\)", src)
    if s:
        return f"`{cli_auth.SCOPES[s[0]]}` or above; CLI devices need the `{s[0]}` scope"
    if "session_only(request)" in src:
        return "signed-in console session" + (" (`admin` or above)" if 'p.can("admin")' in src else "")
    m = re.findall(r"require\(request(?:,\s*\"(\w+)\")?\)", src)
    if m:
        return f"`{m[0] or 'viewer'}` or above"
    if r.path in ("/api/billing/stripe/webhook", "/api/billing/razorpay/webhook"):
        return "public; provider signature required"
    return "public"


def _key_ok(method: str, path: str) -> bool:
    sample = re.sub(r"\{[^}]+\}", "abcdef1234567890", path).replace(".abcdef1234567890", ".json")
    return any(m == method and rx.match(sample) for m, rx in api_keys.ALLOWED)


def api_md() -> str:
    by_area = {a[0]: [] for a in AREAS}
    for r in _routes(app.routes):
        if r.path in SKIP:
            continue
        mod = r.endpoint.__module__.split(".")[-1]
        by_area.setdefault(mod, []).append(r)
    out = ["# API reference", "",
           "> Generated from the application by `docs/generate_reference.py`. Do not edit by hand.", "",
           "Base URL: your Cataphract address, for example `https://cataphract.example.com`. All request and response "
           "bodies are JSON unless stated otherwise.", "",
           "**Authentication.** Browser sessions use the `cataphract_session` cookie set by `POST /api/auth/login`; every "
           "state-changing request with a session must also send the header `X-Cataphract-CSRF: 1`. Pipelines use an "
           "organization API key, `Authorization: Bearer ctph_<id>_<secret>`, which works only on the endpoints marked "
           "**API key** below. See [Integrations](../integrations.md). The `cataphract` CLI signs in through the device "
           "flow below and sends personal tokens, `Authorization: Bearer ctpa_<id>_<secret>`, which work only on "
           "`/api/v1` endpoints and only within the scopes approved for that device.", "",
           "**Roles.** `viewer` < `member` < `admin` < `owner`. \"`member` or above\" means viewers get 403.", "",
           "**Plan gates.** Endpoints marked with a capability return **402** when the organization's plan doesn't include "
           "it (the message names the tier that does) and **501** if the capability isn't implemented on this instance. "
           "Self-hosted instances with billing off have every implemented capability.", "",
           "**Errors** are `{\"detail\": \"...\"}` with the usual status codes: 400 invalid input, 401 not signed in, "
           "403 not allowed, 404 not found (also used for other organizations' objects), 409 conflict, 422 schema error, "
           "429 rate limited (with `Retry-After`).", "", "## Contents", ""]
    for key, title, _ in AREAS:
        if by_area.get(key):
            out.append(f"- [{title}](#{re.sub(r'[^a-z0-9 -]', '', title.lower()).replace(' ', '-')})")
    out.append("")
    for key, title, intro in AREAS:
        rs = by_area.get(key) or []
        if not rs:
            continue
        out += [f"## {title}", "", intro, ""]
        for r in rs:
            method = sorted(r.methods - {"HEAD"})[0]
            try:
                src = inspect.getsource(r.endpoint)
            except (OSError, TypeError):
                src = ""
            # Plan checks that live in a service function the handler calls count as the handler's own.
            for svc, fn in set(re.findall(r"\b(\w+_service)\.(\w+)\b", src)):
                try:
                    src += "\n" + inspect.getsource(getattr(importlib.import_module(f"app.services.{svc}"), fn))
                except (ImportError, AttributeError, OSError, TypeError):
                    pass
            caps =sorted(set(re.findall(r"require\([^)]*?\"((?:web|cloud|ai|platform)\.[a-z_]+)\"", src)))
            doc = (inspect.getdoc(r.endpoint) or "").split("\n\n")[0].replace("\n", " ")
            out += [f"### `{method} {r.path}`", ""]
            if doc:
                out += [doc, ""]
            meta = [f"Access: {_access(r, src, key)}"]
            if caps:
                meta.append("Plan: " + ", ".join(f"`{c}`" for c in caps))
            if _key_ok(method, r.path):
                meta.append("**API key** allowed")
            if r.status_code and r.status_code != 200:
                meta.append(f"Success: {r.status_code}")
            out += [" · ".join(meta), ""]
            body = query = None
            for p in _sig(r.endpoint).parameters.values():
                if hasattr(p.annotation, "model_fields"):
                    body = p.annotation
            query = [p for p in _sig(r.endpoint).parameters.values()
                     if p.name not in ("request", "response") and not hasattr(p.annotation, "model_fields")
                     and "{" + p.name + "}" not in r.path and "{" + p.name + ":" not in r.path]
            if query:
                out += ["Query parameters: " + ", ".join(
                    f"`{p.name}`" + (f" (default `{p.default}`)" if p.default is not inspect.Parameter.empty else "") for p in query), ""]
            if body:
                out += ["| Body field | Type | Default |", "|---|---|---|"]
                out += [f"| `{n}` | `{t}` | {'**required**' if d == 'required' else '`' + d.replace('|', '/') + '`'} |" for n, t, d in _fields(body)]
                out.append("")
    return "\n".join(out).rstrip() + "\n"


def inr(v):
    return "custom" if v is None else ("Free" if v == 0 else f"₹{v:,}")


def plans_md() -> str:
    cat = catalog.current()
    caps = catalog.CAPABILITIES
    tiers = ["free", "essential", "professional", "enterprise"]
    out = ["# Plans, capabilities and credits", "",
           "> Generated from the product catalog by `docs/generate_reference.py`. Platform admins can edit the catalog at "
           "runtime, so a live instance may differ; `GET /api/catalog` is always authoritative.", "",
           f"Prices are in {cat['currency']} per month, before tax. Annual billing takes {int(cat['annual_discount'] * 100)}% off.",
           "Plans are bought per **division** (Web, Cloud, AI) or as a **bundle**. Platform features follow the highest tier "
           "the organization holds in any division.", "", "## Division plans", ""]
    for div, label in (("web", "Web & API security"), ("cloud", "Cloud security (AWS)"), ("ai", "AI application security")):
        d = cat["divisions"][div]
        out += [f"### {label}", "", "| | " + " | ".join(t.title() for t in tiers) + " |", "|---" * (len(tiers) + 1) + "|",
                "| Price | " + " | ".join(inr(d[t]["price_inr_monthly"]) for t in tiers) + " |"]
        limit_keys = list(d["free"]["limits"])
        for lk in limit_keys:
            vals = []
            for t in tiers:
                v = d[t]["limits"].get(lk)
                vals.append("unlimited" if v is None and lk != "monitor_min_interval_minutes" else
                            ("—" if v is None else (f"{v // 1440} days" if lk == "monitor_min_interval_minutes" and v >= 1440 else
                                                    f"{v} min" if lk == "monitor_min_interval_minutes" else str(v))))
            out.append(f"| {lk.replace('_', ' ').capitalize()} | " + " | ".join(vals) + " |")
        out.append("")
        all_caps = []
        for t in tiers:
            for c in d[t]["capabilities"]:
                if c not in all_caps:
                    all_caps.append(c)
        out += ["| Capability | " + " | ".join(t.title() for t in tiers) + " |", "|---" * (len(tiers) + 1) + "|"]
        for c in all_caps:
            info = caps.get(c, {})
            mark = "" if info.get("implemented", True) else " *(not yet available)*"
            out.append(f"| **{info.get('label', c)}**{mark}<br>`{c}`: {info.get('detail', '')} | " +
                       " | ".join("✓" if c in d[t]["capabilities"] else "" for t in tiers) + " |")
        out.append("")
    out += ["## Platform features", "", "| Capability | " + " | ".join(t.title() for t in tiers) + " |", "|---" * (len(tiers) + 1) + "|"]
    pcaps = []
    for t in tiers:
        for c in cat["platform"][t]:
            if c not in pcaps:
                pcaps.append(c)
    for c in pcaps:
        info = caps.get(c, {})
        mark = "" if info.get("implemented", True) else " *(not yet available)*"
        out.append(f"| **{info.get('label', c)}**{mark}<br>`{c}`: {info.get('detail', '')} | " +
                   " | ".join("✓" if c in cat["platform"][t] else "" for t in tiers) + " |")
    out += ["", "Seats included: " + ", ".join(f"{t.title()} {n}" for t, n in cat["seats"].items()) + ".", "", "## Bundles", "",
            "| Bundle | Price | Web | Cloud | AI |", "|---|---|---|---|---|"]
    for k, b in cat["bundles"].items():
        out.append(f"| {b['name']} (`{k}`) | {inr(b.get('price_inr_monthly'))} | " + " | ".join(b["tiers"].get(x, "—").title() for x in ("web", "cloud", "ai")) + " |")
    out += ["", "## Credits", "",
            "Each plan includes monthly credits. Operations that cost real compute spend them; the cost is shown before "
            "anything starts, nothing runs past the balance, and a job that fails to start is refunded. Credits reset each "
            "calendar month.", "", "| Operation | Credits |", "|---|---|"]
    out += [f"| {k.replace('_', ' ').capitalize()} (`{k}`) | {v} |" for k, v in cat["credit_costs"].items()]
    t = cat["trial"]
    out += ["", "## Trial", "",
            f"A {t['days']}-day **{t['tier'].title()}** trial across all divisions with {t['credits']} credits, once per "
            "organization, e-mail address and network (abuse limits apply). It needs no payment details and ends on its "
            "own; nothing is charged.", "", "## Add-on services", "",
            "Human-delivered services, quoted per engagement:", "", "| Service | Indicative price |", "|---|---|"]
    for k, a in cat["addons"].items():
        lo, hi = a.get("price_inr_min"), a.get("price_inr_max")
        out.append(f"| {a['name']} | " + ("on request" if lo is None else f"₹{lo:,}–₹{hi:,}") + " |")
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    files = {OUT / "api.md": api_md(), OUT / "plans.md": plans_md()}
    if "--check" in sys.argv:
        stale = [p.name for p, s in files.items() if not p.exists() or p.read_text(encoding="utf-8") != s]
        print("out of date: " + ", ".join(stale) if stale else "reference docs are current")
        return 1 if stale else 0
    for p, s in files.items():
        p.write_bytes(s.encode("utf-8"))
        print(f"wrote {p.relative_to(ROOT)} ({len(s.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
