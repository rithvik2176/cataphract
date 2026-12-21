"""API security testing (OWASP API Security Top 10 2023)."""
from __future__ import annotations

import time
import traceback
from typing import Dict, List

import httpx

from ..net import BudgetExceeded, ScanCancelled, TargetError

API_CATALOG: List[Dict] = [
    {"id": "API1", "name": "Broken Object Level Authorization", "tests": ["Cross-identity object access using learned ownership", "Sequential identifier enumeration (single identity)"],
     "not_assessable": ["Objects not discoverable from any identity's own responses"]},
    {"id": "API2", "name": "Broken Authentication", "tests": ["Protected operations called without credentials", "JWT alg:none acceptance", "JWT signature tampering"],
     "not_assessable": ["Credential recovery and MFA flows"]},
    {"id": "API3", "name": "Broken Object Property Level Authorization", "tests": ["Sensitive properties in responses (excessive data exposure)", "Mass assignment of privileged properties (write tests)"],
     "not_assessable": ["Field-level write rules for properties not exposed in responses"]},
    {"id": "API4", "name": "Unrestricted Resource Consumption", "tests": ["Rate limiting on burst", "Unbounded page-size parameters"],
     "not_assessable": ["Cost of downstream calls (SMS, e-mail, compute)"]},
    {"id": "API5", "name": "Broken Function Level Authorization", "tests": ["Administrative operations invoked by non-admin identities"],
     "not_assessable": ["Privileged functions without recognisable naming"]},
    {"id": "API6", "name": "Unrestricted Access to Sensitive Business Flows", "tests": [],
     "not_assessable": ["Business-flow abuse (automation of purchases, sign-ups, reservations)"]},
    {"id": "API7", "name": "Server Side Request Forgery", "tests": ["URL-like parameters probed with loopback and metadata targets"],
     "not_assessable": ["Blind SSRF without error feedback (needs out-of-band callback)"]},
    {"id": "API8", "name": "Security Misconfiguration", "tests": ["SQL injection in path/query parameters", "CORS origin reflection", "Verbose error responses / stack traces", "Cleartext transport"],
     "not_assessable": ["Gateway and infrastructure hardening"]},
    {"id": "API9", "name": "Improper Inventory Management", "tests": ["Undocumented older API versions", "Non-production hosts in specification", "Deprecated operations still live", "Public specification exposure"],
     "not_assessable": ["APIs on hosts not provided as targets"]},
    {"id": "API10", "name": "Unsafe Consumption of APIs", "tests": [], "not_assessable": ["Validation of data received from third-party APIs"]},
]
for c in API_CATALOG:
    c["title"] = f"{c['id']}:2023 – {c['name']}"
    c["description"] = c["name"]
API_MODULES = [c["id"] for c in API_CATALOG]


async def run_api_scan(scan) -> None:
    """Executed by Scan.run() for kind == 'api'. Raises TargetError on fatal problems."""
    from ..checks.base import ScanContext
    from ..net import SafeClient, normalize_target, validate_url
    from . import spec as specmod
    from .engine import ApiTester, Identity

    opts = scan.cfg.api
    scan.phase = "validating"
    url = normalize_target(scan.target)
    scan.target = url
    info = await validate_url(url)
    scan.target_info = {"host": info["host"], "ips": info["ips"], "port": info["port"], "scheme": info["scheme"]}
    scan.log(f"Resolved {info['host']} → {', '.join(info['ips'])}")
    scan.client = SafeClient(url, scan.cfg, scan.cancel_event, on_response=scan._passive)
    ctx = ScanContext(scan, scan.client, scan.cfg, url)
    scan.ctx = ctx
    scan.progress = 3

    scan.phase = "fingerprinting"
    try:
        base = await scan.client.request("GET", url, send_cookies=False)
    except httpx.HTTPError as e:
        raise TargetError(f"API base URL unreachable: {type(e).__name__}")
    ctx.baseline = base
    scan.target_info.update({"final_url": base.url, "status": base.status, "server": base.h("server"), "powered_by": base.h("x-powered-by"),
                             "content_type": base.content_type, "title": "API"})

    # ---- specification
    doc, source = None, ""
    try:
        doc, source = await _load_spec(ctx, opts, url, specmod)
    except specmod.SpecError as e:
        raise TargetError(str(e))
    try:
        spec = specmod.build(doc, source)
    except (specmod.SpecError, AttributeError, TypeError) as e:
        raise TargetError(f"Specification could not be processed: {e}")
    scan.log(f"Loaded {spec.title} {spec.version} (OpenAPI {spec.spec_version}, {source}): {len(spec.operations)} operations")
    from .. import coverage, identity_login

    def note(why):
        coverage.note(scan.extra, "Authorization tests", why)
    ready, live = await identity_login.prepare(opts.identities, scan.client, url, scan.cfg, scan.log, note)
    try:
        return await _test(scan, ctx, spec, url, [Identity(i.name, i.role, i.headers, getattr(i, "live", None)) for i in ready], opts)
    finally:
        signed = await identity_login.finish(live, note)
        if signed:
            scan.extra["identity_logins"] = signed


async def _load_spec(ctx, opts, url, specmod):
    doc, source = None, ""
    if opts.spec_text:
        doc, source = specmod.parse_text(opts.spec_text), "uploaded"
    elif opts.spec_url:
        r = await ctx.get(opts.spec_url, send_cookies=False)
        if not r or r.status != 200:
            raise TargetError(f"Could not download the specification from {opts.spec_url}")
        doc, source = specmod.parse_text(r.text), f"url {opts.spec_url}"
    else:
        origin = ctx.origin
        prefix = url.rstrip("/")
        for p in specmod.DISCOVERY_PATHS:
            for cand in dict.fromkeys([prefix + p, origin + p]):
                r = await ctx.get(cand, send_cookies=False, follow_redirects=False)
                if r and r.status == 200:
                    try:
                        doc, source = specmod.parse_text(r.text), f"discovered {cand}"
                        break
                    except specmod.SpecError:
                        continue
            if doc:
                break
        if not doc:
            raise TargetError("No OpenAPI/Swagger specification found. Upload one or provide its URL.")
    return doc, source


async def _test(scan, ctx, spec, url, identities, opts):
    from .engine import ApiTester
    tester = ApiTester(ctx, spec, url, identities, opts.allow_write_tests)
    scan.progress = 10

    scan.phase = "crawling"
    scan.log(f"Learning object ownership for {len(identities)} identit{'y' if len(identities) == 1 else 'ies'}")
    await tester.learn()
    scan.progress = 25

    scan.phase = "testing"
    steps = [("API1", tester.api1_bola), ("API2", tester.api2_auth), ("API3", tester.api3_properties), ("API4", tester.api4_resources),
             ("API5", tester.api5_functions), ("API7", tester.api7_ssrf), ("API8", tester.api8_misconfig), ("API9", tester.api9_inventory)]
    selected = [s for s in steps if s[0] in scan.cfg.modules]
    for i, (mid, fn) in enumerate(selected):
        if scan.cancel_event.is_set():
            raise ScanCancelled()
        mod = scan.modules[mid]
        mod.update(status="running", started=time.time())
        ctx.current_module = mid
        scan.log(f"Running {mid}", module=mid)
        try:
            await fn()
            mod["status"] = "completed"
        except ScanCancelled:
            mod["status"] = "cancelled"
            raise
        except BudgetExceeded:
            mod.update(status="partial", error="Request budget exhausted")
            scan.client.max += 40
        except Exception as e:
            mod.update(status="failed", error=f"{type(e).__name__}: {e}")
            scan.log(f"Module {mid} failed: {traceback.format_exc()[-600:]}", "error", module=mid)
        mod["finished"] = time.time()
        scan.progress = 25 + 73 * (i + 1) / max(1, len(selected))
        scan.persist()
    ctx.current_module = ""
    if "API9" in scan.cfg.modules:
        from . import drift
        try:
            await drift.run(scan, ctx, tester, spec)
        except (ScanCancelled, BudgetExceeded):
            raise
        except Exception as e:  # drift is supplementary: never fail the scan over it
            scan.log(f"Schema drift comparison skipped: {type(e).__name__}", "warn")
    tester.not_assessable()
    for mid in ("API6", "API10"):
        if mid in scan.modules and scan.modules[mid]["status"] == "pending":
            scan.modules[mid]["status"] = "completed"
    scan.site_summary = {"api": spec.summary(), "operations": [o.to_dict() for o in spec.operations],
                         "identities": [{"name": i.name, "role": i.role, "headers": sorted(i.headers),
                                         "owned_ids": sum(len(v) for v in tester.owned[i.name].values())} for i in identities],
                         "write_tests": opts.allow_write_tests}
    scan.phase = "reporting"
    scan.progress = 99
