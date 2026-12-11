"""Autonomous assessment workflow: nine specialised agents over one shared state.

  1 Reconnaissance       validate scope, fingerprint, configuration checks, discover API specifications
  2 Application Mapping  crawl (and render in a browser when available) into the shared site map
  3 Authentication       session, login and access-control checks on that map
  4 API Testing          OWASP API Top 10 on a discovered or supplied specification, with the supplied identities
  5 Injection            injection and exception-handling tests on the mapped parameters
  6 Business Logic       design checks, opt-in upload tests, and customer workflows (step skipping, value tampering)
  7 Exploitation Validation  re-exploits proven findings into attack paths (high-impact steps need approval)
  8 Vulnerability Analyst    dedupes and correlates across engines and assigns evidence-based confidence
  9 Reporting            writes the report: headline, top risks, attack paths, coverage and what was not tested

Agents share one crawl, one finding set and one request budget (no agent repeats another's test). Every action is a
traced step (runtime.py). The planner only schedules agents for which recon produced evidence or the customer
supplied input, and records why each was skipped. AI is never the source of truth: every finding comes from a
deterministic check with evidence.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Dict, List, Optional

from .. import background, store
from . import logic, runtime

log = logging.getLogger("cataphract.agents")

AGENTS = [
    ("recon", "Reconnaissance Agent", "Validates scope, fingerprints the stack, runs configuration checks and looks for API specifications."),
    ("mapping", "Application Mapping Agent", "Builds the shared inventory of pages, forms, parameters and endpoints."),
    ("auth", "Authentication Testing Agent", "Tests login, session handling and access control on the mapped application."),
    ("api", "API Testing Agent", "Runs OWASP API Top 10 tests, including cross-user BOLA/BFLA with supplied identities."),
    ("injection", "Injection Testing Agent", "Tests mapped parameters for SQL, command, template and script injection."),
    ("logic", "Business Logic Testing Agent", "Checks design controls and replays customer workflows for step skipping and value tampering."),
    ("validation", "Exploitation Validation Agent", "Re-exploits proven findings and chains them into evidence-backed attack paths."),
    ("analyst", "Vulnerability Analyst", "Deduplicates and correlates findings across engines and assigns evidence-based confidence."),
    ("reporting", "Reporting Agent", "Produces the assessment report, including coverage and what was not tested."),
]
AGENT_NAMES = {k: n for k, n, _ in AGENTS}
MODULE_AGENT = {"A01": "auth", "A07": "auth", "A05": "injection", "A10": "injection", "A06": "logic",
                "A02": "recon", "A03": "recon", "A04": "recon", "A08": "recon", "A09": "recon"}
SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api/openapi.json", "/api-docs", "/swagger/v1/swagger.json")
_tasks: Dict[str, asyncio.Event] = {}


def start(org_id: str, run_id: str):
    from .. import taskqueue
    if taskqueue.distributed():
        taskqueue.enqueue("agent_run", org_id, run_id, {})
    else:
        background.spawn(execute(org_id, run_id))


def _headers(run: runtime.Run) -> Dict[str, str]:
    cid = run.options.get("headers_cred")
    if not cid:
        return {}
    from ..security import get_secret
    raw = get_secret(run.org_id, cid)
    return json.loads(raw) if raw else {}


async def _await_scan(run: runtime.Run, scan):
    from ..orchestrator import get_manager
    while not scan.done.is_set():
        try:
            run.check()
        except (runtime.Cancelled, runtime.BudgetSpent):
            get_manager().cancel(scan.id)
            raise
        try:
            await asyncio.wait_for(scan.done.wait(), timeout=2)
        except asyncio.TimeoutError:
            pass
    return scan.snapshot(full=True)


async def _recon(run: runtime.Run, headers: Dict[str, str]) -> Dict:
    from ..models import ScanConfig
    from ..net import SafeClient, normalize_target, validate_url
    url = normalize_target(run.target)
    info = await validate_url(url)
    client = SafeClient(url, ScanConfig(max_requests=60, concurrency=2, timeout_s=10), run.cancel)
    try:
        base = await client.request("GET", url, headers=headers)
        specs = []
        for p in SPEC_PATHS:
            r = await client.request("GET", url.rstrip("/") + p, headers=headers, follow_redirects=False, max_body=500_000)
            if r.status == 200 and ('"openapi"' in r.text[:2000] or '"swagger"' in r.text[:2000]):
                specs.append(r.url)
                break
    finally:
        await client.close()
    facts = {"url": url, "host": info["host"], "ips": info["ips"], "status": base.status, "server": base.h("server"),
             "powered_by": base.h("x-powered-by"), "api_spec": specs[0] if specs else run.options.get("api_spec_url"),
             "login_hint": "password" in (base.text or "").lower()}
    run.state["facts"].update(facts)
    run.save_state()
    return {**facts, "_summary": {k: facts[k] for k in ("status", "server", "powered_by", "api_spec")}}


def _plan(run: runtime.Run, caps: set) -> List[Dict]:
    f, o = run.state["facts"], run.options
    plan = []

    def add(agent, run_it, why):
        plan.append({"agent": agent, "name": AGENT_NAMES[agent], "run": bool(run_it), "why": why})
    add("recon", True, "Always: scope validation and configuration checks.")
    add("mapping", True, "Always: every other agent works from the shared map.")
    add("auth", True, "Session/access-control checks" + (" with the supplied test session." if o.get("has_session") else " (anonymous)."))
    add("injection", True, "Injection tests on every mapped parameter.")
    add("api", bool(f.get("api_spec")), f"API specification at {f['api_spec']}." if f.get("api_spec") else
        "Skipped: no OpenAPI/Swagger specification found or supplied.")
    add("logic", True, "Design checks" + (f"; {len(o.get('workflows') or [])} customer workflow(s) after approval." if o.get("workflows")
                                        else "; no workflows supplied, so step-skipping and tampering tests are not run."))
    add("validation", "web.autonomous_pentest" in caps, "Re-exploits confirmed findings into attack paths." if "web.autonomous_pentest" in caps
        else "Skipped: attack-path validation is not in the plan.")
    add("analyst", True, "Correlation and confidence across engines.")
    add("reporting", True, "Report and coverage statement.")
    return plan


async def execute(org_id: str, run_id: str):
    from .. import entitlements
    from ..models import ScanConfig
    from ..orchestrator import Scan, get_manager
    row = store.q("SELECT * FROM agent_runs WHERE id=? AND org_id=?", (run_id, org_id), one=True)
    if not row or row["status"] != "queued":
        return
    run = runtime.Run(row)
    _tasks[run_id] = run.cancel
    run.set(status="running", started=time.time())
    status, error = "completed", None
    headers = _headers(run)
    o = run.options
    try:
        caps = set(entitlements.entitlements(org_id)["capabilities"])
        await run.tool("recon", "scope+fingerprint", run.target, lambda: _recon(run, headers))
        plan = _plan(run, caps)
        run.set(plan=plan)
        run.note("recon", "planner", "build testing plan", {"run": [p["agent"] for p in plan if p["run"]],
                                                            "skipped": {p["agent"]: p["why"] for p in plan if not p["run"]}})

        # ---- checkpoints, requested together so one admin decision unblocks the run
        writes_ok = hi_ok = False
        pending = []
        if o.get("allow_writes"):
            pending.append(("writes", run.request_approval(
                "write_tests", "Submit forms, upload inert test files and replay the supplied workflows (creates data on the target).")))
        hi_flags = [k for k in ("allow_token_forgery", "allow_command_execution", "allow_cloud_credential_access") if o.get(k)]
        if hi_flags:
            pending.append(("high", run.request_approval("high_impact_validation", "High-impact validation steps: " + ", ".join(hi_flags))))
        for kind, aid in pending:
            ok = await run.wait_approval(aid)
            run.note("validation" if kind == "high" else "logic", "approval", aid, {"approved": ok})
            writes_ok = writes_ok or (kind == "writes" and ok)
            hi_ok = hi_ok or (kind == "high" and ok)

        # ---- mapping + auth + injection + logic + recon config checks on ONE shared crawl
        from ..models import ApiIdentity
        from ..scan_gate import web_features
        features = web_features(org_id)
        # The run's identities also drive the web scan's attack simulation (when the plan includes it).
        sim_idents: List = []
        if "web.attack_simulation" in features:
            secret_ids = _identity_headers(run)
            for meta_ident in o.get("identities_meta") or []:
                ident = ApiIdentity(**meta_ident)
                ident.headers = secret_ids.get(ident.name, {})
                sim_idents.append(ident)
        cfg = ScanConfig(max_pages=int(o.get("max_pages", 60)), max_requests=int(o.get("max_requests", 3000)), max_depth=3,
                         custom_headers=headers, submit_forms=writes_ok, concurrency=4, identities=sim_idents[:5])
        tools = [t for t in ("nuclei", "browser") if t in (o.get("tools") or [])]
        scan = Scan(run.target, cfg, org_id, row["created_by"] or "", meta={"asset_id": row["asset_id"], "division": "web",
                                                                              "profile": "autonomous", "credits": 0, "tools": tools,
                                                                              "features": features})
        open_steps: Dict[str, int] = {}

        def crawled(site):
            run.note("mapping", "crawler", run.target, {"pages": len(site.pages), "forms": len(site.forms),
                                                        "parameterised_urls": len(site.param_urls), "api_endpoints": len(site.js_endpoints)})

        def mstart(mid):
            open_steps[mid] = run.step(MODULE_AGENT.get(mid, "recon"), f"module {mid}", f"{scan.modules[mid]['name']} on the shared map")

        def mdone(mid, mod):
            seq = open_steps.pop(mid, None)
            if seq:
                run.done(seq, {"findings": mod["findings"], "status": mod["status"], "error": mod.get("error")},
                         "completed" if mod["status"] in ("completed", "partial") else "failed")
        scan.hooks = {"crawled": crawled, "module_start": mstart, "module_done": mdone}
        get_manager().run_local(scan)
        run.state["scans"]["web"] = scan.id
        run.save_state()
        web = await _await_scan(run, scan)
        run.note("mapping", "web assessment", scan.id, {"status": web["status"], "requests": web.get("requests"),
                                                        "findings": len(web.get("findings", []))})

        # ---- API agent
        api_doc = None
        if run.state["facts"].get("api_spec"):
            from ..models import ApiIdentity, ApiOptions
            idents = [ApiIdentity(**i) for i in (o.get("identities_meta") or [])]
            secret_ids = _identity_headers(run)
            for i in idents:
                i.headers = secret_ids.get(i.name, {})
            acfg = ScanConfig(max_requests=int(o.get("max_requests", 3000)) // 2, custom_headers=headers,
                              api=ApiOptions(spec_url=run.state["facts"]["api_spec"], identities=idents))
            ascan = Scan(run.target, acfg, org_id, row["created_by"] or "", meta={"asset_id": row["asset_id"], "division": "web",
                                                                                   "profile": "autonomous_api", "credits": 0,
                                                                                   "features": features})
            seq = run.step("api", "api assessment", run.state["facts"]["api_spec"])
            get_manager().run_local(ascan)
            run.state["scans"]["api"] = ascan.id
            run.save_state()
            api_doc = await _await_scan(run, ascan)
            run.done(seq, {"status": api_doc["status"], "findings": len(api_doc.get("findings", [])),
                           "operations": len((api_doc.get("site") or {}).get("operations", []))})

        # ---- business-logic workflows
        logic_findings: List[Dict] = []
        wfs = o.get("workflows") or []
        if wfs and writes_ok:
            from ..net import SafeClient
            client = SafeClient(run.target, ScanConfig(max_requests=200, concurrency=1, timeout_s=15), run.cancel)
            try:
                for wf in wfs:
                    async def one(wf=wf):
                        res = await logic.test_workflow(client, wf, headers, lambda **kw: logic_findings.append(kw))
                        return {**res, "_summary": res}
                    await run.tool("logic", "workflow replay", wf["name"], one)
            finally:
                await client.close()
        elif wfs:
            run.note("logic", "workflow replay", f"{len(wfs)} workflow(s)", {"skipped": "write tests were not approved"}, status="skipped")
        run.state["findings"]["logic"] = logic_findings
        run.save_state()

        # ---- exploitation validation
        paths = None
        if "web.autonomous_pentest" in caps and any(f["status"] == "confirmed" for f in web.get("findings", [])):
            from .. import db, pentest
            sdoc = db.get(scan.id, org_id)
            opts = {"max_requests": 1500, **{k: True for k in hi_flags if hi_ok}}
            pid = pentest.create(org_id, sdoc, row["created_by"] or "", opts, headers)
            if pid:
                run.state["pentest"] = pid
                run.save_state()

                async def validate():
                    await pentest.run(org_id, pid, {"options": opts, "headers": headers})
                    r = store.q("SELECT status, summary, doc FROM pentests WHERE id=?", (pid,), one=True)
                    return {"doc": store.jload(r["doc"], {}), "_summary": {"status": r["status"], **store.jload(r["summary"], {})}}
                res = await run.tool("validation", "attack-path engine", f"{sum(1 for f in web['findings'] if f['status'] == 'confirmed')} confirmed findings", validate)
                paths = (res or {}).get("doc", {}).get("paths", [])
        else:
            run.note("validation", "attack-path engine", "-", {"skipped": "no confirmed findings or not in plan"}, status="skipped")

        # ---- analyst + reporting
        report = analyse(run, web, api_doc, logic_findings, paths, plan)
        run.note("analyst", "correlate", "all engines", report["counts"])
        run.note("reporting", "report", "assessment report", {"headline": report["headline"]})
        run.set(report=report)
    except runtime.Cancelled:
        status = "cancelled"
    except runtime.BudgetSpent as e:
        status, error = "stopped", f"Stopped early: the {e} was exhausted; results so far are kept"
    except Exception as e:  # pragma: no cover - defensive
        log.exception("agent run failed")
        status, error = "failed", f"{type(e).__name__}: {str(e)[:300]}"
    finally:
        _tasks.pop(run_id, None)
        run.set(status=status, error=error, finished=time.time())
        store.audit(org_id, row["created_by"], f"agent.run_{status}", run.target, {"run": run_id})


def _identity_headers(run: runtime.Run) -> Dict[str, Dict[str, str]]:
    cid = run.options.get("identities_cred")
    if not cid:
        return {}
    from ..security import get_secret
    raw = get_secret(run.org_id, cid)
    return json.loads(raw) if raw else {}


CONF_RANK = {"validated": 4, "high": 3, "medium": 2, "low": 1}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def analyse(run: runtime.Run, web: Dict, api: Optional[Dict], logic_findings: List[Dict], paths: Optional[List[Dict]], plan: List[Dict]) -> Dict:
    """Vulnerability Analyst + Reporting: one deduplicated, confidence-ranked view across every engine."""
    proven_ids = set()
    for p in paths or []:  # a finding is "validated" when a proven attack-path step re-exploited it
        if p.get("status") == "proven" and (p.get("entry") or {}).get("finding_id"):
            proven_ids.add(p["entry"]["finding_id"])
        for st in p.get("steps", []):
            if st.get("proven") and (st.get("evidence") or {}).get("finding"):
                proven_ids.add(st["evidence"]["finding"])
    merged: Dict[str, Dict] = {}

    def take(f: Dict, source: str):
        if f.get("status") not in ("confirmed", "potential"):
            return
        key = f.get("fingerprint") or f"{f.get('check_id')}|{f.get('url')}|{f.get('parameter')}"
        tool_only = str(f.get("check_id", "")).startswith("NUCLEI-")
        conf = "validated" if f.get("id") in proven_ids else "high" if f["status"] == "confirmed" else "low" if tool_only else "medium"
        cur = merged.get(key)
        item = {"id": f.get("id"), "title": f.get("title"), "severity": f.get("severity", "info"), "status": f["status"],
                "check_id": f.get("check_id"), "url": f.get("url"), "parameter": f.get("parameter"), "confidence": conf,
                "sources": [source], "owasp": f.get("owasp"), "cwe": f.get("cwe")}
        if cur:
            cur["sources"] = sorted(set(cur["sources"] + [source]))
            if CONF_RANK[conf] > CONF_RANK[cur["confidence"]]:
                cur["confidence"] = conf
            return
        merged[key] = item
    for f in web.get("findings", []):
        take(f, "web")
    for f in (api or {}).get("findings", []):
        take(f, "api")
    for f in logic_findings:
        take({**f, "fingerprint": f"{f['check_id']}|{f.get('url')}|{f.get('parameter')}"}, "logic")
    items = sorted(merged.values(), key=lambda x: (-CONF_RANK[x["confidence"]], -SEV_RANK.get(x["severity"], 0)))
    counts = {"total": len(items), **{s: sum(1 for i in items if i["severity"] == s) for s in SEV_RANK},
              "validated": sum(1 for i in items if i["confidence"] == "validated"), "attack_paths": len(paths or [])}
    proven_paths = [p for p in (paths or []) if p.get("status") == "proven"]
    if proven_paths:
        headline = f"{len(proven_paths)} attack path(s) proven end-to-end, starting with: {proven_paths[0].get('title')}"
    elif counts["critical"] or counts["high"]:
        headline = f"{counts['critical']} critical and {counts['high']} high-severity issues; no complete attack path was proven"
    else:
        headline = "No critical or high-severity issues were found in the tested scope"
    not_tested = [p["why"] for p in plan if not p["run"]]
    for doc in (web, api or {}):
        not_tested += [f"{i['part']}: {i['reason']}" for i in doc.get("incomplete") or []]
    if not run.options.get("has_session"):
        not_tested.append("Authenticated areas: no test session was supplied.")
    if not run.options.get("workflows"):
        not_tested.append("Business workflows: none were supplied, so step-skipping and value-tampering were not tested.")
    return {"headline": headline, "counts": counts, "top": items[:15], "findings": items[:300],
            "attack_paths": [{k: p.get(k) for k in ("title", "severity", "status", "impact")} for p in (paths or [])][:20],
            "coverage": [{"agent": p["name"], "ran": p["run"], "why": p["why"]} for p in plan], "not_tested": not_tested,
            "scans": run.state.get("scans"), "pentest": run.state.get("pentest"),
            "confidence_legend": {"validated": "re-exploited in an attack path", "high": "confirmed by a deterministic check with evidence",
                                  "medium": "indicator observed, needs verification", "low": "third-party signature match"}}


def abandon(run_id: str):
    """This worker lost the run's task: stop sending requests."""
    if run_id in _tasks:
        _tasks[run_id].set()


def request_cancel(org_id: str, run_id: str) -> bool:
    n = store.x("UPDATE agent_runs SET cancel_requested=1 WHERE id=? AND org_id=? AND status IN ('queued','running','awaiting_approval')",
                (run_id, org_id))
    if run_id in _tasks:
        _tasks[run_id].set()
    return bool(n)
