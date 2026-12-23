"""Scan orchestrator: runs phases & modules asynchronously with progress, cancellation and fault isolation."""
from __future__ import annotations

import asyncio
import time
import traceback
import uuid
from typing import Dict, List, Optional

import httpx

from . import config, coverage, db
from .checks import REGISTRY
from .checks.base import ScanContext, rand_token
from .checks.signatures import DEBUG_PAGES, PATH_DISCLOSURE, STACK_TRACES
from .crawler import Crawler
from .models import ScanConfig
from .net import BudgetExceeded, Resp, SafeClient, ScanCancelled, TargetError, normalize_target, validate_url
from .risk import SEV_WEIGHT, summarize

SEV_ORDER = {s: i for i, s in enumerate(SEV_WEIGHT)}
STATUS_ORDER = {"confirmed": 0, "potential": 1, "informational": 2, "not_assessable": 3}


STOP_GRACE_S = 10   # how long a scan over its limit gets to close connections and processes


class ScanTimeout(Exception):
    """The scan reached its time limit."""


async def _within(work, seconds: float):
    """Run `work`, stopping it after `seconds`. Not asyncio.wait_for: a timeout raised inside the scan must stay
    distinguishable from the limit itself, and work that is slow to stop must not extend the limit."""
    task = asyncio.ensure_future(work)
    try:
        done, _ = await asyncio.wait({task}, timeout=seconds)
        if done:
            return task.result()
        raise ScanTimeout()
    finally:
        if not task.done():
            task.cancel()
            await asyncio.wait({task}, timeout=STOP_GRACE_S)
            if task.done() and not task.cancelled():
                task.exception()   # retrieved, so asyncio does not report it as lost


class Scan:
    def __init__(self, target: str, cfg: ScanConfig, org_id: str = "", user_id: str = "", monitor_id: Optional[str] = None,
                 scan_id: Optional[str] = None, created: Optional[float] = None, meta: Optional[Dict] = None):
        self.id = scan_id or uuid.uuid4().hex[:16]
        # asset_id / division / profile / credits charged: set by the API from entitlements, carried to workers
        self.meta: Dict = dict(meta or {})
        # In-process observers (agent runtime): crawled(site), module_start(mid), module_done(mid, module_dict)
        self.hooks: Dict = {}
        self.org_id = org_id
        self.user_id = user_id
        self.monitor_id = monitor_id
        self.done = asyncio.Event()  # set when the scan reaches a terminal state
        self.target = target
        self.cfg = cfg
        self.status = "queued"
        self.phase = "queued"
        self.progress = 0.0
        self.created = created or time.time()
        self.started: Optional[float] = None
        self.finished: Optional[float] = None
        self.error: Optional[str] = None
        self.events: List[Dict] = []
        self.findings = []
        self.kind = "api" if cfg.api else "llm" if cfg.llm else "web"
        if self.kind == "api":
            from .apisec import API_CATALOG
            names = {c["id"]: c["name"] for c in API_CATALOG}
        elif self.kind == "llm":
            from .aisec import LLM_CATALOG
            names = {c["id"]: c["name"] for c in LLM_CATALOG}
        else:
            names = {m: REGISTRY[m].name for m in REGISTRY}
        self.modules = {m: {"id": m, "name": n, "status": "pending" if m in cfg.modules else "skipped",
                            "findings": 0, "started": None, "finished": None, "error": None} for m, n in names.items()}
        self.cancel_event = asyncio.Event()
        self.abandoned = False   # this worker lost the scan's task: another one owns the stored result now
        self.task: Optional[asyncio.Task] = None
        self.ctx: Optional[ScanContext] = None
        self.client: Optional[SafeClient] = None
        self.session = None   # login.Session when the config has a recorded sign-in
        self.target_info: Dict = {}
        self.site_summary: Dict = {}
        self.extra: Dict = {}
        self._last_save = 0.0

    # ------------------------------------------------------------------
    def log(self, msg: str, level: str = "info", module: str = ""):
        if level == "debug" and len(self.events) > 3000:
            return
        self.events.append({"t": time.time(), "level": level, "module": module, "msg": msg[:500]})
        if len(self.events) > 5000:
            self.events = self.events[-4000:]

    def on_finding(self, f):
        self.findings.append(f)
        if f.owasp in self.modules:
            self.modules[f.owasp]["findings"] += 1
        if f.status in ("confirmed", "potential") and f.severity in ("critical", "high", "medium"):
            self.log(f"[{f.severity.upper()}] {f.title}", "finding", module=f.owasp)

    def _passive(self, r: Resp):
        ctx = self.ctx
        if ctx is None or not r.body or len(ctx.passive_hits) > 200:
            return
        text = r.text[:400_000]
        trigger = f"{r.method} {r.url[:200]}"
        for label, rx in STACK_TRACES.items():
            m = rx.search(text)
            if m and ("stack", label) not in ctx.passive_hits:
                ctx.passive_hits[("stack", label)] = {"url": r.url, "status": r.status, "trigger": trigger, "evidence": r.evidence(m.group(0))}
        for label, rx in DEBUG_PAGES.items():
            m = rx.search(text)
            if m and ("debug", label) not in ctx.passive_hits:
                ctx.passive_hits[("debug", label)] = {"url": r.url, "status": r.status, "trigger": trigger, "evidence": r.evidence(m.group(0))}
        if r.status >= 400 or "error" in text[:3000].lower():
            m = PATH_DISCLOSURE.search(text)
            if m and ("path", "fs") not in ctx.passive_hits:
                ctx.passive_hits[("path", "fs")] = {"url": r.url, "status": r.status, "trigger": trigger, "evidence": r.evidence(m.group(0))}
                ctx.passive_hits[("path", "fs")]["label"] = m.group(0)

    # ------------------------------------------------------------------
    def snapshot(self, since: int = 0, full: bool = True) -> Dict:
        findings = sorted((f.to_dict() for f in self.findings),
                          key=lambda f: (STATUS_ORDER.get(f["status"], 9), SEV_ORDER.get(f["severity"], 9), -(f["cvss_score"] or 0)))
        from . import chains as chains_mod, validation
        validation.annotate(findings)
        chains_mod.apply_to_findings(findings, self.extra.get("chains") or [])
        doc = {
            "id": self.id, "org_id": self.org_id, "monitor_id": self.monitor_id, "target": self.target, "status": self.status, "phase": self.phase,
            "progress": round(self.progress, 1), "created": self.created, "started": self.started,
            "finished": self.finished, "error": self.error, "config": self.cfg.redacted(), "kind": self.kind,
            "modules": list(self.modules.values()), "target_info": self.target_info,
            "requests": self.client.count if self.client else self.extra.get("requests", 0),
            "request_budget": self.cfg.max_requests,
            "summary": summarize(findings),
            "event_count": len(self.events),
            "asset_id": self.meta.get("asset_id"), "division": self.meta.get("division"), "profile": self.meta.get("profile"),
        }
        if full:
            doc["findings"] = findings
            doc["site"] = self.site_summary
            doc["extra"] = self.extra
            doc["incomplete"] = coverage.incomplete(doc)
            doc["events"] = self.events[since:] if since else self.events[-400:]
        return doc

    def persist(self, force=False):
        if self.abandoned:
            return
        now = time.time()
        # Distributed web nodes read scan progress from the database, so persist more often.
        if force or now - self._last_save > (2 if config.ROLE != "all" else 5):
            self._last_save = now
            d = self.snapshot(full=True)
            d["events"] = self.events[-1500:]
            db.save(d)

    # ------------------------------------------------------------------
    async def run(self):
        self.status = "running"
        self.started = time.time()
        self.log(f"Scan started for {self.target}")
        try:
            if self.kind == "api":
                from .apisec import run_api_scan
                work = run_api_scan(self)
            elif self.kind == "llm":
                from .aisec import run_llm_scan
                work = run_llm_scan(self)
            else:
                work = self._run()
            await _within(work, config.MAX_SCAN_MINUTES * 60)
            if self.cancel_event.is_set():
                raise ScanCancelled()
            self.status = "completed"
            self.log("Scan completed", "success")
        except ScanCancelled:
            self.status = "cancelled"
            self.log("Scan cancelled by user", "warn")
            for m in self.modules.values():
                if m["status"] in ("pending", "running"):
                    m["status"] = "cancelled"
        except ScanTimeout:
            # Failed, not completed: nothing may read "not found" from checks that did not run. What was found is kept.
            self.status = "failed"
            self.error = (f"Timed out: the scan reached the {config.MAX_SCAN_MINUTES}-minute limit. "
                          "The results are incomplete; checks that did not finish are marked.")
            self.log(self.error, "error")
            for m in self.modules.values():
                if m["status"] in ("pending", "running"):
                    m["error"] = "Stopped at the time limit" if m["status"] == "running" else "Not started before the time limit"
                    m["status"] = "partial" if m["status"] == "running" else "cancelled"
                    m["finished"] = time.time()
        except TargetError as e:
            self.status = "failed"
            self.error = str(e)
            self.log(f"Target validation failed: {e}", "error")
        except Exception as e:  # pragma: no cover - defensive
            self.status = "failed"
            self.error = f"{type(e).__name__}: {e}"
            self.log("Fatal error: " + traceback.format_exc()[-800:], "error")
        finally:
            self.finished = time.time()
            self.progress = 100.0 if self.status == "completed" else self.progress
            self.phase = self.status
            if self.session:
                self.extra["login"] = self.session.summary()
                if self.session.gave_up:
                    coverage.note(self.extra, "Signed-in scanning", self.session.gave_up)
            if self.client:
                self.extra["requests"] = self.client.count
                await self.client.close()
            if self.ctx:
                self.extra["tls"] = self.ctx.shared.get("tls")
                self.extra["libraries"] = self.ctx.shared.get("libraries", [])
            if self.status == "completed" and self.findings:
                try:
                    from . import intel
                    await asyncio.wait_for(intel.enrich_scan(self), timeout=90)
                except Exception as e:  # threat intel is best-effort; never fail a finished scan
                    self.log(f"Threat-intelligence enrichment skipped: {type(e).__name__}", "warn")
                try:
                    from .intel import nvd
                    if nvd.enabled() and self.kind == "web":
                        unanswered: List[str] = []
                        self.extra["suspected"] = await asyncio.wait_for(nvd.suspected_for(self.target_info, failed=unanswered), timeout=60)
                        if unanswered:
                            coverage.note(self.extra, "NVD lookup", f"NVD did not answer for {', '.join(unanswered)}")
                except Exception as e:  # suspected exposures are informational; never fail a finished scan
                    self.log(f"NVD lookup skipped: {type(e).__name__}", "warn")
                    coverage.note(self.extra, "NVD lookup", f"The lookup failed ({type(e).__name__})")
            feats = self.meta.get("features")
            # Same fail-closed rule as ScanContext.feature: an org-owned scan without a feature list gets no chains.
            if self.status == "completed" and ("web.attack_chains" in feats if feats is not None else not self.org_id):
                try:
                    from . import chains as chains_mod, validation
                    found = chains_mod.correlate([f.to_dict() for f in self.findings], self.site_summary, self.target_info,
                                                 {"custom_headers": self.cfg.has_session})
                    self.extra["chains"] = found
                    validation.chain_priority(self.findings, found)
                    if found:
                        self.log(f"Attack-chain correlation: {len(found)} chain(s), "
                                 f"{sum(c['status'] == 'confirmed' for c in found)} fully evidenced", "info")
                except Exception as e:  # correlation is analysis on top of the results; never fail a finished scan
                    self.log(f"Attack-chain correlation skipped: {type(e).__name__}: {e}", "warn")
            self.persist(force=True)
            if self.status == "completed" and self.org_id:
                from . import findings_index
                await asyncio.to_thread(findings_index.ingest_web_safe, self.org_id, self.snapshot(full=True))

    async def _run(self):
        # Phase 1 – validation & SSRF guard
        self.phase = "validating"
        url = normalize_target(self.target)
        self.target = url
        info = await validate_url(url)
        self.target_info = {"host": info["host"], "ips": info["ips"], "port": info["port"], "scheme": info["scheme"]}
        self.log(f"Resolved {info['host']} → {', '.join(info['ips'])} (public, allowed)")
        self.progress = 2
        self.client = SafeClient(url, self.cfg, self.cancel_event, on_response=self._passive)
        ctx = ScanContext(self, self.client, self.cfg, url)
        self.ctx = ctx
        if self.cfg.login:
            await self._sign_in(url)

        # Phase 2 – reachability & baselines
        self.phase = "fingerprinting"
        try:
            base = await self.client.request("GET", url)
        except httpx.HTTPError as e:
            raise TargetError(f"Target unreachable: {type(e).__name__} {e}")
        if base.url != url:
            from urllib.parse import urlsplit
            if (urlsplit(base.url).hostname or "") != info["host"]:
                self.log(f"Target redirects off-host to {base.url}; scanning original host only", "warn")
            else:
                self.log(f"Target redirected to {base.url}")
                url = base.url
                ctx.__init__(self, self.client, self.cfg, url)
                self.client.target_host = urlsplit(url).hostname
        ctx.baseline = base
        self.target_info.update({"final_url": base.url, "status": base.status, "server": base.h("server"),
                                 "powered_by": base.h("x-powered-by"), "content_type": base.content_type,
                                 "title": _title(base.text)})
        self.log(f"Target reachable: HTTP {base.status} ({base.h('server') or 'server undisclosed'})")
        for path in (f"/owaspscan-{rand_token(10)}", f"/owaspscan-{rand_token(10)}.php", f"/owaspscan-{rand_token(10)}/"):
            r = await ctx.get(ctx.url(path))
            if r:
                ctx.soft404.append(r)
        if any(r.status == 200 for r in ctx.soft404):
            self.log("Soft-404 behaviour detected (unknown paths return 200); using content fingerprinting", "warn")
        self.progress = 5

        # Phase 3 – crawl
        self.phase = "crawling"
        self.log(f"Crawling (depth ≤ {self.cfg.max_depth}, ≤ {self.cfg.max_pages} pages)")

        def crawl_progress(n, total):
            self.progress = 5 + 20 * min(1.0, n / max(1, total))
            self.persist()

        try:
            site = await Crawler(ctx).run(progress=crawl_progress)
        except BudgetExceeded:
            self.log("Request budget exhausted during crawl", "warn")
            coverage.note(self.extra, "Crawl", "The request budget ran out before the whole site was visited")
            site = ctx.site
        ctx.site = site
        self.site_summary = site.summary()
        if self.hooks.get("crawled"):
            self.hooks["crawled"](site)
        self.log(f"Crawl finished: {len(site.pages)} pages, {len(site.forms)} forms, "
                 f"{len([s for s in site.scripts if s.src])} scripts, {len(site.param_urls)} parameterised URLs, {len(site.js_endpoints)} API endpoints")
        self.progress = 25

        # Phase 4 – modules (isolated)
        self.phase = "testing"
        mods = [m for m in REGISTRY if m in self.cfg.modules]
        for i, mid in enumerate(mods):
            if self.cancel_event.is_set():
                raise ScanCancelled()
            mod = self.modules[mid]
            mod["status"] = "running"
            mod["started"] = time.time()
            ctx.current_module = mid
            if self.hooks.get("module_start"):
                self.hooks["module_start"](mid)
            self.log(f"Running {REGISTRY[mid].title}", module=mid)
            try:
                await REGISTRY[mid].run(ctx)
                mod["status"] = "completed"
                if ctx.shared.get("unfinished", {}).get(mid):   # it ran, but a source it needs gave no answer
                    mod.update(status="partial", error=ctx.shared["unfinished"][mid])
            except ScanCancelled:
                mod["status"] = "cancelled"
                raise
            except BudgetExceeded:
                mod["status"] = "partial"
                mod["error"] = "Request budget exhausted"
                self.log("Request budget exhausted – module stopped early", "warn", module=mid)
                self.client.max += 60  # allow remaining modules to run passive checks
            except Exception as e:
                mod["status"] = "failed"
                mod["error"] = f"{type(e).__name__}: {e}"
                self.log(f"Module {mid} failed: {type(e).__name__}: {e}\n{traceback.format_exc()[-600:]}", "error", module=mid)
            mod["finished"] = time.time()
            if self.hooks.get("module_done"):
                self.hooks["module_done"](mid, mod)
            self.progress = 25 + 73 * (i + 1) / len(mods)
            self.persist()
        ctx.current_module = ""
        if "nuclei" in (self.meta.get("tools") or []) and not self.cancel_event.is_set():
            await self._nuclei(ctx)
        if "browser" in (self.meta.get("tools") or []) and not self.cancel_event.is_set():
            await self._browser(ctx)
        if not self.cancel_event.is_set():
            await self._validate(ctx)
        self.phase = "reporting"
        self.progress = 99

    async def _validate(self, ctx):
        """Replay indicator-based confirmed findings once, then record control effectiveness."""
        from . import controls, validation
        self.phase = "validating"
        try:
            self.client.max += 40  # reproduction gets its own small allowance even if testing used the budget
            stats = await validation.reproduce(ctx, self.findings)
            self.extra["reproduction"] = stats
            if stats["replayed"]:
                self.log(f"Reproduction: {stats['reproduced']}/{stats['replayed']} confirmed findings reproduced"
                         + (f", {stats['downgraded']} downgraded to potential" if stats["downgraded"] else ""))
        except BudgetExceeded:
            self.log("Request budget exhausted during reproduction", "warn")
            coverage.note(self.extra, "Reproduction", "The request budget ran out before every finding was replayed")
        except ScanCancelled:
            raise

        # Attack simulation: build the application model and (if entitled and identities are configured)
        # confirm prioritised authorization hypotheses with read-only probes. Runs while the client is open,
        # and before the control assessment so that the Controls tab reflects what the simulation proved.
        if ctx.feature("web.attack_surface_map"):
            from . import identity_login
            live = []

            def sim_note(why):
                coverage.note(self.extra, "Attack simulation", why)
            try:
                from .simulation import engine as sim_engine
                identities = list(self.cfg.identities) if ctx.feature("web.attack_simulation") else []
                identities, live = await identity_login.prepare(identities, self.client, self.target, self.cfg, self.log, sim_note)
                recipes = (await asyncio.to_thread(sim_engine.previous_recipes, self.org_id, self.meta.get("asset_id"), self.id)
                           if identities else [])
                code = None
                if identities:   # the linked repository's access-control findings steer which routes are tested first
                    from .simulation import code_hints
                    try:
                        code = await asyncio.to_thread(code_hints.load, self.org_id, self.meta.get("asset_id"))
                    except Exception as e:  # repository data must never stop a scan
                        self.log(f"Linked repository findings not loaded: {type(e).__name__}", "warn")
                self.extra["simulation"] = await sim_engine.run_simulation(ctx, identities=identities, previous_recipes=recipes,
                                                                           code=code)
                c = self.extra["simulation"]["counts"]
                self.log(f"Attack simulation: {c['hypotheses']} hypotheses probed, {c['confirmed']} confirmed "
                         f"({c['findings_added']} new, {c['findings_upgraded']} upgraded)", "info")
                if "A05" in self.modules and ctx.shared.get("identity_pages"):
                    from . import identity_inputs
                    try:
                        self.extra["identity_inputs"] = await identity_inputs.run(ctx, identities, ctx.shared["identity_pages"])
                    except BudgetExceeded:
                        coverage.note(self.extra, "Inputs only test identities reach", "The request budget ran out")
            except BudgetExceeded:
                self.log("Request budget exhausted during attack simulation", "warn")
                coverage.note(self.extra, "Attack simulation", "The request budget ran out")
            except ScanCancelled:
                raise
            except Exception as e:
                self.log(f"Attack simulation skipped: {type(e).__name__}: {e}", "warn")
                coverage.note(self.extra, "Attack simulation", f"It failed ({type(e).__name__})")
            finally:
                signed = await identity_login.finish(live, sim_note)
                if signed:
                    self.extra["identity_logins"] = signed

        try:
            ran = [m for m, v in self.modules.items() if v["status"] in ("completed", "partial")]
            self.extra["controls"] = controls.build([f.to_dict() for f in self.findings], ran, ctx.shared.get("controls"),
                                                    self.site_summary, active=self.cfg.max_injection_points > 0,
                                                    authenticated=self.cfg.has_session)
        except Exception as e:
            self.log(f"Control assessment skipped: {type(e).__name__}: {e}", "warn")

    async def _sign_in(self, url: str):
        """Recorded sign-in before the first request, so the scan starts signed in (login.py). A scan that cannot sign
        in fails with the reason, and its credits are returned: nothing was tested."""
        from . import login
        self.phase = "signing in"
        self.session = login.Session(self.client, self.cfg.login, url, log=lambda m, lvl="info": self.log(m, lvl))
        self.client.session = self.session
        self.log(f"Signing in as {self.cfg.login.username} ({self.cfg.login.mode} sign-in)")
        try:
            await self.session.sign_in()
        except (login.LoginFailed, httpx.HTTPError) as e:
            self._refund_untested()
            reason = str(e) if isinstance(e, login.LoginFailed) else f"the site did not answer ({type(e).__name__})"
            raise TargetError(f"Sign-in failed: {reason}") from e
        self.log("Signed in and confirmed", "success")

    def _refund_untested(self):
        charged = int(self.meta.get("credits") or 0)
        if not (self.org_id and charged > 0):
            return
        from . import entitlements
        from .assets import PROFILES
        op = (PROFILES.get(self.meta.get("profile") or "") or {}).get("op") or "authenticated_scan"
        try:
            entitlements.refund(self.org_id, op, charged, ref=self.target, reason="refund")
            self.meta["credits"] = 0
            self.log(f"{charged} credit(s) returned: nothing was tested", "info")
        except Exception as e:  # a refund problem must not hide why the scan failed
            self.log(f"Could not return the credits: {type(e).__name__}", "warn")

    async def _browser(self, ctx):
        """Headless-browser checks (see browser.py). Supplementary: a failure never fails the scan."""
        from .browser import BrowserTester
        self.phase = "browser"
        self.log("Running browser-based checks (headless Chromium, origin-pinned)")
        try:
            headers = {**self.cfg.custom_headers, **(self.session.browser_headers() if self.session else {})}
            bt = BrowserTester(ctx, self.target, headers, log=lambda m, lvl="info": self.log(m, lvl))
            r = await bt.run()
            bt.report(r)
            self.extra["browser"] = {k: r[k] for k in ("pages", "routes", "xhr", "blocked_hosts")} | {"dom_xss": len(r["dom_xss"]),
                                                                                                      "complete": not r["problem"]}
            if r["problem"]:
                coverage.note(self.extra, "Browser checks", r["problem"])
            self.log(f"Browser: {r['pages']} pages rendered, {len(r['dom_xss'])} DOM XSS, {len(r['xhr'])} XHR endpoints")
        except Exception as e:
            self.log(f"Browser step failed: {type(e).__name__}: {str(e)[:160]}", "warn")
            coverage.note(self.extra, "Browser checks", f"The browser failed ({type(e).__name__})")

    async def _nuclei(self, ctx):
        """Third-party template checks (see tools/nuclei.py). Supplementary: a failure never fails the scan."""
        from urllib.parse import urlsplit
        from .tools import nuclei
        self.log("Running curated Nuclei templates (non-intrusive)")
        try:
            results, problem = await nuclei.run(self.target, timeout_s=min(900, int(self.cfg.timeout_s * 60)), rate=max(5, 1000 // max(1, self.cfg.delay_ms or 50)),
                                                log=lambda m, lvl="info": self.log(m, lvl))
            if problem:
                coverage.note(self.extra, "Nuclei", problem)
            for f in nuclei.to_findings(results, urlsplit(self.target).hostname or ""):
                ctx.add(**f)
            self.log(f"Nuclei: {len(results)} template matches")
            self.extra["nuclei"] = {"matches": len(results), "complete": not problem}
        except Exception as e:
            self.log(f"Nuclei step failed: {type(e).__name__}", "warn")
            coverage.note(self.extra, "Nuclei", f"The step failed ({type(e).__name__})")


def _title(html: str) -> str:
    import re
    m = re.search(r"<title[^>]*>([^<]{0,200})", html, re.I)
    return m.group(1).strip() if m else ""


class ScanManager:
    def __init__(self):
        self.active: Dict[str, Scan] = {}
        self.sem = asyncio.Semaphore(config.MAX_CONCURRENT_SCANS)
        self.org_sems: Dict[str, asyncio.Semaphore] = {}

    def _org_sem(self, org_id: str) -> asyncio.Semaphore:
        if org_id not in self.org_sems:
            self.org_sems[org_id] = asyncio.Semaphore(config.MAX_TASKS_PER_ORG)
        return self.org_sems[org_id]

    def start(self, target: str, cfg: ScanConfig, org_id: str, user_id: str = "", monitor_id: Optional[str] = None,
              meta: Optional[Dict] = None) -> Scan:
        scan = Scan(target, cfg, org_id, user_id, monitor_id, meta=meta)
        if config.ROLE == "api":  # web node: persist as queued and hand to a worker
            from . import taskqueue
            scan.persist(force=True)
            taskqueue.enqueue("scan", org_id, scan.id, {"target": target, "config": cfg.model_dump(), "user_id": user_id,
                                                         "monitor_id": monitor_id, "created": scan.created, "meta": scan.meta})
            return scan
        return self.run_local(scan)

    def run_local(self, scan: Scan) -> Scan:
        self.active[scan.id] = scan
        scan.persist(force=True)

        async def runner():
            try:
                # The organization's own slot first, so its queued scans never hold global slots others could use.
                async with self._org_sem(scan.org_id or ""), self.sem:
                    if scan.cancel_event.is_set():
                        scan.status = "cancelled"
                        scan.finished = time.time()
                        scan.persist(force=True)
                        return
                    await scan.run()
            finally:
                scan.done.set()
            await asyncio.sleep(600)
            self.active.pop(scan.id, None)

        scan.task = asyncio.create_task(runner())
        return scan

    def cancel(self, scan_id: str) -> bool:
        s = self.active.get(scan_id)
        if not s or s.status not in ("queued", "running"):
            return False
        s.cancel_event.set()
        s.log("Cancellation requested", "warn")
        return True

    def abandon(self, scan_id: str):
        """Stop a scan this worker no longer owns, without touching the stored one."""
        s = self.active.get(scan_id)
        if s:
            s.abandoned = True
            s.cancel_event.set()


manager: Optional[ScanManager] = None


def get_manager() -> ScanManager:
    global manager
    if manager is None:
        manager = ScanManager()
    return manager
