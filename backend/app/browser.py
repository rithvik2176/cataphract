"""Browser-based testing with headless Chromium (Playwright), Professional and above.

What it adds to the HTTP scanner:
  * DOM XSS, proven: pages are loaded with inert payloads in the URL fragment and query string. The payload's only
    action is to call a function Cataphract injected into the page (window.__ctph(token)); a finding is CONFIRMED
    only when that call actually happens, i.e. attacker-controlled input executed as script in the page.
  * JavaScript-rendered surface: links and same-origin XHR/fetch endpoints that appear only after scripts run.
  * Tokens in web storage: JWT-shaped or session-like values in localStorage/sessionStorage, readable by any XSS.
Safety:
  * every request the browser makes is intercepted; anything not on the scanned origin is aborted (no third-party
    CDNs, no internal hosts, no redirects off-origin), so the browser can never be used to reach other systems
  * downloads, service workers, permissions and file:// are disabled; page count and total time are bounded
  * the customer's test session (custom headers) is attached only to same-origin requests
"""
from __future__ import annotations

import asyncio
import re
import secrets
import time
from typing import Dict, List
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .models import CONFIRMED, INFORMATIONAL, POTENTIAL

MAX_PAGES = 12
PAGE_TIMEOUT_MS = 15000
TOTAL_BUDGET_S = 180
JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
TOKEN_KEY_RX = re.compile(r"token|jwt|session|auth|access|refresh|bearer|apikey|api_key", re.I)


def available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
        return True
    except ImportError:
        return False


def payloads(tok: str) -> List[str]:
    call = f"__ctph('{tok}')"
    return [f"<img src=x onerror=\"{call}\">", f"\"><svg onload=\"{call}\">", f"javascript:{call}"]


class BrowserTester:
    def __init__(self, ctx, target: str, headers: Dict[str, str], log=lambda m, lvl="info": None):
        self.ctx, self.target, self.headers, self.log = ctx, target, dict(headers or {}), log
        sp = urlsplit(target)
        self.origin = f"{sp.scheme}://{sp.netloc}".lower()
        self.blocked: Dict[str, int] = {}
        self.xhr: set = set()
        self.routes: set = set()
        self.fired: Dict[str, str] = {}
        self.deadline = time.time() + TOTAL_BUDGET_S

    def same_origin(self, url: str) -> bool:
        sp = urlsplit(url)
        return f"{sp.scheme}://{sp.netloc}".lower() == self.origin

    async def _route(self, route):
        req = route.request
        url = req.url
        if url.startswith(("data:", "blob:")):
            return await route.continue_()
        if not self.same_origin(url):
            host = urlsplit(url).netloc or url[:40]
            self.blocked[host] = self.blocked.get(host, 0) + 1
            return await route.abort()
        if req.resource_type in ("xhr", "fetch"):
            self.xhr.add(f"{req.method} {url.split('#')[0].split('?')[0]}")
        return await route.continue_(headers={**req.headers, **self.headers})

    def pages(self) -> List[str]:
        site = getattr(self.ctx, "site", None)
        urls = [self.target]
        if site is not None:
            urls += [u for u in list(site.pages)[:60]]
            urls += list(getattr(site, "param_urls", [])[:40])
        seen, out = set(), []
        for u in urls:
            k = u.split("#")[0]
            if k not in seen and self.same_origin(u):
                seen.add(k)
                out.append(u)
        return out[:MAX_PAGES]

    def variants(self, url: str, tok: str) -> List[str]:
        """Fragment payloads on every page; query payloads replace each existing parameter value in turn."""
        base = url.split("#")[0]
        out = [base + "#" + p for p in payloads(tok)[:2]]
        sp = urlsplit(base)
        q = parse_qsl(sp.query, keep_blank_values=True)
        for i, (k, _v) in enumerate(q[:4]):
            for p in payloads(tok)[:2]:
                nq = q[:i] + [(k, p)] + q[i + 1:]
                out.append(urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(nq), "")))
        return out

    async def run(self) -> Dict:
        from playwright.async_api import Error as PwError
        from playwright.async_api import async_playwright
        result = {"pages": 0, "dom_xss": [], "storage": [], "routes": [], "xhr": [], "blocked_hosts": {}, "problem": None}
        pages, unloaded = self.pages(), 0
        # Chromium resolves names itself, so pin the target host to an address that passed the SSRF policy now:
        # a DNS answer that changes mid-run (rebinding) cannot point the browser at internal or metadata addresses.
        from .net import validate_url
        info = await validate_url(self.target)
        host = info["host"]
        ip = info["ips"][0]
        pin = [] if host == ip else [f"--host-resolver-rules=MAP {host} {'[' + ip + ']' if ':' in ip else ip}, EXCLUDE localhost"]
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True, args=["--disable-extensions", "--no-first-run", "--disable-background-networking",
                                                                    "--disable-component-update", "--disable-sync", *pin])
            try:
                context = await browser.new_context(accept_downloads=False, service_workers="block", java_script_enabled=True,
                                                    ignore_https_errors=False, user_agent="Cataphract/3.0 (authorized security assessment; browser)")
                await context.route("**/*", self._route)

                async def ctph(source, token):  # the only thing a payload can do
                    self.fired.setdefault(str(token), source["page"].url)
                await context.expose_binding("__ctph", ctph)
                page = await context.new_page()
                page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
                for url in pages:
                    if time.time() > self.deadline:
                        self.log("Browser budget reached", "warn")
                        result["problem"] = f"The time budget ran out after {result['pages']} of {len(pages)} pages"
                        break
                    try:
                        await page.goto(url, wait_until="networkidle", timeout=PAGE_TIMEOUT_MS)
                        result["pages"] += 1
                        links = await page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
                        self.routes.update(u.split("#")[0] for u in links if self.same_origin(u))
                        store = await page.evaluate("""() => { const o = {}; for (const s of ['localStorage', 'sessionStorage']) {
                            try { const st = window[s]; for (let i = 0; i < st.length; i++) { const k = st.key(i); o[s + ':' + k] = String(st.getItem(k)).slice(0, 400); } } catch (e) {} }
                            return o; }""")
                        for k, v in (store or {}).items():
                            if JWT_RX.search(v) or (TOKEN_KEY_RX.search(k.split(":", 1)[1]) and len(v) >= 16):
                                result["storage"].append({"page": url, "key": k, "jwt": bool(JWT_RX.search(v)), "length": len(v)})
                        tok = secrets.token_hex(4)
                        for v in self.variants(url, tok):
                            if time.time() > self.deadline:
                                break
                            try:
                                await page.goto("about:blank")  # force a full load: a fragment-only change would not re-run scripts
                                await page.goto(v, wait_until="load", timeout=PAGE_TIMEOUT_MS)
                                await page.wait_for_timeout(400)
                            except PwError:
                                continue
                            if tok in self.fired:
                                result["dom_xss"].append({"page": url, "payload_url": v, "token": tok,
                                                          "vector": "fragment" if "#" in v else "query"})
                                break
                    except PwError as e:
                        unloaded += 1
                        self.log(f"Browser could not load {url}: {str(e).splitlines()[0][:120]}", "debug")
            finally:
                await browser.close()
        if unloaded and not result["problem"]:
            result["problem"] = f"{unloaded} of {len(pages)} pages could not be tested in the browser"
        result["routes"] = sorted(self.routes)[:200]
        result["xhr"] = sorted(self.xhr)[:200]
        result["blocked_hosts"] = dict(sorted(self.blocked.items(), key=lambda kv: -kv[1])[:30])
        return result

    def report(self, r: Dict):
        ctx = self.ctx
        for x in r["dom_xss"]:
            frag = x.get("vector") == "fragment"
            ctx.add(check_id="A05-DOM-XSS" if frag else "A05-XSS-EXECUTED", owasp="A05", url=x["page"], status=CONFIRMED, confidence="certain",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    title="DOM-based cross-site scripting (executed in a real browser)" if frag
                    else "Cross-site scripting through a query parameter (executed in a real browser)",
                    description=("The payload was placed in the URL fragment, which never reaches the server, so client-side code wrote it "
                                 "into the page (DOM-based XSS). " if frag else
                                 "The payload was placed in a query parameter and ran when the page loaded (reflected by the server or "
                                 "written by client-side code). ")
                                + "The inert payload's only action, a call back to Cataphract, ran in headless Chromium. No other code was executed.",
                    impact="A crafted link runs script in the victim's session on this origin (session theft, actions as the user).",
                    remediation="Never write URL-derived data with innerHTML/document.write/eval; use textContent or a vetted sanitizer "
                                "(DOMPurify) and adopt a strict Content-Security-Policy with Trusted Types.",
                    cwe="CWE-79", references=["https://owasp.org/www-community/attacks/DOM_Based_XSS"],
                    evidence={"payload_url": x["payload_url"], "executed": True, "browser": "chromium (headless)"})
        for s in r["storage"]:
            ctx.add(check_id="A07-TOKEN-IN-STORAGE", owasp="A07", url=s["page"], parameter=s["key"], status=POTENTIAL, confidence="firm",
                    severity="low", title=f"Session-like token kept in {s['key'].split(':')[0]}",
                    description=f"The page stores a {'JWT' if s['jwt'] else 'token-like value'} under {s['key']}. Web storage is readable "
                                "by any script on the origin, so a single XSS exposes the token (unlike an HttpOnly cookie).",
                    remediation="Keep session tokens in Secure, HttpOnly, SameSite cookies.", cwe="CWE-922",
                    evidence={"key": s["key"], "length": s["length"], "jwt_shaped": s["jwt"]})
        new_routes = [u for u in r["routes"] if u not in getattr(ctx.site, "pages", {})]
        if new_routes or r["xhr"]:
            ctx.add(check_id="RECON-BROWSER-SURFACE", owasp="A02", url=self.target, status=INFORMATIONAL, severity="info",
                    confidence="certain", dedupe="site", title="Surface discovered by the browser",
                    description=f"Rendering pages in a real browser revealed {len(new_routes)} additional same-origin route(s) and "
                                f"{len(r['xhr'])} XHR/fetch endpoint(s) the HTML crawler did not see.",
                    remediation="Include these routes and API endpoints in authorization and API testing.",
                    evidence={"routes": new_routes[:50], "xhr": r["xhr"][:50], "blocked_third_party_hosts": r["blocked_hosts"]})
