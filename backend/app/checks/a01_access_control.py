"""A01:2025 Broken Access Control."""
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import CONFIRMED, NOT_ASSESSABLE, POTENTIAL, INFORMATIONAL, Check, V, rand_token, similarity

SSRF_PARAM = re.compile(r"^(?:url|uri|src|source|link|href|fetch|preview|proxy|image_?url|img_?url|feed|rss|callback_?url|"
                        r"webhook(?:_?url)?|endpoint|remote|load_?url|page_?url|site|host_?url|target_?url|dest(?:ination)?)$", re.I)
SSRF_SIGS = re.compile(r"Connection refused|ECONNREFUSED|Max retries exceeded|Failed to establish a new connection|urlopen error|"
                       r"No route to host|connect ETIMEDOUT|cURL error|ami-id|instance-id|iam/security-credentials|computeMetadata", re.I)
META_SIGS = re.compile(r"ami-id|instance-id|iam/security-credentials|computeMetadata")
OW = "A01"
REF = ["https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/"]

ADMIN_PATHS = [
    "/admin", "/admin/", "/administrator/", "/admin.php", "/admin/login", "/wp-admin/", "/dashboard",
    "/manage", "/management", "/manager/html", "/console", "/cpanel", "/controlpanel", "/backend",
    "/phpmyadmin/", "/pma/", "/adminer.php", "/api/admin", "/api/users", "/api/v1/users", "/users",
    "/server-status", "/server-info", "/jmx-console/", "/web-console/", "/_admin", "/siteadmin",
]
# Spring Boot actuator & similar management endpoints - validated by content.
MGMT = {
    "/actuator": lambda r: '"_links"' in r.text and "actuator" in r.text,
    "/actuator/env": lambda r: '"propertySources"' in r.text or '"activeProfiles"' in r.text,
    "/actuator/configprops": lambda r: '"contexts"' in r.text and "beans" in r.text,
    "/actuator/mappings": lambda r: '"dispatcherServlets"' in r.text or '"mappings"' in r.text,
    "/server-status": lambda r: "Apache Server Status" in r.text,
    "/server-info": lambda r: "Apache Server Information" in r.text,
    "/phpmyadmin/": lambda r: "phpMyAdmin" in r.text,
    "/adminer.php": lambda r: "Adminer" in r.text and "Login" in r.text,
    "/manager/html": lambda r: "Tomcat Web Application Manager" in r.text,
}
TRAVERSAL = [
    ("../../../../../../../../etc/passwd", re.compile(r"root:[x*]?:0:0:")),
    ("....//....//....//....//....//....//etc/passwd", re.compile(r"root:[x*]?:0:0:")),
    ("/etc/passwd", re.compile(r"root:[x*]?:0:0:")),
    ("..\\..\\..\\..\\..\\..\\windows\\win.ini", re.compile(r"\[(?:fonts|extensions)\]\s", re.I)),
    ("%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", re.compile(r"root:[x*]?:0:0:")),
]
FILE_PARAM = re.compile(r"^(?:file|filename|path|filepath|page|template|tpl|doc|document|include|inc|dir|folder|load|read|view|download|img|image|lang|style|layout|module|conf)$", re.I)
REDIRECT_PARAM = re.compile(r"^(?:url|uri|redirect|redirect_?url|redirect_?uri|redir|next|return|return_?url|return_?to|returnto|goto|go|dest|destination|continue|target|to|out|link|forward|callback_?url|r|u)$", re.I)
ID_PARAM = re.compile(r"(?:^|_)(?:id|uid|user|userid|user_id|account|acct|order|order_id|invoice|doc_?id|profile|customer|cid|pid|no|number)$", re.I)


class A01(Check):
    id = OW
    name = "Broken Access Control"
    title = "A01:2025 – Broken Access Control"
    description = "Exposed administrative/management endpoints, CORS policy, path traversal, open redirects, IDOR indicators and CSRF protections."
    tests = ["Administrative & management endpoint exposure", "robots.txt disallowed path access",
             "CORS origin reflection / credentialed wildcard", "HTTP method exposure (OPTIONS / Allow)",
             "Path traversal via file-like parameters", "Open redirect via redirect parameters",
             "Insecure direct object reference (IDOR) indicators", "CSRF token presence on state-changing forms",
             "CSRF token enforcement: the form resubmitted without its token and with a forged token (opt-in, submits forms)",
             "Authorization bypass on 401/403 paths: X-Original-URL/X-Rewrite-URL, path normalisation tricks and method override",
             "GraphQL introspection exposure"]
    not_assessable = ["Vertical/horizontal privilege checks between distinct user roles (requires multiple test accounts)",
                      "Server-side enforcement of object ownership for authenticated resources"]

    async def run(self, ctx):
        await ctx.gather([self.admin_paths(ctx), self.robots(ctx), self.cors(ctx), self.methods(ctx), self.graphql(ctx)])
        await self.traversal(ctx)
        await self.open_redirect(ctx)
        await self.ssrf(ctx)
        await self.idor(ctx)
        self.csrf(ctx)
        if ctx.cfg.max_injection_points > 0 and ctx.feature("web.control_validation"):
            await self.authz_bypass(ctx)
            if ctx.cfg.submit_forms:
                await self.csrf_enforcement(ctx)
        ctx.add(check_id="A01-AUTHZ-MATRIX", owasp=OW, title="Role-based authorization matrix not externally assessable",
                status=NOT_ASSESSABLE, severity="info", confidence="certain", dedupe="site",
                description="Verifying that every function and object enforces server-side authorization for each role requires authenticated sessions for multiple roles and knowledge of business rules.",
                remediation="Perform authenticated testing with accounts at each privilege level; deny by default and enforce authorization server-side on every request.",
                references=REF)

    async def admin_paths(self, ctx):
        paths = list(dict.fromkeys(ADMIN_PATHS + list(MGMT)))
        # Every finding below says "without authentication": probe without the scan's session.
        results = await ctx.gather([ctx.probe(p, MGMT.get(p), anonymous=True) for p in paths])
        for p, res in zip(paths, results):
            if not res:
                continue
            state, r = res
            if state == "protected" and r is not None and r.status in (401, 403):
                ctx.shared.setdefault("protected_paths", []).append(p)
            if state == "confirmed":
                sensitive = p.startswith("/actuator/") or p in ("/server-status", "/server-info", "/manager/html")
                ctx.add(check_id="A01-MGMT-EXPOSED", owasp=OW, url=r.url, status=CONFIRMED, confidence="certain",
                        title=f"Management interface exposed: {p}", vector=V["secret_exposure"] if sensitive else V["admin_exposed"],
                        description=f"The management endpoint {p} is reachable without authentication and returned content characteristic of the interface.",
                        impact="Management interfaces disclose configuration, environment variables, internal routes or allow administrative operations.",
                        remediation="Restrict management endpoints to internal networks / VPN, require strong authentication, and disable unused interfaces.",
                        cwe="CWE-284", references=REF, evidence=r.evidence())
            elif state == "likely" and r.is_html:
                login = bool(re.search(r'type=["\']?password', r.text, re.I))
                if login:
                    ctx.add(check_id="A01-ADMIN-LOGIN", owasp=OW, url=r.url, status=INFORMATIONAL, severity="info",
                            confidence="firm", title=f"Administrative login page publicly reachable: {p}",
                            description="An administrative login page is accessible from the internet. This is not a vulnerability by itself but increases attack surface.",
                            remediation="Consider restricting admin interfaces by IP allow-list, VPN or SSO with MFA.",
                            cwe="CWE-284", references=REF, evidence=r.evidence())
                else:
                    ctx.add(check_id="A01-ADMIN-EXPOSED", owasp=OW, url=r.url, status=POTENTIAL, confidence="tentative",
                            vector=V["admin_exposed"], title=f"Restricted path accessible without authentication: {p}",
                            description=f"{p} returned HTTP 200 with content that differs from the site's not-found page and no login form was presented. Verify manually whether privileged functionality is exposed.",
                            impact="Unauthenticated access to administrative functionality can lead to data exposure or full compromise.",
                            remediation="Enforce authentication and authorization on all administrative routes (deny by default).",
                            cwe="CWE-425", references=REF, evidence=r.evidence())
            elif state == "likely" and "json" in r.content_type and p.startswith(("/api/", "/users")):
                ctx.add(check_id="A01-API-UNAUTH", owasp=OW, url=r.url, status=POTENTIAL, confidence="tentative",
                        vector=V["admin_exposed"], title=f"API endpoint returns data without authentication: {p}",
                        description="A user/admin API endpoint returned JSON data to an unauthenticated request.",
                        impact="May disclose user records or allow unauthorised operations.",
                        remediation="Require authentication and object-level authorization for API endpoints.",
                        cwe="CWE-862", references=REF, evidence=r.evidence())

    async def robots(self, ctx):
        paths = [p for p in ctx.site.robots_disallow if p.startswith("/") and "*" not in p and "$" not in p and len(p) > 1][:15]
        results = await ctx.gather([ctx.probe(p) for p in paths])
        hits = []
        for p, res in zip(paths, results):
            if res and res[0] == "likely":
                hits.append((p, res[1]))
        if hits:
            ctx.add(check_id="A01-ROBOTS", owasp=OW, url=ctx.url("/robots.txt"), status=POTENTIAL, severity="low",
                    confidence="tentative", dedupe="site", title="Paths disallowed in robots.txt are publicly accessible",
                    description="robots.txt lists paths the owner does not want indexed; these returned content without authentication: "
                                + ", ".join(p for p, _ in hits),
                    impact="robots.txt is commonly used by attackers to discover sensitive areas. Hiding a path is not access control.",
                    remediation="Protect sensitive paths with authentication rather than relying on robots.txt.",
                    cwe="CWE-200", references=REF, evidence=hits[0][1].evidence())

    async def cors(self, ctx):
        targets = [ctx.target_url] + sorted(ctx.site.js_endpoints)[:4]
        evil = f"https://owaspscan-{rand_token()}.example"
        for t in targets:
            for origin, label in ((evil, "arbitrary origin"), ("null", "null origin"),
                                  (f"https://{ctx.host}.owaspscan-{rand_token()}.example", "prefix-matched origin"),
                                  (f"https://owaspscan{rand_token(4)}{ctx.host}", "unanchored suffix-matched origin")):
                r = await ctx.get(t, headers={"Origin": origin})
                if not r:
                    continue
                acao = r.h("access-control-allow-origin")
                acac = r.h("access-control-allow-credentials").lower() == "true"
                if acao == origin:
                    ctx.add(check_id="A01-CORS-REFLECT", owasp=OW, url=t, status=CONFIRMED, confidence="certain",
                            vector=V["cors_creds"] if acac else V["info_disclosure"],
                            title=f"CORS policy trusts {label}" + (" with credentials" if acac else ""),
                            description=f"The server reflected the attacker-controlled Origin '{origin}' in Access-Control-Allow-Origin"
                                        + (" and set Access-Control-Allow-Credentials: true." if acac else "."),
                            impact="A malicious website can read authenticated responses from this origin in a victim's browser, stealing data or CSRF tokens." if acac else
                                   "Any website can read responses from this endpoint cross-origin.",
                            remediation="Validate Origin against an explicit allow-list; never reflect arbitrary origins or allow 'null' with credentials.",
                            cwe="CWE-942", references=REF + ["https://portswigger.net/web-security/cors"], evidence=r.evidence())
                    break
                if acao == "*" and label == "arbitrary origin":
                    ctx.add(check_id="A01-CORS-WILDCARD", owasp=OW, url=t, status=INFORMATIONAL, severity="info",
                            confidence="certain", title="CORS allows any origin (wildcard)", dedupe="site",
                            description="Access-Control-Allow-Origin: * permits any site to read unauthenticated responses. Browsers block credentials with wildcard, so impact depends on whether responses contain sensitive data.",
                            remediation="Use an explicit origin allow-list for endpoints that return non-public data.",
                            cwe="CWE-942", references=REF, evidence=r.evidence())
                    break

    async def methods(self, ctx):
        r = await ctx.req("OPTIONS", ctx.target_url)
        if not r:
            return
        allow = (r.h("allow") + "," + r.h("access-control-allow-methods")).upper()
        risky = [m for m in ("PUT", "DELETE", "PATCH", "PROPFIND", "MKCOL", "MOVE", "COPY") if re.search(rf"\b{m}\b", allow)]
        if risky:
            ctx.add(check_id="A01-METHODS", owasp=OW, url=ctx.target_url, status=POTENTIAL, severity="low",
                    confidence="tentative", dedupe="site", title=f"Potentially dangerous HTTP methods advertised: {', '.join(risky)}",
                    description=f"The OPTIONS response advertises {', '.join(risky)}. The scanner did not attempt these methods (non-destructive policy). Verify that they require authorization.",
                    impact="Unrestricted write methods (PUT/DELETE/WebDAV) can allow content modification or deletion.",
                    remediation="Disable unused HTTP methods at the web server and enforce authorization on write operations.",
                    cwe="CWE-650", references=REF, evidence=r.evidence())

    async def graphql(self, ctx):
        from .graphql import GraphQLTester
        await GraphQLTester(ctx, OW, V).run()

    async def traversal(self, ctx):
        pts = [p for p in ctx.injection_points()
               if FILE_PARAM.match(p.param) or re.search(r"\.\w{2,4}$|/", p.params.get(p.param, "") or "")]
        for pt in pts[:15]:
            for payload, sig in TRAVERSAL:
                r = await ctx.send(pt, payload)
                if r and sig.search(r.text):
                    base = await ctx.send(pt, pt.params.get(pt.param) or "test")
                    if base and sig.search(base.text):
                        break
                    m = sig.search(r.text)
                    ctx.add(check_id="A01-PATH-TRAVERSAL", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED,
                            confidence="certain", vector=V["traversal"], title="Path traversal / local file inclusion",
                            description=f"Parameter '{pt.param}' ({pt.method}) returned the contents of a system file when given the payload '{payload}'.",
                            impact="Attackers can read arbitrary files such as source code, credentials and configuration, and in some cases achieve code execution.",
                            remediation="Never pass user input to filesystem APIs; map identifiers to an allow-list of files and canonicalise paths before use.",
                            cwe="CWE-22", references=REF + ["https://owasp.org/www-community/attacks/Path_Traversal"],
                            evidence={**r.evidence(m.group(0)), "payload": payload})
                    break

    async def ssrf(self, ctx):
        """SSRF (merged into A01 in OWASP 2025): URL-taking parameters that make the server fetch for us.
        Probes cloud metadata first (strongest proof) and a closed loopback port; requires the signal
        to be absent from the response for a benign external URL."""
        pts = [p for p in ctx.injection_points() if SSRF_PARAM.match(p.param) and p.method == "GET"]
        for pt in pts[:10]:
            base = await ctx.send(pt, "https://example.com/")
            if base is None or SSRF_SIGS.search(base.text):
                continue
            for probe in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:1/"):
                r = await ctx.send(pt, probe)
                m = SSRF_SIGS.search(r.text) if r else None
                if not m:
                    continue
                meta = bool(META_SIGS.search(r.text))
                ctx.add(check_id="A01-SSRF", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED if meta else POTENTIAL,
                        confidence="certain" if meta else "firm",
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N" if meta else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
                        title="Server-side request forgery" + (" - cloud metadata reachable" if meta else ""),
                        description=f"Supplying {probe} in parameter '{pt.param}' made the server issue a request on our behalf: the response contains "
                                    f"'{m.group(0)}', which is absent for a benign external URL.",
                        impact="Attackers can reach internal services and cloud metadata endpoints, typically leading to cloud credential theft.",
                        remediation="Fetch only allow-listed destinations, resolve and block private/link-local addresses, disable redirects, and route egress through a proxy.",
                        cwe="CWE-918", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"],
                        evidence={**r.evidence(m.group(0)), "payload": probe})
                break

    async def open_redirect(self, ctx):
        pts = [p for p in ctx.injection_points() if REDIRECT_PARAM.match(p.param)]
        marker = f"owaspscan-{rand_token()}.example"
        for pt in pts[:10]:
            for payload in (f"https://{marker}/", f"//{marker}/", f"/\\{marker}/"):
                r = await ctx.send(pt, payload, follow_redirects=False)
                if not r:
                    continue
                loc = r.h("location")
                refresh = re.search(r'http-equiv=["\']?refresh["\']?[^>]*url=([^"\'>]+)', r.text, re.I)
                target = loc or (refresh.group(1) if refresh else "")
                host = urlsplit(target if "://" in target or target.startswith("//") else "http://x" + target).hostname or ""
                if marker in host or (target.startswith(("//" + marker, "/\\" + marker))):
                    ctx.add(check_id="A01-OPEN-REDIRECT", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED,
                            confidence="certain", vector=V["open_redirect"], title="Open redirect",
                            description=f"Parameter '{pt.param}' redirects the browser to an arbitrary external host (payload '{payload}').",
                            impact="Enables convincing phishing links using the trusted domain and can be chained with OAuth flows to steal tokens.",
                            remediation="Only redirect to relative paths or an allow-list of destinations; reject absolute or protocol-relative URLs.",
                            cwe="CWE-601", references=REF, evidence={**r.evidence(), "payload": payload})
                    break

    async def idor(self, ctx):
        cands = []
        for u in ctx.site.param_urls:
            sp = urlsplit(u)
            params = dict(parse_qsl(sp.query, keep_blank_values=True))
            for k, v in params.items():
                if ID_PARAM.search(k) and v.isdigit() and len(v) < 12:
                    cands.append((u, sp, params, k, int(v)))
        seen = set()
        for u, sp, params, k, v in cands[:8]:
            key = (sp.path, k)
            if key in seen:
                continue
            seen.add(key)
            orig = ctx.site.pages.get(u)
            base_r = orig.resp if orig else await ctx.get(u)
            if not base_r or base_r.status != 200:
                continue
            for nv in (v + 1, v - 1 if v > 1 else v + 2):
                p2 = dict(params)
                p2[k] = str(nv)
                u2 = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(p2), ""))
                r = await ctx.get(u2)
                if not r or r.status != 200 or ctx.is_soft404(r):
                    continue
                sim = similarity(base_r.text, r.text)
                if 0.5 < sim < 0.995 and len(r.body) > 200:
                    ctx.add(check_id="A01-IDOR", owasp=OW, url=urlunsplit((sp.scheme, sp.netloc, sp.path, "", "")), parameter=k,
                            status=POTENTIAL, confidence="tentative", severity="medium",
                            title="Sequential object identifier accessible (possible IDOR)",
                            description=f"Changing '{k}' from {v} to {nv} returned a different, valid record (similarity {sim:.2f}). If these objects belong to different users, this is an insecure direct object reference. Manual verification with two accounts is required.",
                            impact="Attackers may enumerate and access other users' records by iterating identifiers.",
                            remediation="Enforce object-level authorization checks server-side; consider non-guessable identifiers as defence in depth.",
                            cwe="CWE-639", references=REF, evidence={**r.evidence(), "original_url": u, "modified_url": u2})
                    break

    def csrf(self, ctx):
        state_cookies = {n.lower() for n in ctx.client.cookies}
        samesite_ok = True
        for _, raw in ctx.client.cookie_log:
            if "samesite=strict" not in raw.lower() and "samesite=lax" not in raw.lower():
                samesite_ok = False
        for f in ctx.site.forms:
            if f.method != "POST":
                continue
            names = [i["name"] for i in f.inputs]
            has_token = any(re.search(r"csrf|xsrf|token|nonce|authenticity|__requestverificationtoken|_wpnonce", n, re.I) for n in names)
            if has_token:
                continue
            login_like = f.has_password and len([i for i in f.inputs if i.get("type") not in ("hidden", "submit")]) <= 3
            ctx.add(check_id="A01-CSRF", owasp=OW, url=f.action, parameter="", status=POTENTIAL,
                    confidence="tentative", vector=V["missing_header_low"] if (login_like or samesite_ok) else V["csrf"],
                    title="State-changing form without anti-CSRF token",
                    description=f"The POST form on {f.page_url} (action {f.action}) contains no recognisable anti-CSRF token"
                                + ("; session cookies also lack SameSite=Lax/Strict." if not samesite_ok and state_cookies else ".")
                                + " Custom header or SameSite-based defences may exist; verify manually.",
                    impact="An attacker's page could submit this form on behalf of an authenticated victim.",
                    remediation="Use synchroniser tokens or double-submit cookies, set SameSite=Lax/Strict on session cookies, and verify Origin/Referer on state-changing requests.",
                    cwe="CWE-352", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
                    evidence={"snippet": f.html[:1500], "url": f.page_url})

    async def authz_bypass(self, ctx):
        """Paths that answered 401/403: does a proxy/framework mismatch let the request through anyway?
        A bypass needs a 2xx with a body that differs from the soft-404 page and is not a login form."""
        paths = list(dict.fromkeys(ctx.shared.get("protected_paths", [])))[:6]
        rec = {"state": "present" if paths else "not_testable", "tests": [], "paths": paths}
        ctx.shared.setdefault("controls", {})["access_control"] = rec
        for p in paths:
            base = await ctx.get(ctx.url(p), follow_redirects=False, max_body=100_000)
            if not base or base.status not in (401, 403):
                continue
            stripped = p.rstrip("/") or "/"
            variants = [
                ("X-Original-URL header", ctx.url("/"), {"X-Original-URL": p}),
                ("X-Rewrite-URL header", ctx.url("/"), {"X-Rewrite-URL": p}),
                ("trailing dot segment", ctx.url(stripped + "/."), None),
                ("double slash", ctx.origin + "/" + stripped, None),
                ("path parameter ;", ctx.url(stripped + ";/"), None),
                ("Tomcat ..;/ traversal", ctx.url(stripped + "/..;/" + stripped.lstrip("/").split("/")[-1]), None),
                ("case variation", ctx.url(stripped.upper()), None),
                ("URL-encoded first character", ctx.url("/%" + format(ord(stripped[1]), "02x") + stripped[2:]) if len(stripped) > 1 else None, None),
                ("spoofed loopback client address", ctx.url(p), {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}),
            ]
            for label, url, hdrs in variants:
                if not url:
                    continue
                r = await ctx.get(url, headers=hdrs, follow_redirects=False, max_body=100_000)
                ok = (r is not None and 200 <= r.status < 300 and r.body and not ctx.is_soft404(r)
                      and not re.search(r'type=["\']?password', r.text, re.I)
                      and similarity(r.text, ctx.baseline.text if ctx.baseline else "") < 0.9)
                if ok and hdrs and {"X-Original-URL", "X-Rewrite-URL"} & set(hdrs):
                    plain = await ctx.get(ctx.url("/"), follow_redirects=False, max_body=100_000)  # header must change the answer
                    ok = plain is not None and similarity(plain.text, r.text) < 0.9
                rec["tests"].append({"path": p, "name": label, "result": "bypassed" if ok else "held"})
                if ok:
                    rec["state"] = "bypassed"
                    ctx.add(check_id="A01-AUTHZ-BYPASS", owasp=OW, url=ctx.url(p), status=CONFIRMED, confidence="firm",
                            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                            title=f"Access control on {p} bypassed ({label})",
                            description=f"{p} refuses direct requests (HTTP {base.status}), but the same resource was served "
                                        f"(HTTP {r.status}) through the {label} variant. The check runs in a front component "
                                        "(proxy, gateway or middleware) that parses the request differently from the application.",
                            impact="Protected functionality is reachable without authorization.",
                            remediation="Enforce authorization in the application on the route it actually serves (not only on a "
                                        "proxy path rule), normalise paths before matching, and strip X-Original-URL/X-Rewrite-URL at the edge.",
                            cwe="CWE-863", references=REF + ["https://portswigger.net/web-security/access-control"],
                            evidence={**r.evidence(), "blocked_status": base.status, "variant": label,
                                      "how_detected": f"direct request {base.status}; {label} {r.status}"})
                    break
        if paths and rec["state"] == "present":
            rec["state"] = "tested"

    async def csrf_enforcement(self, ctx):
        """Forms that carry an anti-CSRF token: is the token actually checked? Submits the form three times (valid,
        missing, forged token); a defence is bypassed only when both bad submissions get the valid one's result."""
        rec = {"state": "not_testable", "tests": []}
        ctx.shared.setdefault("controls", {})["csrf"] = rec
        tok_rx = re.compile(r"csrf|xsrf|authenticity|__requestverificationtoken|_wpnonce|_token$", re.I)
        reject = re.compile(r"csrf|xsrf|invalid token|token (?:mismatch|invalid|expired|missing)|forbidden|session expired", re.I)
        tested = 0
        for f in ctx.site.forms:
            if tested >= 3 or f.method != "POST" or "multipart" in f.enctype or f.has_password:
                continue
            if (urlsplit(f.action).hostname or "") != ctx.host:
                continue
            tnames = [i["name"] for i in f.inputs if i.get("name") and tok_rx.search(i["name"])]
            if not tnames:
                continue
            tname = tnames[0]
            page = await ctx.get(f.page_url, max_body=300_000)
            if not page:
                continue
            q = "[\"']?"
            m = re.search(r"name=" + q + re.escape(tname) + q + r"[^>]*?value=" + q + r"([^\"'\s>]+)", page.text) or \
                re.search(r"value=" + q + r"([^\"'\s>]+)" + q + r"[^>]*?name=" + q + re.escape(tname) + r"\b", page.text)
            if not m:
                continue
            from .base import default_value
            params = {i["name"]: default_value(i) for i in f.inputs if i.get("name") and i.get("type") != "file"}
            params[tname] = m.group(1)
            hdr = {"Content-Type": "application/x-www-form-urlencoded"}
            ok = await ctx.req("POST", f.action, content=urlencode(params), headers=hdr, follow_redirects=False)
            if not ok or ok.status >= 400:
                continue
            tested += 1
            missing = {k: v for k, v in params.items() if k != tname}
            forged = dict(params, **{tname: rand_token(len(m.group(1)) if len(m.group(1)) < 64 else 32)})
            r_missing = await ctx.req("POST", f.action, content=urlencode(missing), headers=hdr, follow_redirects=False)
            r_forged = await ctx.req("POST", f.action, content=urlencode(forged), headers=hdr, follow_redirects=False)

            def same(r):
                return (r is not None and r.status == ok.status and similarity(r.text, ok.text) >= 0.95
                        and not reject.search(r.text[:5000]) and r.h("location") == ok.h("location"))
            bypass = same(r_missing) and same(r_forged)
            rec["tests"].append({"form": f.action, "token": tname, "result": "bypassed" if bypass else "held"})
            if bypass:
                rec["state"] = "bypassed"
                ctx.add(check_id="A01-CSRF-TOKEN-NOT-VALIDATED", owasp=OW, url=f.action, parameter=tname, status=CONFIRMED,
                        confidence="firm", vector=V["csrf"], title="Anti-CSRF token present but not validated",
                        description=f"The form on {f.page_url} carries '{tname}', but submitting it without the token and with a "
                                    f"random token produced the same result as a valid submission (HTTP {ok.status}).",
                        impact="The token gives no protection: an attacker's page can submit this form as a logged-in victim.",
                        remediation="Validate the token server-side on every state-changing request (constant-time compare against "
                                    "the session's token) and reject missing tokens; framework CSRF middleware must not be "
                                    "exempted for this route.",
                        cwe="CWE-352", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"],
                        evidence={**r_forged.evidence(), "how_detected": "valid, missing and forged token submissions compared"})
        if tested and rec["state"] != "bypassed":
            rec["state"] = "tested"
