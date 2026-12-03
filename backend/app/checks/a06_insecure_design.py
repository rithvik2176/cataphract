"""A06:2025 Insecure Design."""
import asyncio
import re

from .base import INFORMATIONAL, NOT_ASSESSABLE, POTENTIAL, Check, V

OW = "A06"
REF = ["https://owasp.org/Top10/2025/A06_2025-Insecure_Design/"]
CAPTCHA = re.compile(r"g-recaptcha|grecaptcha|h-captcha|hcaptcha|cf-turnstile|captcha", re.I)
RL_HEADERS = ("ratelimit-limit", "ratelimit-remaining", "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit-limit", "retry-after", "ratelimit-policy")
TAMPER = re.compile(r"^(?:price|amount|total|cost|subtotal|discount|coupon_?value|qty_price|role|is_?admin|admin|isadmin|privilege|permission|level|user_?type|account_?type|approved|verified|balance|credit|user_?id|uid|owner)$", re.I)
SENSITIVE_FLOW = re.compile(r"regist|signup|sign-up|sign_up|create.?account|forgot|reset|recover|contact|newsletter|subscribe|invite|feedback|comment", re.I)


class A06(Check):
    id = OW
    name = "Insecure Design"
    title = "A06:2025 – Insecure Design"
    description = "Anti-automation and rate-limiting controls, business-logic tampering indicators in client-controlled fields, and sensitive workflows exposed over GET."
    tests = ["Rate limiting on burst of requests (small, bounded burst)",
             "Rate-limit effectiveness: spoofed client-IP headers (X-Forwarded-For and five others) and path variants, each "
             "bracketed by plain requests that must stay limited","CAPTCHA / anti-automation on abuse-prone workflows",
             "Client-controlled business-logic fields (price, role, isAdmin…)", "Sensitive data submitted via GET forms",
             "Unrestricted file upload surfaces"]
    not_assessable = ["Threat modelling, secure design patterns and business-rule correctness",
                      "Multi-step workflow integrity (e.g. skipping payment steps) without functional knowledge"]

    async def run(self, ctx):
        await self.rate_limit(ctx)
        self.forms(ctx)
        if getattr(ctx.cfg, "submit_forms", False):  # writes files to the target: opt-in only
            from .upload import UploadTester
            await UploadTester(ctx).run()
        ctx.add(check_id="A06-DESIGN-REVIEW", owasp=OW, title="Business-logic and threat-model review required", status=NOT_ASSESSABLE,
                severity="info", confidence="certain", dedupe="site",
                description="Insecure design flaws (missing controls in workflows, trust-boundary errors, abuse cases) generally require understanding of intended business behaviour and cannot be fully detected by automated external testing.",
                remediation="Perform threat modelling, define abuse cases, use secure design patterns and reference architectures, and include business-logic testing in manual assessments.",
                references=REF + ["https://owasp.org/www-project-threat-modeling/"])

    async def rate_limit(self, ctx):
        login = next((f for f in ctx.site.forms if f.has_password), None)
        target = login.page_url if login else ctx.target_url
        n = 15
        rs = await ctx.gather([ctx.get(target, max_body=50_000) for _ in range(n)])
        rs = [r for r in rs if r]
        if not rs:
            return
        limited = [r for r in rs if r.status in (429, 503) or any(r.h(h) for h in RL_HEADERS)]
        if limited:
            r = limited[0]
            ctx.add(check_id="A06-RATE-LIMIT-OK", owasp=OW, url=target, status=INFORMATIONAL, severity="info", confidence="firm",
                    dedupe="site", title="Rate-limiting controls observed",
                    description=f"Within a burst of {n} requests the server returned HTTP {r.status} and/or rate-limit headers.",
                    remediation="No action required; ensure limits also apply to authentication and API endpoints.", references=REF,
                    evidence=r.evidence())
            ctx.shared["rate_limited"] = True
            if ctx.cfg.max_injection_points > 0 and ctx.feature("web.control_validation"):  # active profiles only (Basic sends no spoofed headers)
                await self.rate_limit_bypass(ctx, target)
            else:
                ctx.shared.setdefault("controls", {})["rate_limit"] = {"state": "present", "endpoint": target, "tests": []}
        else:
            ctx.shared.setdefault("controls", {})["rate_limit"] = {"state": "absent", "endpoint": target, "burst": n}
            ctx.add(check_id="A06-NO-RATE-LIMIT", owasp=OW, url=target, status=POTENTIAL, confidence="tentative",
                    vector=V["no_rate_limit"], severity="low", dedupe="site", title="No observable rate limiting",
                    description=f"A burst of {n} rapid requests to {target} all succeeded (statuses: {sorted({r.status for r in rs})}) without HTTP 429 or rate-limit headers. Limits may exist at higher thresholds or on other endpoints.",
                    impact="Lack of anti-automation enables credential stuffing, scraping, enumeration and resource exhaustion.",
                    remediation="Apply per-IP and per-account rate limits on authentication, registration, password-reset and API endpoints; return 429 with Retry-After.",
                    cwe="CWE-770", references=REF, evidence=rs[-1].evidence())

    async def rate_limit_bypass(self, ctx, target: str):
        """The limit tripped: does it key on something the client controls? Each spoofed request is bracketed by
        plain requests that must still be limited, so a limit window expiring can't look like a bypass."""
        rec = {"state": "present", "endpoint": target, "tests": []}
        ctx.shared.setdefault("controls", {})["rate_limit"] = rec

        def limited(r):
            return r is not None and r.status in (429, 503)

        before = await ctx.get(target, max_body=20_000)
        if not limited(before):
            rec["tests"].append({"name": "limit_holds", "result": "inconclusive",
                                 "detail": f"After the burst a plain request returned HTTP {before.status if before else 'no response'}; "
                                           "the limit only shows as headers, so bypass could not be measured"})
            return
        variants = [("X-Forwarded-For", "203.0.113.{n}"), ("X-Real-IP", "203.0.113.{n}"), ("X-Client-IP", "203.0.113.{n}"),
                    ("True-Client-IP", "203.0.113.{n}"), ("Forwarded", "for=203.0.113.{n}"), ("X-Originating-IP", "203.0.113.{n}")]
        from urllib.parse import urlsplit, urlunsplit
        sp = urlsplit(target)
        path_variants = []
        if sp.path and sp.path != "/":
            path_variants = [urlunsplit((sp.scheme, sp.netloc, sp.path.rstrip("/") + "/", sp.query, "")),
                             urlunsplit((sp.scheme, sp.netloc, sp.path.upper(), sp.query, ""))]
        for i, (hname, tmpl) in enumerate(variants):
            ok = 0
            for k in range(2):
                spoof = await ctx.get(target, headers={hname: tmpl.format(n=10 + i * 2 + k)}, max_body=20_000)
                after = await ctx.get(target, max_body=20_000)
                if spoof is not None and spoof.status < 400 and limited(after):
                    ok += 1
            rec["tests"].append({"name": f"header:{hname}", "result": "bypassed" if ok == 2 else "held"})
            if ok == 2:
                rec["state"] = "bypassed"
                login = "login" in target.lower() or any(f.has_password and f.page_url == target for f in ctx.site.forms)
                ctx.add(check_id="A06-RATE-LIMIT-BYPASS", owasp=OW, url=target, status="confirmed", confidence="certain",
                        vector=V["brute_force"] if login else V["no_rate_limit"], dedupe="site",
                        title=f"Rate limit bypassed with a spoofed {hname} header",
                        description=f"After the limit tripped (HTTP {before.status}), requests carrying a different {hname} value each "
                                    f"time succeeded twice, while plain requests in between were still refused. The limiter keys on a "
                                    f"client-supplied header instead of the connection address.",
                        impact="Attackers rotate the header to get unlimited attempts: credential stuffing, OTP or reset-code "
                               "brute forcing and scraping proceed as if no limit existed.",
                        remediation="Key limits on the real client address: trust X-Forwarded-For only from your own proxies "
                                    "(e.g. Express 'trust proxy' set to the proxy count, Django/Flask ProxyFix with x_for=1), and add "
                                    "per-account limits on login, OTP and reset endpoints.",
                        cwe="CWE-290", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"],
                        evidence={**spoof.evidence(), "how_detected": f"plain {before.status} → spoofed {spoof.status} → plain {after.status}, twice"})
                return
        for pv in path_variants:
            r = await ctx.get(pv, max_body=20_000)
            after = await ctx.get(target, max_body=20_000)
            ok = r is not None and r.status < 400 and limited(after)
            rec["tests"].append({"name": f"path:{urlsplit(pv).path}", "result": "bypassed" if ok else "held"})
            if ok:
                rec["state"] = "bypassed"
                ctx.add(check_id="A06-RATE-LIMIT-BYPASS", owasp=OW, url=target, status="confirmed", confidence="firm",
                        vector=V["no_rate_limit"], dedupe="site", title="Rate limit bypassed through a path variant",
                        description=f"While {sp.path} was rate limited, {urlsplit(pv).path} was served normally (HTTP {r.status}).",
                        impact="The limit is applied to an exact path string, so trivial variations escape it.",
                        remediation="Apply limits after path normalisation (case, trailing slash) or on the route handler itself.",
                        cwe="CWE-770", references=REF, evidence=r.evidence())
                return
        rec["state"] = "tested"

    def forms(self, ctx):
        for f in ctx.site.forms:
            names = [i["name"] for i in f.inputs]
            text = f.action + " " + " ".join(names) + " " + f.html[:500]
            if SENSITIVE_FLOW.search(text) and not f.has_password or (f.has_password and len([i for i in f.inputs if i.get("type") == "password"]) >= 2):
                if not CAPTCHA.search(f.html):
                    ctx.add(check_id="A06-NO-CAPTCHA", owasp=OW, url=f.action, status=POTENTIAL, confidence="tentative", severity="low",
                            vector=V["no_rate_limit"], title="Abuse-prone workflow without visible anti-automation",
                            description=f"The form on {f.page_url} (action {f.action}) appears to be a registration/contact/reset workflow and has no CAPTCHA or similar challenge in its markup.",
                            impact="Attackers can automate account creation, spam, or enumeration through this workflow.",
                            remediation="Add server-side rate limiting and, where appropriate, CAPTCHA or proof-of-work challenges.",
                            cwe="CWE-799", references=REF, evidence={"snippet": f.html[:1500], "url": f.page_url})
            hidden = [i for i in f.inputs if i.get("type") == "hidden" and TAMPER.match(i["name"])]
            if hidden:
                ctx.add(check_id="A06-CLIENT-TRUST", owasp=OW, url=f.action, parameter=", ".join(i["name"] for i in hidden),
                        status=POTENTIAL, confidence="tentative", severity="medium",
                        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                        title="Business-critical value controlled by client (hidden field)",
                        description="The form carries security- or price-relevant values in hidden fields: " + ", ".join(f"{i['name']}={i.get('value')}" for i in hidden) + ". If the server trusts these values, users can tamper with them.",
                        impact="Price manipulation, privilege escalation or acting on behalf of other users.",
                        remediation="Derive prices, roles and ownership server-side; never trust client-supplied values for authorization or pricing.",
                        cwe="CWE-602", references=REF, evidence={"snippet": f.html[:1500], "url": f.page_url})
            if f.method == "GET" and any(i.get("type") == "password" or re.search(r"card|cvv|ssn", i["name"], re.I) for i in f.inputs):
                ctx.add(check_id="A06-GET-SENSITIVE", owasp=OW, url=f.action, status=POTENTIAL, confidence="firm", severity="medium",
                        vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", title="Sensitive form submitted with GET",
                        description=f"The form on {f.page_url} sends password/payment fields using the GET method, placing them in the URL.",
                        impact="Credentials leak into browser history, logs, proxies and Referer headers.",
                        remediation="Use POST for any form carrying sensitive data.", cwe="CWE-598", references=REF,
                        evidence={"snippet": f.html[:1500], "url": f.page_url})
            if any(i.get("type") == "file" for i in f.inputs) or "multipart" in f.enctype:
                accept = re.search(r'accept=["\']([^"\']+)', f.html)
                ctx.add(check_id="A06-UPLOAD", owasp=OW, url=f.action, status=POTENTIAL, confidence="tentative", severity="info",
                        title="File upload functionality discovered",
                        description=f"A file upload form exists on {f.page_url}" + (f" (client-side accept='{accept.group(1)}', which is not a security control)" if accept else "") + ". Upload handling is exercised only when the scan enables form submission (it writes test files).",
                        impact="Unrestricted upload can lead to stored XSS, malware hosting or remote code execution.",
                        remediation="Validate type by content, rename files, store outside the web root, scan for malware and set Content-Disposition: attachment.",
                        cwe="CWE-434", references=REF, evidence={"snippet": f.html[:1500], "url": f.page_url})
