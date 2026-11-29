"""A05:2025 Injection – safe, non-destructive payloads only.

* XSS: unique inert marker tags (<owzX..>) – no script executes.
* SQLi: syntax-breaking quotes (error-based) and boolean tautology/contradiction
  pairs compared against a stable baseline. No UNION/stacked/time-based or
  data-modifying payloads.
* OS command / template injection: arithmetic echo canaries whose evaluated
  result never appears literally in the payload.
"""
import html as htmlmod
import re
from urllib.parse import urlsplit

from .base import CONFIRMED, NOT_ASSESSABLE, POTENTIAL, Check, V, rand_token, similarity
from .signatures import SQL_ERRORS

OW = "A05"
REF = ["https://owasp.org/Top10/2025/A05_2025-Injection/"]
DOM_SOURCES = r"(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer|cookie)|window\.name)"
DOM_SINKS = re.compile(
    rf"(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write(?:ln)?\s*\(|eval\s*\(|setTimeout\s*\(\s*['\"]?|insertAdjacentHTML\s*\(|\$\([^)]*\)\.html\s*\()[^;\n]{{0,120}}{DOM_SOURCES}")


class A05(Check):
    id = OW
    name = "Injection"
    title = "A05:2025 – Injection"
    description = "Reflected & stored XSS (inert markers), error- and boolean-based SQL injection, OS command and template injection canaries, CRLF/header injection, host-header injection and DOM-XSS sink analysis."
    tests = ["Reflected XSS – HTML context tag injection", "Reflected XSS – attribute breakout",
             "Stored XSS – canary persistence across pages (requires form submission)",
             "SQL injection – error-based (DB error signatures)", "SQL injection – boolean-based differential",
             "OS command injection – arithmetic echo canary", "Server-side template injection – expression canary",
             "CRLF / HTTP response header injection", "Host header injection", "DOM-based XSS source→sink patterns"]
    not_assessable = ["Blind / time-based injection (skipped to avoid load on the target)",
                      "Second-order injection in back-office systems"]

    async def run(self, ctx):
        pts = ctx.injection_points()
        ctx.log(f"Testing {len(pts)} injection point(s)")
        if not pts:
            ctx.add(check_id="A05-NO-INPUTS", owasp=OW, title="No injectable inputs discovered", status=NOT_ASSESSABLE,
                    severity="info", confidence="certain", dedupe="site",
                    description="The crawler found no query parameters or forms in scope" + ("" if ctx.cfg.submit_forms else " (POST form submission is disabled)") + ". Injection testing coverage is limited.",
                    remediation="Increase crawl depth, provide authenticated session headers, or enable form submission for deeper coverage.",
                    references=REF)
        for i in range(0, len(pts), 4):
            await ctx.gather([self.test_point(ctx, p) for p in pts[i:i + 4]])
        await self.host_header(ctx)
        self.dom(ctx)
        if ctx.cfg.submit_forms and ctx.canaries:
            await self.stored(ctx)

    async def test_point(self, ctx, pt):
        base_val = pt.params.get(pt.param) or "test"
        base = await ctx.send(pt, base_val)
        if base is None:
            return
        await self.xss(ctx, pt, base)
        await self.sqli(ctx, pt, base, base_val)
        await self.cmd_ssti(ctx, pt, base, base_val)
        await self.crlf(ctx, pt)

    async def xss(self, ctx, pt, base):
        tok = rand_token(8)
        tag = f"owzx{tok}"
        payload = f"'\"><{tag}>"
        r = await ctx.send(pt, payload)
        ctx.canaries[tag] = pt
        if not r:
            return
        if f"<{tag}>" in r.text and r.is_html:
            ctx.add(check_id="A05-XSS-REFLECTED", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED,
                    confidence="firm", vector=V["xss_reflected"], title="Reflected cross-site scripting (XSS)",
                    description=f"The {pt.method} parameter '{pt.param}' is reflected into the HTML response without encoding: the inert marker tag <{tag}> injected via '{payload}' appeared verbatim.",
                    impact="Attackers can execute JavaScript in victims' browsers via crafted links, stealing sessions or performing actions as the user.",
                    remediation="Context-aware output encoding for all untrusted data, use framework auto-escaping, and deploy a strict CSP.",
                    cwe="CWE-79", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
                    evidence={**r.evidence(f"<{tag}>"), "payload": payload})
            return
        tok2 = rand_token(8)
        p2 = f"owzq{tok2}\" owzattr=\"1"
        r2 = await ctx.send(pt, p2)
        if r2 and r2.is_html and re.search(rf"<[^>]+=\s*\"[^\"]*owzq{tok2}\" owzattr=\"1", r2.text):
            ctx.add(check_id="A05-XSS-ATTR", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED, confidence="firm",
                    vector=V["xss_reflected"], title="Reflected XSS – HTML attribute injection",
                    description=f"Parameter '{pt.param}' breaks out of a double-quoted HTML attribute; an injected attribute appeared in a tag unencoded.",
                    impact="Attackers can add event-handler attributes (e.g. onfocus) to execute JavaScript.",
                    remediation="HTML-attribute-encode untrusted data and always quote attributes.",
                    cwe="CWE-79", references=REF, evidence={**r2.evidence(f"owzq{tok2}"), "payload": p2})
            return
        if r2 and f"owzq{tok2}" in r2.text and re.search(rf"<script[^>]*>[^<]*owzq{tok2}\"", r2.text, re.I):
            ctx.add(check_id="A05-XSS-SCRIPT", owasp=OW, url=pt.url, parameter=pt.param, status=POTENTIAL, confidence="tentative",
                    vector=V["xss_reflected"], title="Unencoded reflection inside <script> block",
                    description=f"Parameter '{pt.param}' is reflected inside a script block with quotes intact. Manual verification is needed to confirm exploitability.",
                    impact="May allow breaking out of a JavaScript string to execute arbitrary code.",
                    remediation="JavaScript-encode data placed in scripts, or pass data via JSON in data attributes.",
                    cwe="CWE-79", references=REF, evidence={**r2.evidence(f"owzq{tok2}"), "payload": p2})

    async def sqli(self, ctx, pt, base, base_val):
        base_errs = {n for n, rx in SQL_ERRORS.items() if rx.search(base.text)}
        for payload in ("'", "\"", "')", "1'\""):
            val = base_val + payload
            r = await ctx.send(pt, val)
            if not r:
                continue
            for db, rx in SQL_ERRORS.items():
                if db in base_errs:
                    continue
                m = rx.search(r.text)
                if m:
                    ctx.add(check_id="A05-SQLI-ERROR", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED,
                            confidence="firm", vector=V["sqli"], title=f"SQL injection (error-based, {db})",
                            description=f"Appending {payload!r} to parameter '{pt.param}' produced a {db} database error that does not appear in the baseline response, indicating the input is concatenated into a SQL query.",
                            impact="Attackers can read or modify database contents, bypass authentication and potentially execute commands on the database server.",
                            remediation="Use parameterised queries / prepared statements everywhere; never build SQL with string concatenation. Apply least privilege to DB accounts.",
                            cwe="CWE-89", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
                            evidence={**r.evidence(m.group(0)), "payload": val})
                    return
        # Boolean-based differential (requires stable baseline).
        base2 = await ctx.send(pt, base_val)
        if not base2 or similarity(base.text, base2.text) < 0.98 or base.status != base2.status:
            return
        numeric = base_val.isdigit()
        pairs = [(f"{base_val} AND 7391=7391", f"{base_val} AND 7391=7392")] if numeric else []
        pairs += [(f"{base_val}' AND '7391'='7391", f"{base_val}' AND '7391'='7392"),
                  (f"{base_val}\" AND \"7391\"=\"7391", f"{base_val}\" AND \"7391\"=\"7392")]
        for t, f in pairs:
            rt = await ctx.send(pt, t)
            rf = await ctx.send(pt, f)
            if not rt or not rf:
                continue
            st, sf = similarity(base.text, rt.text), similarity(base.text, rf.text)
            if st > 0.97 and sf < 0.85 and similarity(rt.text, rf.text) < 0.85:
                rt2 = await ctx.send(pt, t)
                rf2 = await ctx.send(pt, f)
                if rt2 and rf2 and similarity(rt.text, rt2.text) > 0.97 and similarity(rf.text, rf2.text) > 0.97:
                    ctx.add(check_id="A05-SQLI-BOOLEAN", owasp=OW, url=pt.url, parameter=pt.param, status=POTENTIAL,
                            confidence="firm", vector=V["sqli_potential"], severity="high",
                            title="SQL injection (boolean-based, inferred)",
                            description=f"For parameter '{pt.param}', a true condition ({t!r}) reproduced the baseline page (similarity {st:.2f}) while a false condition ({f!r}) changed it (similarity {sf:.2f}), consistently across repeated requests.",
                            impact="Indicates the input influences SQL query logic; attackers can extract data bit-by-bit.",
                            remediation="Use parameterised queries / prepared statements; validate input types.",
                            cwe="CWE-89", references=REF, evidence={**rf.evidence(), "true_payload": t, "false_payload": f,
                                                                       "true_similarity": round(st, 3), "false_similarity": round(sf, 3)})
                    return

    async def cmd_ssti(self, ctx, pt, base, base_val):
        tok = rand_token(4)
        expect = f"owzc{tok}1337"
        cmd_payloads = [f";echo owzc{tok}$((1300+37))", f"|echo owzc{tok}$((1300+37))", f"$(echo owzc{tok}$((1300+37)))",
                        f"`echo owzc{tok}$((1300+37))`", f"&echo owzc{tok}%COMSPEC:~0,0%1337&"]
        if expect not in base.text:
            for p in cmd_payloads:
                r = await ctx.send(pt, base_val + p)
                if r and expect in r.text:
                    ctx.add(check_id="A05-CMDI", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED, confidence="certain",
                            vector=V["rce"], title="OS command injection",
                            description=f"Parameter '{pt.param}' is passed to a system shell: the payload {p!r} caused the server to output the evaluated marker '{expect}', which is not present in the payload itself.",
                            impact="Full remote code execution on the server under the web application's account.",
                            remediation="Never pass user input to shell commands; use language APIs with argument arrays and strict allow-lists.",
                            cwe="CWE-78", references=REF + ["https://owasp.org/www-community/attacks/Command_Injection"],
                            evidence={**r.evidence(expect), "payload": base_val + p})
                    return
        tok = rand_token(4)
        for p, label in ((f"owzt{tok}{{{{1300*3+37}}}}", "Jinja2/Twig/Handlebars-style"), (f"owzt{tok}${{1300*3+37}}", "EL/Freemarker/JS template literal"),
                         (f"owzt{tok}<%= 1300*3+37 %>", "ERB/EJS"), (f"owzt{tok}#{{1300*3+37}}", "Ruby/Pug interpolation")):
            r = await ctx.send(pt, p)
            if r and f"owzt{tok}3937" in r.text:
                ctx.add(check_id="A05-SSTI", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED, confidence="firm",
                        vector=V["rce"], title=f"Server-side template / expression injection ({label})",
                        description=f"The expression in {p!r} was evaluated by the server (output contained owzt{tok}3937).",
                        impact="Template injection usually leads to remote code execution on the server.",
                        remediation="Never render user input as a template; pass it as data to a sandboxed template engine.",
                        cwe="CWE-1336", references=REF + ["https://portswigger.net/web-security/server-side-template-injection"],
                        evidence={**r.evidence(f"owzt{tok}3937"), "payload": p})
                return

    async def crlf(self, ctx, pt):
        tok = rand_token(6)
        payload = f"owz\r\nX-Owz-Inject: {tok}"
        r = await ctx.send(pt, payload, follow_redirects=False)
        if r and r.h("x-owz-inject") == tok:
            ctx.add(check_id="A05-CRLF", owasp=OW, url=pt.url, parameter=pt.param, status=CONFIRMED, confidence="certain",
                    vector=V["header_injection"], title="HTTP response header injection (CRLF)",
                    description=f"Parameter '{pt.param}' allows injecting CR/LF characters into response headers; the header X-Owz-Inject was set by the payload.",
                    impact="Enables response splitting, cache poisoning, session fixation via Set-Cookie and XSS.",
                    remediation="Strip or reject CR/LF in any value written to HTTP headers; use framework header APIs.",
                    cwe="CWE-113", references=REF, evidence={**r.evidence(), "payload": repr(payload)})

    async def host_header(self, ctx):
        evil = f"owz{rand_token()}.example"
        r = await ctx.get(ctx.target_url, headers={"Host": evil, "X-Forwarded-Host": evil}, follow_redirects=False)
        if not r:
            return
        loc = r.h("location")
        if evil in loc or re.search(rf"(?:href|src|action)=[\"'](?:https?:)?//{re.escape(evil)}", r.text):
            ctx.add(check_id="A05-HOST-HEADER", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="firm",
                    vector=V["header_injection"], severity="medium", dedupe="site", title="Host header injection",
                    description=f"The application used the attacker-supplied Host/X-Forwarded-Host '{evil}' to build " + ("a redirect Location." if evil in loc else "absolute links in the page."),
                    impact="Can be abused for password-reset poisoning, web cache poisoning and phishing.",
                    remediation="Configure an explicit canonical hostname; do not trust Host / X-Forwarded-Host for URL generation.",
                    cwe="CWE-644", references=REF + ["https://portswigger.net/web-security/host-header"], evidence=r.evidence(evil))

    def dom(self, ctx):
        for s in ctx.site.scripts:
            if not s.content or (s.src and urlsplit(s.src).hostname != ctx.host):
                continue
            m = DOM_SINKS.search(s.content[:500000])
            if m:
                ctx.add(check_id="A05-DOM-XSS", owasp=OW, url=s.src or s.page, status=POTENTIAL, confidence="tentative",
                        severity="medium", vector=V["xss_reflected"], title="Potential DOM-based XSS (source flows to sink)",
                        description="Client-side code appears to pass a URL/DOM-controlled source directly into a dangerous sink.",
                        impact="If exploitable, attackers can execute JavaScript via crafted URLs without server involvement.",
                        remediation="Use textContent / safe DOM APIs, sanitise with DOMPurify, and adopt Trusted Types.",
                        cwe="CWE-79", references=REF + ["https://portswigger.net/web-security/cross-site-scripting/dom-based"],
                        evidence={"snippet": m.group(0)[:400], "url": s.src or s.page})

    async def stored(self, ctx):
        urls = list(ctx.site.pages)[:25]
        results = await ctx.gather([ctx.get(u) for u in urls])
        for u, r in zip(urls, results):
            if not r or not r.is_html:
                continue
            for tag, pt in ctx.canaries.items():
                if f"<{tag}>" in r.text:
                    ctx.add(check_id="A05-XSS-STORED", owasp=OW, url=u, parameter=pt.param, status=CONFIRMED, confidence="firm",
                            vector=V["xss_stored"], title="Stored cross-site scripting (XSS)",
                            description=f"An inert marker tag submitted via {pt.label()} was later rendered unencoded on {u}.",
                            impact="Every visitor of the affected page executes attacker-controlled JavaScript.",
                            remediation="Encode output at render time and sanitise rich-text input with an allow-list sanitizer.",
                            cwe="CWE-79", references=REF, evidence={**r.evidence(f"<{tag}>"), "submitted_via": pt.label()})
                elif htmlmod.escape(f"<{tag}>") in r.text:
                    pass
