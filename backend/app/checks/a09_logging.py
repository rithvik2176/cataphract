"""A09:2025 Security Logging and Alerting Failures."""
import re

from .base import CONFIRMED, INFORMATIONAL, NOT_ASSESSABLE, POTENTIAL, Check, V

OW = "A09"
REF = ["https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/"]
LOG_LINE = re.compile(r"(?m)^\s*\[?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}.{0,40}?(?:ERROR|WARN|INFO|DEBUG|CRITICAL|NOTICE|Exception)|"
                      r"^\S+ \S+ \S+ \[\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] \"(?:GET|POST)")
LOG_FILES = ["/error.log", "/error_log", "/debug.log", "/access.log", "/app.log", "/application.log", "/logs/error.log",
             "/log/error.log", "/logs/app.log", "/storage/logs/laravel.log", "/wp-content/debug.log", "/npm-debug.log",
             "/var/log/app.log", "/log.txt", "/logs.txt"]
DEBUG_ENDPOINTS = {
    "/console": lambda r: "Werkzeug" in r.text and "console" in r.text.lower(),
    "/_profiler/": lambda r: "Symfony Profiler" in r.text,
    "/elmah.axd": lambda r: "Error Log for" in r.text,
    "/trace.axd": lambda r: "Application Trace" in r.text,
    "/__debug__/": lambda r: "djdt" in r.text,
    "/_debugbar/open": lambda r: '"__meta"' in r.text,
    "/telescope": lambda r: "Telescope" in r.text and "laravel" in r.text.lower(),
    "/actuator/loggers": lambda r: '"loggers"' in r.text and '"levels"' in r.text,
    "/actuator/httptrace": lambda r: '"traces"' in r.text,
    "/debug/pprof/": lambda r: "pprof" in r.text and "goroutine" in r.text,
    "/debug/vars": lambda r: '"memstats"' in r.text,
}


class A09(Check):
    id = OW
    name = "Security Logging and Alerting Failures"
    title = "A09:2025 – Security Logging and Alerting Failures"
    description = "Publicly exposed log files, debug consoles and verbose debug output, plus observable security reporting/monitoring indicators (security.txt, CSP/NEL reporting)."
    tests = ["Publicly accessible log files", "Debug consoles & profilers (Werkzeug, Symfony, ELMAH, pprof, actuator)",
             "Framework debug-mode pages observed during scan", "security.txt vulnerability disclosure contact",
             "CSP report-uri / Report-To / NEL reporting endpoints"]
    not_assessable = ["Whether authentication failures, access-control failures and input-validation failures are logged",
                      "Alerting thresholds, log integrity / tamper protection and incident response playbooks"]

    async def run(self, ctx):
        await ctx.gather([self.logs(ctx), self.debug_endpoints(ctx), self.security_txt(ctx)])
        self.debug_pages(ctx)
        self.reporting(ctx)
        ctx.add(check_id="A09-INTERNAL", owasp=OW, title="Internal logging and alerting not externally assessable", status=NOT_ASSESSABLE,
                severity="info", confidence="certain", dedupe="site",
                description="This scan generated many anomalous requests (injection payloads, malformed input, probing). Whether these were logged, raised alerts or were blocked by a WAF/SOC cannot be observed externally.",
                remediation="Review your SIEM / logs for this scan's activity (User-Agent 'OWASPScan') to validate detection coverage; log auth, access-control and input-validation failures with enough context, and alert on anomalies.",
                references=REF)

    async def logs(self, ctx):
        res = await ctx.gather([ctx.probe(p, lambda r: "html" not in r.content_type and len(LOG_LINE.findall(r.text[:50000])) >= 2) for p in LOG_FILES])
        for p, x in zip(LOG_FILES, res):
            if x and x[0] == "confirmed":
                ctx.add(check_id="A09-LOG-EXPOSED", owasp=OW, url=x[1].url, status=CONFIRMED, confidence="certain",
                        vector=V["secret_exposure"], severity="high", title=f"Log file publicly accessible: {p}",
                        description=f"{p} is downloadable and contains application/server log entries.",
                        impact="Logs frequently contain session tokens, credentials, PII, internal paths and stack traces.",
                        remediation="Store logs outside the web root, block access to *.log, and ship logs to a protected central system.",
                        cwe="CWE-532", references=REF, evidence=x[1].evidence())

    async def debug_endpoints(self, ctx):
        paths = list(DEBUG_ENDPOINTS)
        res = await ctx.gather([ctx.probe(p, DEBUG_ENDPOINTS[p]) for p in paths])
        for p, x in zip(paths, res):
            if x and x[0] == "confirmed":
                console = p in ("/console", "/debug/pprof/")
                ctx.add(check_id="A09-DEBUG-ENDPOINT", owasp=OW, url=x[1].url, status=CONFIRMED, confidence="certain",
                        vector=V["debug_console"] if console else V["debug_mode"], title=f"Debug interface exposed: {p}",
                        description=f"The debugging/diagnostic interface at {p} is publicly accessible.",
                        impact="Debug consoles can allow arbitrary code execution; profilers expose requests, credentials and internal state.",
                        remediation="Disable debug tooling in production builds and block these routes at the edge.",
                        cwe="CWE-489", references=REF, evidence=x[1].evidence())

    async def security_txt(self, ctx):
        found = None
        for p in ("/.well-known/security.txt", "/security.txt"):
            st, r = await ctx.probe(p, lambda r: "contact:" in r.text.lower() and "html" not in r.content_type)
            if st == "confirmed":
                found = r
                break
        if found:
            ctx.add(check_id="A09-SECURITY-TXT", owasp=OW, url=found.url, status=INFORMATIONAL, severity="info", confidence="certain",
                    dedupe="site", title="security.txt vulnerability disclosure policy present",
                    description="A security.txt file with a contact is published, indicating a vulnerability reporting process.",
                    references=REF + ["https://securitytxt.org/"], evidence=found.evidence())
        else:
            ctx.add(check_id="A09-NO-SECURITY-TXT", owasp=OW, url=ctx.url("/.well-known/security.txt"), status=CONFIRMED, severity="info",
                    confidence="certain", dedupe="site", title="No security.txt disclosure contact",
                    description="No /.well-known/security.txt was found. Researchers who discover issues have no published channel for reporting them.",
                    remediation="Publish /.well-known/security.txt (RFC 9116) with Contact and Expires fields.",
                    cwe="CWE-1059", references=REF + ["https://www.rfc-editor.org/rfc/rfc9116"])

    def debug_pages(self, ctx):
        for (kind, label), hit in ctx.passive_hits.items():
            if kind != "debug":
                continue
            ctx.add(check_id="A09-DEBUG-MODE", owasp=OW, url=hit["url"], parameter=label, status=CONFIRMED, confidence="firm",
                    vector=V["debug_mode"], severity="high" if "Werkzeug" in label else "medium",
                    title=f"Framework debug mode enabled: {label}",
                    description=f"A response served during the scan contained the {label} page, showing the application runs with debugging enabled.",
                    impact="Debug pages expose source code, configuration, environment variables and sometimes an interactive code console.",
                    remediation="Disable debug mode in production (e.g. DEBUG=False, APP_DEBUG=false) and use generic error pages.",
                    cwe="CWE-489", references=REF, evidence=hit["evidence"])

    def reporting(self, ctx):
        r = ctx.baseline
        csp = r.h("content-security-policy") + r.h("content-security-policy-report-only")
        ind = []
        if "report-uri" in csp or "report-to" in csp:
            ind.append("CSP violation reporting")
        if r.h("nel"):
            ind.append("Network Error Logging (NEL)")
        if r.h("report-to") or r.h("reporting-endpoints"):
            ind.append("Reporting API endpoints")
        if r.h("expect-ct") and "report-uri" in r.h("expect-ct"):
            ind.append("Expect-CT reporting")
        waf = [h for h in ("cf-ray", "x-sucuri-id", "x-akamai-transformed", "x-amzn-waf-action", "x-cdn", "x-iinfo", "akamai-grn") if r.h(h)]
        if waf:
            ind.append("edge/WAF provider headers (" + ", ".join(waf) + ")")
        if ind:
            ctx.add(check_id="A09-MONITORING-OK", owasp=OW, url=r.url, status=INFORMATIONAL, severity="info", confidence="firm",
                    dedupe="site", title="Client-side security monitoring indicators present",
                    description="Observable monitoring/reporting signals: " + "; ".join(ind) + ".", references=REF)
        else:
            ctx.add(check_id="A09-NO-MONITORING", owasp=OW, url=r.url, status=POTENTIAL, severity="low", confidence="tentative",
                    dedupe="site", vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    title="No observable security reporting/monitoring signals",
                    description="No CSP violation reporting, NEL/Reporting API endpoints or WAF/edge security headers were observed. Server-side monitoring may still exist.",
                    impact="Client-side attacks (XSS, injected scripts) and anomalies may go unnoticed.",
                    remediation="Configure CSP report-to/report-uri and Reporting-Endpoints, and feed reports into your monitoring/alerting pipeline.",
                    cwe="CWE-778", references=REF)
