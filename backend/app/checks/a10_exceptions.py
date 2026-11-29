"""A10:2025 Mishandling of Exceptional Conditions."""
import json
from urllib.parse import urlencode, urlsplit

from .base import CONFIRMED, NOT_ASSESSABLE, POTENTIAL, Check, V, rand_token
from .signatures import PATH_DISCLOSURE, STACK_TRACES

OW = "A10"
REF = ["https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/"]


class A10(Check):
    id = OW
    name = "Mishandling of Exceptional Conditions"
    title = "A10:2025 – Mishandling of Exceptional Conditions"
    description = "Malformed-input probing (bad encoding, type confusion, oversized values, unknown methods, malformed JSON) and analysis of all scan responses for stack traces, internal path disclosure and unhandled server errors."
    tests = ["Invalid percent-encoding / null byte in parameters", "Parameter type confusion (array/object notation)",
             "Oversized parameter values (bounded)", "Unknown HTTP method handling", "Malformed JSON request bodies",
             "Stack traces in any response observed during the scan", "Internal filesystem path disclosure",
             "Unhandled HTTP 5xx errors"]
    not_assessable = ["Fail-open behaviour of internal dependencies (DB/cache outages)",
                      "Resource cleanup and transaction rollback on errors"]

    async def run(self, ctx):
        reqs = self.build_requests(ctx)
        results = await ctx.gather([self._do(ctx, *x) for x in reqs])
        server_errors = []
        for (label, method, url, body, hdrs), r in zip(reqs, results):
            if r is None:
                continue
            if r.status >= 500:
                server_errors.append((label, r))
        self.passive(ctx)
        detailed = {r.url for _, r in server_errors if any(rx.search(r.text) for rx in STACK_TRACES.values())}
        for label, r in server_errors:
            if r.url in detailed:
                continue
            ctx.add(check_id="A10-UNHANDLED-500", owasp=OW, url=r.url.split("?")[0], parameter=label, status=POTENTIAL,
                    confidence="firm", vector=V["availability_low"], severity="low",
                    title=f"Unhandled server error on malformed input ({label})",
                    description=f"A malformed request ({label}) caused HTTP {r.status}. The application should reject invalid input with a 4xx response.",
                    impact="Unhandled exceptions may indicate fragile input handling, fail-open logic or denial-of-service vectors.",
                    remediation="Validate input at boundaries, catch exceptions centrally, return generic 4xx errors and fail closed.",
                    cwe="CWE-755", references=REF, evidence=r.evidence())
        ctx.add(check_id="A10-INTERNAL", owasp=OW, title="Internal exception handling paths not externally assessable", status=NOT_ASSESSABLE,
                severity="info", confidence="certain", dedupe="site",
                description="Behaviour under dependency failures (database, cache, third-party APIs), resource exhaustion and transaction rollback cannot be induced safely from outside.",
                remediation="Test failure modes with fault-injection in staging; ensure every error path fails closed and releases resources.",
                references=REF)

    def build_requests(self, ctx):
        reqs = []
        base = ctx.target_url
        sep = "&" if "?" in base else "?"
        reqs.append(("invalid percent-encoding", "GET", base + sep + "owz=%E0%A4%A", None, None))
        reqs.append(("null byte", "GET", base + sep + "owz=test%00.php", None, None))
        reqs.append(("oversized parameter", "GET", base + sep + "owz=" + "A" * 4000, None, None))
        reqs.append(("unknown HTTP method", "OWZSCAN", base, None, None))
        reqs.append(("malformed JSON body", "POST", base, '{"owz": [1, 2,', {"Content-Type": "application/json"}))
        reqs.append(("non-existent resource", "GET", ctx.url(f"/owz-{rand_token()}.aspx"), None, None))
        for u in ctx.site.param_urls[:6]:
            sp = urlsplit(u)
            if not sp.query:
                continue
            k = sp.query.split("=")[0].split("&")[0]
            root = u.split("?")[0]
            reqs.append(("array type confusion", "GET", f"{root}?{k}[]=1&{k}[]=2", None, None))
            reqs.append(("object type confusion", "GET", f"{root}?{k}[owz]=1", None, None))
            reqs.append(("invalid encoding in param", "GET", f"{root}?{k}=%ff%fe%00%", None, None))
        for e in sorted(ctx.site.js_endpoints)[:4]:
            reqs.append(("malformed JSON to API", "POST", e, '{"owz":', {"Content-Type": "application/json"}))
            reqs.append(("wrong JSON type to API", "POST", e, json.dumps(["owz", {"$gt": ""}, None]), {"Content-Type": "application/json"}))
        for f in [f for f in ctx.site.forms if f.method == "POST"][:3] if ctx.cfg.submit_forms else []:
            reqs.append(("empty POST body", "POST", f.action, "", {"Content-Type": "application/x-www-form-urlencoded"}))
        return reqs

    async def _do(self, ctx, label, method, url, body, hdrs):
        return await ctx.req(method, url, content=body, headers=hdrs, follow_redirects=False)

    def passive(self, ctx):
        for (kind, label), hit in ctx.passive_hits.items():
            if kind == "stack":
                ctx.add(check_id="A10-STACK-TRACE", owasp=OW, url=hit["url"].split("?")[0], parameter=label, status=CONFIRMED,
                        confidence="certain", vector=V["stack_trace"], severity="medium",
                        title=f"Verbose error / stack trace disclosed ({label})",
                        description=f"A response (HTTP {hit['status']}) contained a {label}, revealing internal implementation details. Triggered by: {hit['trigger']}.",
                        impact="Stack traces reveal frameworks, versions, file paths, queries and code structure, helping attackers refine exploits.",
                        remediation="Use generic error pages in production, log details server-side only, and handle exceptions centrally.",
                        cwe="CWE-209", references=REF, evidence=hit["evidence"])
            elif kind == "path":
                ctx.add(check_id="A10-PATH-DISCLOSURE", owasp=OW, url=hit["url"].split("?")[0], status=CONFIRMED, confidence="firm",
                        vector=V["version_disclosure"], severity="low", dedupe="site",
                        title="Internal filesystem path disclosed",
                        description=f"A response disclosed a server filesystem path ({hit.get('label', label)}). Triggered by: {hit['trigger']}.",
                        impact="Reveals deployment layout and aids path traversal / LFI exploitation.",
                        remediation="Suppress detailed error output in production.", cwe="CWE-209", references=REF, evidence=hit["evidence"])
