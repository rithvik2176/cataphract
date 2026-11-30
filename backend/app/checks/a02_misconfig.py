"""A02:2025 Security Misconfiguration."""
import re

from .base import CONFIRMED, INFORMATIONAL, POTENTIAL, Check, V
from .signatures import DEFAULT_PAGES, DIR_LISTING

OW = "A02"
REF = ["https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/"]
HDR_REF = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"


def _env(r):
    lines = [l for l in r.text.splitlines()[:200] if l.strip() and not l.startswith("#")]
    return "html" not in r.content_type and len(lines) >= 1 and sum(bool(re.match(r"^[A-Z][A-Z0-9_]{1,60}\s*=", l)) for l in lines) >= max(1, len(lines) // 2)


EXPOSED_FILES = {
    "/.env": ("Environment file (.env)", _env, "critical"),
    "/.env.local": ("Environment file (.env.local)", _env, "critical"),
    "/.env.production": ("Environment file (.env.production)", _env, "critical"),
    "/.git/HEAD": ("Git repository metadata", lambda r: r.text.startswith("ref: refs/") or re.fullmatch(r"[0-9a-f]{40}\s*", r.text) is not None, "high"),
    "/.git/config": ("Git repository config", lambda r: "[core]" in r.text and "repositoryformatversion" in r.text, "high"),
    "/.svn/entries": ("Subversion metadata", lambda r: r.text[:3].strip().isdigit() or "svn:" in r.text, "high"),
    "/.svn/wc.db": ("Subversion working-copy DB", lambda r: r.body[:15] == b"SQLite format 3", "high"),
    "/.hg/requires": ("Mercurial repository metadata", lambda r: "revlogv1" in r.text or "store" in r.text and "html" not in r.content_type, "high"),
    "/.DS_Store": ("macOS .DS_Store directory index", lambda r: r.body[:8] == b"\x00\x00\x00\x01Bud1", "low"),
    "/web.config": ("IIS web.config", lambda r: "<configuration" in r.text and "system.web" in r.text.lower(), "high"),
    "/wp-config.php.bak": ("WordPress config backup", lambda r: "DB_PASSWORD" in r.text, "critical"),
    "/wp-config.php~": ("WordPress config backup", lambda r: "DB_PASSWORD" in r.text, "critical"),
    "/config.php.bak": ("PHP config backup", lambda r: "<?php" in r.text, "high"),
    "/config.json": ("JSON configuration file", lambda r: "json" in r.content_type and re.search(r'"(?:password|secret|apiKey|api_key|token|database)"', r.text, re.I) is not None, "high"),
    "/config.yml": ("YAML configuration file", lambda r: "html" not in r.content_type and re.search(r"^\s*(?:password|secret|database|db)\s*:", r.text, re.M | re.I) is not None, "high"),
    "/docker-compose.yml": ("docker-compose file", lambda r: "services:" in r.text and "html" not in r.content_type, "medium"),
    "/Dockerfile": ("Dockerfile", lambda r: re.search(r"^FROM\s+\S+", r.text, re.M) is not None and "html" not in r.content_type, "low"),
    "/.htaccess": ("Apache .htaccess", lambda r: re.search(r"^\s*(?:RewriteEngine|Options|Deny|Allow|AuthType|<IfModule)", r.text, re.M | re.I) is not None and "html" not in r.content_type, "medium"),
    "/.htpasswd": ("Apache .htpasswd credentials", lambda r: re.search(r"^[\w.-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", r.text, re.M) is not None, "critical"),
    "/phpinfo.php": ("phpinfo() output", lambda r: "phpinfo()" in r.text and "PHP Version" in r.text, "medium"),
    "/info.php": ("phpinfo() output", lambda r: "phpinfo()" in r.text and "PHP Version" in r.text, "medium"),
    "/backup.zip": ("Backup archive", lambda r: r.body[:4] == b"PK\x03\x04", "high"),
    "/backup.tar.gz": ("Backup archive", lambda r: r.body[:2] == b"\x1f\x8b", "high"),
    "/backup.sql": ("Database dump", lambda r: re.search(r"(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", r.text) is not None, "critical"),
    "/dump.sql": ("Database dump", lambda r: re.search(r"(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)", r.text) is not None, "critical"),
    "/database.sql": ("Database dump", lambda r: re.search(r"(?:CREATE TABLE|INSERT INTO|-- MySQL dump)", r.text) is not None, "critical"),
    "/db.sqlite3": ("SQLite database", lambda r: r.body[:15] == b"SQLite format 3", "critical"),
    "/.aws/credentials": ("AWS credentials file", lambda r: "aws_access_key_id" in r.text.lower(), "critical"),
    "/id_rsa": ("SSH private key", lambda r: "PRIVATE KEY-----" in r.text, "critical"),
    "/.ssh/id_rsa": ("SSH private key", lambda r: "PRIVATE KEY-----" in r.text, "critical"),
    "/crossdomain.xml": ("Permissive Flash crossdomain policy", lambda r: re.search(r'allow-access-from\s+domain="\*"', r.text) is not None, "low"),
    "/clientaccesspolicy.xml": ("Permissive Silverlight policy", lambda r: re.search(r'<domain\s+uri="\*"', r.text) is not None, "low"),
    "/.vscode/sftp.json": ("Editor SFTP credentials", lambda r: '"host"' in r.text and ('"password"' in r.text or '"privateKeyPath"' in r.text), "critical"),
    "/.idea/workspace.xml": ("JetBrains project metadata", lambda r: "<project" in r.text and "html" not in r.content_type, "low"),
}
SEV_VECTOR = {"critical": V["secret_critical"], "high": V["source_exposure"], "medium": V["info_disclosure"], "low": V["info_disclosure"]}
SEV_FIX = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}

API_DOCS = {
    "/swagger-ui.html": lambda r: "swagger" in r.text.lower(),
    "/swagger-ui/": lambda r: "swagger" in r.text.lower(),
    "/swagger.json": lambda r: '"swagger"' in r.text or '"openapi"' in r.text,
    "/openapi.json": lambda r: '"openapi"' in r.text,
    "/v2/api-docs": lambda r: '"swagger"' in r.text,
    "/v3/api-docs": lambda r: '"openapi"' in r.text,
    "/api-docs": lambda r: '"swagger"' in r.text or '"openapi"' in r.text or "swagger-ui" in r.text,
    "/docs": lambda r: "swagger-ui" in r.text or "redoc" in r.text.lower(),
}


class A02(Check):
    id = OW
    name = "Security Misconfiguration"
    title = "A02:2025 – Security Misconfiguration"
    description = "HTTP security headers, CSP quality, information disclosure, directory listing, exposed configuration/VCS files, default pages and TRACE."
    tests = ["Security response headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)",
             "Content-Security-Policy weakness analysis", "Server / framework version disclosure headers",
             "Directory listing on discovered directories", "Exposed configuration, VCS, backup and credential files",
             "Default server installation pages", "HTTP TRACE method (cross-site tracing)", "Exposed API documentation",
             "Email and domain security: SPF, DMARC, CAA and DNSSEC (passive DNS)"]
    not_assessable = ["Hardening of OS, database and cloud resources behind the web tier",
                      "Patch levels of components that do not disclose versions"]

    async def run(self, ctx):
        self.headers(ctx)
        self.disclosure(ctx)
        from . import domain
        await ctx.gather([self.exposed_files(ctx), self.dir_listing(ctx), self.trace(ctx), self.api_docs(ctx), domain.run(ctx)])
        self.default_pages(ctx)

    def headers(self, ctx):
        r = ctx.baseline
        html_pages = [p.resp for p in ctx.site.pages.values() if p.resp.is_html and p.resp.status == 200] or [r]
        main = html_pages[0]
        ev = main.evidence()
        csp = main.h("content-security-policy")
        if not csp:
            ctx.add(check_id="A02-HDR-CSP", owasp=OW, url=main.url, status=CONFIRMED, confidence="certain", vector=V["no_csp"],
                    severity="medium", dedupe="site", title="Content-Security-Policy header missing",
                    description="No Content-Security-Policy header was returned on HTML responses.",
                    impact="Without CSP the browser provides no second line of defence against XSS, data injection and malicious third-party script execution.",
                    remediation="Deploy a restrictive CSP, e.g. default-src 'self'; script-src 'self' with nonces/hashes; object-src 'none'; frame-ancestors 'self'; base-uri 'self'.",
                    cwe="CWE-693", references=REF + [HDR_REF], evidence=ev)
        else:
            self.csp_analysis(ctx, csp, main)
        xfo = main.h("x-frame-options")
        if not xfo and "frame-ancestors" not in csp.lower():
            ctx.add(check_id="A02-HDR-CLICKJACK", owasp=OW, url=main.url, status=CONFIRMED, confidence="certain",
                    vector=V["clickjacking"], severity="medium", dedupe="site", title="Clickjacking protection missing",
                    description="Neither X-Frame-Options nor CSP frame-ancestors is set, so pages can be framed by any site.",
                    impact="Attackers can overlay invisible frames to trick users into performing actions (UI redressing).",
                    remediation="Set CSP 'frame-ancestors 'self'' (and X-Frame-Options: DENY or SAMEORIGIN for legacy browsers).",
                    cwe="CWE-1021", references=REF + [HDR_REF], evidence=ev)
        if ctx.is_https and not main.h("strict-transport-security"):
            ctx.add(check_id="A02-HDR-HSTS", owasp=OW, url=main.url, status=CONFIRMED, confidence="certain",
                    vector=V["no_https"], severity="medium", dedupe="site", title="HTTP Strict-Transport-Security header missing",
                    description="The HTTPS site does not send Strict-Transport-Security, so browsers may still connect over plain HTTP.",
                    impact="Users are exposed to SSL-stripping man-in-the-middle attacks on first visit or when typing the bare domain.",
                    remediation="Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' (consider preload).",
                    cwe="CWE-319", references=REF + [HDR_REF], evidence=ev)
        simple = [
            ("x-content-type-options", "A02-HDR-XCTO", "X-Content-Type-Options header missing", "low",
             "Browsers may MIME-sniff responses, enabling content-type confusion attacks.", "Set 'X-Content-Type-Options: nosniff'."),
            ("referrer-policy", "A02-HDR-REFERRER", "Referrer-Policy header missing", "low",
             "Full URLs (including tokens in query strings) may leak to third parties via the Referer header.", "Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."),
            ("permissions-policy", "A02-HDR-PERMISSIONS", "Permissions-Policy header missing", "info",
             "Powerful browser features (camera, geolocation, etc.) are not explicitly restricted.", "Set a Permissions-Policy disabling unused features, e.g. camera=(), microphone=(), geolocation=()."),
            ("cross-origin-opener-policy", "A02-HDR-COOP", "Cross-Origin-Opener-Policy header missing", "info",
             "The page can share a browsing context group with cross-origin windows (XS-Leaks, tabnabbing).", "Set 'Cross-Origin-Opener-Policy: same-origin'."),
        ]
        for h, cid, title, sev, impact, fix in simple:
            if not main.h(h):
                ctx.add(check_id=cid, owasp=OW, url=main.url, status=CONFIRMED, confidence="certain", severity=sev,
                        vector=V["missing_header_low"] if sev == "low" else "", dedupe="site", title=title,
                        description=f"The {h} response header was not present on HTML responses.", impact=impact,
                        remediation=fix, cwe="CWE-693", references=REF + [HDR_REF], evidence=ev)

    def csp_analysis(self, ctx, csp, r):
        directives = {}
        for part in csp.split(";"):
            bits = part.strip().split()
            if bits:
                directives[bits[0].lower()] = [b.lower() for b in bits[1:]]
        script = directives.get("script-src", directives.get("default-src", []))
        issues = []
        if "'unsafe-inline'" in script and not any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script) and "'strict-dynamic'" not in script:
            issues.append("script-src allows 'unsafe-inline'")
        if "'unsafe-eval'" in script:
            issues.append("script-src allows 'unsafe-eval'")
        if any(s in ("*", "http:", "https:", "data:") for s in script):
            issues.append("script-src allows wildcard/scheme sources (" + ", ".join(s for s in script if s in ("*", "http:", "https:", "data:")) + ")")
        if "script-src" not in directives and "default-src" not in directives:
            issues.append("no script-src or default-src directive")
        if "object-src" not in directives and "'none'" not in directives.get("default-src", []):
            issues.append("object-src not restricted")
        if "base-uri" not in directives:
            issues.append("base-uri not restricted")
        if r.h("content-security-policy-report-only") and not csp:
            issues.append("policy is report-only")
        if issues:
            ctx.add(check_id="A02-CSP-WEAK", owasp=OW, url=r.url, status=CONFIRMED, confidence="firm", severity="low",
                    vector=V["missing_header_low"], dedupe="site", title="Weak Content-Security-Policy",
                    description="The CSP is present but has weaknesses: " + "; ".join(issues) + ".",
                    impact="A weak CSP may not prevent exploitation of XSS vulnerabilities.",
                    remediation="Remove 'unsafe-inline'/'unsafe-eval', use nonces or hashes with 'strict-dynamic', set object-src 'none' and base-uri 'self'.",
                    cwe="CWE-693", references=REF + ["https://csp-evaluator.withgoogle.com/"],
                    evidence={"snippet": "Content-Security-Policy: " + csp, "url": r.url})

    def disclosure(self, ctx):
        r = ctx.baseline
        leaks = []
        for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
                  "x-runtime", "x-version", "x-backend-server", "x-served-by"):
            v = r.h(h)
            if v and (re.search(r"\d", v) or h != "server"):
                leaks.append(f"{h}: {v}")
        if leaks:
            ctx.add(check_id="A02-INFO-HEADERS", owasp=OW, url=r.url, status=CONFIRMED, confidence="certain",
                    vector=V["version_disclosure"], severity="low", dedupe="site", title="Server technology / version disclosure in headers",
                    description="Response headers reveal software and version information: " + "; ".join(leaks),
                    impact="Version details help attackers pick exploits for known vulnerabilities in the disclosed components.",
                    remediation="Suppress or genericise Server, X-Powered-By and framework version headers (e.g. ServerTokens Prod, expose_php Off).",
                    cwe="CWE-200", references=REF, evidence={"snippet": "\n".join(leaks), "url": r.url, "response": r.evidence()["response"]})
            ctx.shared["version_headers"] = leaks

    async def exposed_files(self, ctx):
        paths = list(EXPOSED_FILES)
        results = await ctx.gather([ctx.probe(p, EXPOSED_FILES[p][1]) for p in paths])
        for p, res in zip(paths, results):
            if not res or res[0] != "confirmed":
                continue
            r = res[1]
            label, _, sev = EXPOSED_FILES[p]
            ev = r.evidence()
            if sev == "critical":
                ev["snippet"] = re.sub(r"(?im)((?:pass(?:word)?|secret|key|token)[\w]*\s*[=:]\s*['\"]?)([^\s'\"]{3})[^\s'\"]*", r"\1\2****[masked]", ev["snippet"])
            ctx.add(check_id="A02-EXPOSED-FILE", owasp=OW, url=r.url, status=CONFIRMED, confidence="certain",
                    vector=SEV_VECTOR[sev], severity=SEV_FIX[sev], title=f"Sensitive file exposed: {label} ({p})",
                    description=f"{p} is publicly downloadable and its content matches the expected format of a {label}.",
                    impact="Exposed configuration, source control metadata or backups can reveal credentials, secrets and full application source code.",
                    remediation="Remove the file from the web root, block dotfiles and backup extensions at the web server, and rotate any exposed secrets.",
                    cwe="CWE-538", references=REF, evidence=ev)

    async def dir_listing(self, ctx):
        dirs = sorted(ctx.site.resource_dirs)[:25]
        common = ["/uploads/", "/images/", "/files/", "/backup/", "/static/", "/assets/", "/includes/", "/tmp/", "/logs/"]
        urls = list(dict.fromkeys(dirs + [ctx.url(c) for c in common]))
        results = await ctx.gather([ctx.get(u, follow_redirects=False, max_body=200_000) for u in urls])
        for u, r in zip(urls, results):
            if r and r.status == 200 and DIR_LISTING.search(r.text):
                ctx.add(check_id="A02-DIR-LISTING", owasp=OW, url=u, status=CONFIRMED, confidence="certain",
                        vector=V["dir_listing"], title="Directory listing enabled",
                        description=f"The web server returns an auto-generated index of files for {u}.",
                        impact="Attackers can browse and download files that were never meant to be linked, such as backups or uploaded documents.",
                        remediation="Disable automatic indexes (Options -Indexes / autoindex off / directoryBrowse disabled).",
                        cwe="CWE-548", references=REF, evidence=r.evidence(DIR_LISTING.search(r.text).group(0)))

    async def trace(self, ctx):
        marker = "OwaspScanTrace"
        r = await ctx.req("TRACE", ctx.target_url, headers={"X-Owaspscan-Trace": marker}, follow_redirects=False)
        if r and r.status == 200 and marker in r.text and r.text.lstrip().upper().startswith("TRACE"):
            ctx.add(check_id="A02-TRACE", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    vector=V["version_disclosure"], severity="low", dedupe="site", title="HTTP TRACE method enabled",
                    description="The server echoes TRACE requests including request headers.",
                    impact="Cross-site tracing can expose HttpOnly cookies or authorization headers in combination with other flaws.",
                    remediation="Disable TRACE/TRACK (TraceEnable off on Apache; deny in other servers).",
                    cwe="CWE-693", references=REF, evidence=r.evidence(marker))

    async def api_docs(self, ctx):
        paths = list(API_DOCS)
        results = await ctx.gather([ctx.probe(p, API_DOCS[p]) for p in paths])
        for p, res in zip(paths, results):
            if res and res[0] == "confirmed":
                ctx.add(check_id="A02-API-DOCS", owasp=OW, url=res[1].url, status=INFORMATIONAL, severity="info",
                        confidence="certain", dedupe="site", title="API documentation publicly exposed",
                        description=f"Interactive API documentation / schema is reachable at {p}.",
                        impact="Reveals every endpoint and parameter, accelerating attacks. Acceptable for public APIs, risky for internal ones.",
                        remediation="Restrict API documentation to authenticated users or internal networks if the API is not public.",
                        cwe="CWE-200", references=REF, evidence=res[1].evidence())
                break

    def default_pages(self, ctx):
        r = ctx.baseline
        for name, rx in DEFAULT_PAGES.items():
            if rx.search(r.text):
                ctx.add(check_id="A02-DEFAULT-PAGE", owasp=OW, url=r.url, status=CONFIRMED, confidence="firm",
                        severity="low", vector=V["version_disclosure"], dedupe="site", title=f"Default installation page detected ({name})",
                        description="The server serves a default installation page, which often indicates an unmaintained or incompletely configured server.",
                        impact="Discloses server software and suggests weak configuration management.",
                        remediation="Remove default content and deploy only the intended application.",
                        cwe="CWE-1188", references=REF, evidence=r.evidence(rx.search(r.text).group(0)))
