"""A03:2025 Software Supply Chain Failures."""
import json
import re
from urllib.parse import urlsplit

import httpx

from .. import config, retry
from ..risk import cvss3_score, severity_from_score
from .base import CONFIRMED, INFORMATIONAL, NOT_ASSESSABLE, POTENTIAL, Check, V

OW = "A03"
REF = ["https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/"]
VER = r"(\d+\.\d+(?:\.\d+)?(?:[-.](?:alpha|beta|rc)\.?\d*)?)"

# (npm package, filename regex, content regex)
LIBS = [
    ("jquery", rf"jquery[.-]{VER}(?:\.slim)?(?:\.min)?\.js", rf"jQuery (?:JavaScript Library )?v{VER}|jquery:\s*[\"']{VER}"),
    ("jquery-ui", rf"jquery-ui[.-]{VER}", rf"jQuery UI - v{VER}"),
    ("jquery-migrate", rf"jquery-migrate[.-]{VER}", rf"jQuery Migrate v{VER}"),
    ("bootstrap", rf"bootstrap[.-]{VER}(?:\.bundle)?(?:\.min)?\.js", rf"Bootstrap v{VER}"),
    ("angular", rf"angular[.-]{VER}(?:\.min)?\.js", rf"AngularJS v{VER}|@license AngularJS v{VER}"),
    ("lodash", rf"lodash[.-]{VER}(?:\.min)?\.js", rf"Lodash <https://lodash\.com/>[\s\S]{{0,40}}?|lodash[\s\S]{{0,800}}?VERSION\s*=\s*[\"']{VER}"),
    ("underscore", rf"underscore[.-]{VER}", rf"Underscore\.js {VER}"),
    ("moment", rf"moment[.-]{VER}(?:\.min)?\.js", rf"//! version : {VER}|moment\.js[\s\S]{{0,60}}?version\s*:\s*{VER}"),
    ("vue", rf"vue[.-]{VER}(?:\.min)?\.js", rf"Vue\.js v{VER}"),
    ("react", rf"react[.-]{VER}", rf"@license React v{VER}|React v{VER}"),
    ("react-dom", rf"react-dom[.-]{VER}", rf"react-dom\.production\.min\.js[\s\S]{{0,30}}?v{VER}"),
    ("handlebars", rf"handlebars[.-]{VER}", rf"Handlebars(?:\.js)? v{VER}|handlebars v{VER}"),
    ("dompurify", rf"purify[.-]{VER}", rf"DOMPurify {VER}"),
    ("knockout", rf"knockout[.-]{VER}", rf"Knockout JavaScript library v{VER}"),
    ("prototypejs", rf"prototype[.-]{VER}\.js", rf"Prototype JavaScript framework, version {VER}"),
    ("ember-source", rf"ember[.-]{VER}", rf"@version\s+{VER}[\s\S]{{0,200}}Ember"),
    ("axios", rf"axios[.-]{VER}", rf"axios v{VER}"),
    ("select2", rf"select2[.-]{VER}", rf"Select2 {VER}"),
    ("chart.js", rf"chart[.-]{VER}", rf"Chart\.js v{VER}"),
    ("swiper", rf"swiper[.-]{VER}", rf"Swiper {VER}"),
    ("tinymce", rf"tinymce[.-]{VER}", rf"TinyMCE version {VER}"),
    ("ckeditor4", rf"ckeditor[.-]{VER}", rf"CKEDITOR\.version\s*=\s*[\"']{VER}"),
    ("highcharts", rf"highcharts[.-]{VER}", rf"Highcharts JS v{VER}"),
    ("pdfjs-dist", rf"pdf[.-]{VER}\.js", rf"pdfjsVersion\s*=\s*[\"']{VER}"),
]
CDN_PATTERNS = [
    re.compile(rf"/ajax/libs/([\w.\-]+)/{VER}/"),            # cdnjs & google
    re.compile(rf"/npm/((?:@[\w.\-]+/)?[\w.\-]+)@{VER}"),     # jsdelivr
    re.compile(rf"unpkg\.com/((?:@[\w.\-]+/)?[\w.\-]+)@{VER}"),
    re.compile(rf"code\.jquery\.com/(jquery(?:-ui|-migrate)?)-{VER}"),
    re.compile(rf"code\.jquery\.com/ui/{VER}/"),
]
CDN_ALIASES = {"twitter-bootstrap": "bootstrap", "angular.js": "angular", "jqueryui": "jquery-ui", "Chart.js": "chart.js",
               "vue.js": "vue", "moment.js": "moment", "lodash.js": "lodash", "underscore.js": "underscore",
               "jquery.js": "jquery", "dompurify": "dompurify", "react-dom": "react-dom"}
RISKY_DOMAINS = {
    "polyfill.io": "Domain acquired by a malicious actor in 2024 and used to inject malware into sites loading it.",
    "cdn.polyfill.io": "Domain acquired by a malicious actor in 2024 and used to inject malware into sites loading it.",
    "bootcss.com": "Linked to the 2024 polyfill.io supply-chain attack operator.",
    "bootcdn.net": "Linked to the 2024 polyfill.io supply-chain attack operator.",
    "staticfile.net": "Linked to the 2024 polyfill.io supply-chain attack operator.",
    "staticfile.org": "Linked to the 2024 polyfill.io supply-chain attack operator.",
    "unionadjs.com": "Linked to the 2024 polyfill.io supply-chain attack operator.",
    "rawgit.com": "Shut-down service; scripts may be served by unknown parties.",
    "cdn.rawgit.com": "Shut-down service; scripts may be served by unknown parties.",
    "raw.githubusercontent.com": "Serves mutable repository content with no integrity guarantees or caching guarantees.",
    "gitcdn.xyz": "Unmaintained mirror of GitHub content.",
}
MANIFESTS = {
    "/package.json": ("npm", lambda r: '"dependencies"' in r.text or '"devDependencies"' in r.text),
    "/package-lock.json": ("npm", lambda r: '"lockfileVersion"' in r.text),
    "/yarn.lock": ("npm", lambda r: "# yarn lockfile" in r.text or "__metadata:" in r.text),
    "/composer.json": ("Packagist", lambda r: '"require"' in r.text),
    "/composer.lock": ("Packagist", lambda r: '"packages"' in r.text and '"content-hash"' in r.text),
    "/requirements.txt": ("PyPI", lambda r: "html" not in r.content_type and re.search(r"^[A-Za-z0-9_.\-]+\s*(?:==|>=|~=)", r.text, re.M) is not None),
    "/Pipfile.lock": ("PyPI", lambda r: '"_meta"' in r.text and '"default"' in r.text),
    "/Gemfile.lock": ("RubyGems", lambda r: "GEM" in r.text and "specs:" in r.text),
    "/go.mod": ("Go", lambda r: r.text.startswith("module ") or "\nrequire" in r.text),
    "/pom.xml": ("Maven", lambda r: "<project" in r.text and "<dependencies>" in r.text),
}
EOL = [
    (re.compile(r"PHP/(\d+)\.(\d+)", re.I), lambda a, b: (int(a), int(b)) < (8, 2), "PHP", "PHP branches below 8.2 no longer receive security fixes."),
    (re.compile(r"Apache/2\.(\d+)", re.I), lambda a: int(a) < 4, "Apache httpd", "Apache httpd 2.2 and earlier are end-of-life."),
    (re.compile(r"Microsoft-IIS/(\d+)\.(\d+)", re.I), lambda a, b: (int(a), int(b)) < (8, 5), "IIS", "IIS versions below 8.5 shipped with end-of-life Windows Server releases."),
    (re.compile(r"OpenSSL/(1\.[01]\.\d+|0\.\d+)", re.I), lambda a: True, "OpenSSL", "OpenSSL 1.1.1 and older are end-of-life."),
    (re.compile(r"nginx/1\.(\d+)\.", re.I), lambda a: int(a) < 22, "nginx", "nginx releases older than 1.22 are no longer supported."),
    (re.compile(r"ASP\.NET.*?(\d)\.\d", re.I), lambda a: int(a) < 4, "ASP.NET", "ASP.NET versions below 4.x are unsupported."),
]


def _ver_key(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


class A03(Check):
    id = OW
    name = "Software Supply Chain Failures"
    title = "A03:2025 – Software Supply Chain Failures"
    description = "Client-side component fingerprinting with OSV.dev vulnerability lookup, exposed dependency manifests, end-of-life server software and risky third-party script sources."
    tests = ["JavaScript library fingerprinting (filename, CDN path & banner)", "Known-vulnerability lookup via OSV.dev",
             "Exposed dependency manifests / lockfiles (and their vulnerable dependencies)",
             "End-of-life server software detection from banners", "CMS / generator version disclosure",
             "Third-party script inventory & known-compromised CDN domains"]
    not_assessable = ["Server-side dependencies that do not disclose versions",
                      "Build pipeline, artifact signing and SBOM practices"]

    async def run(self, ctx):
        libs = self.fingerprint(ctx)
        ctx.shared["libraries"] = [{"name": k[0], "version": k[1], "source": v} for k, v in libs.items()]
        manifest_pkgs = await self.manifests(ctx)
        pkgs = [(n, v, "npm", src) for (n, v), src in libs.items()] + manifest_pkgs
        if pkgs and ctx.cfg.check_vuln_db and config.OSV_ENABLED:
            await self.osv(ctx, pkgs)
        elif pkgs:
            for n, v, eco, src in pkgs:
                ctx.add(check_id="A03-COMPONENT", owasp=OW, url=src, parameter=f"{n}@{v}", status=INFORMATIONAL, severity="info",
                        confidence="firm", title=f"Component identified: {n} {v}",
                        description=f"{n} version {v} ({eco}) was identified. Vulnerability database lookup is disabled.",
                        remediation="Check this version against vendor advisories.", references=REF)
        self.eol(ctx)
        self.generators(ctx)
        self.third_party(ctx)
        ctx.add(check_id="A03-PIPELINE", owasp=OW, title="Build pipeline and dependency provenance not externally assessable",
                status=NOT_ASSESSABLE, severity="info", confidence="certain", dedupe="site",
                description="Code signing, CI/CD hardening, SBOM generation and server-side dependency versions cannot be observed from outside.",
                remediation="Maintain an SBOM, pin and verify dependencies, use software composition analysis in CI, and sign build artifacts.",
                references=REF)

    def fingerprint(self, ctx):
        found = {}
        for s in ctx.site.scripts:
            if s.inline or not s.src:
                continue
            path = urlsplit(s.src).path
            name = None
            for rx in CDN_PATTERNS:
                m = rx.search(s.src)
                if m:
                    if len(m.groups()) == 1:  # code.jquery.com/ui/<ver>
                        name, ver = "jquery-ui", m.group(1)
                    else:
                        name, ver = m.group(1), m.group(2)
                    name = CDN_ALIASES.get(name, name.lower())
                    found.setdefault((name, ver), s.src)
                    break
            if name:
                continue
            fname = path.rsplit("/", 1)[-1]
            hit = False
            for pkg, frx, crx in LIBS:
                m = re.search(frx, fname, re.I)
                if m:
                    found.setdefault((pkg, m.group(1)), s.src)
                    hit = True
                    break
            if hit or not s.content:
                continue
            head = s.content[:6000]
            for pkg, frx, crx in LIBS:
                m = re.search(crx, head) or (re.search(crx, s.content[:200000]) if pkg in ("lodash", "jquery") else None)
                if m:
                    ver = next((g for g in m.groups() if g), None)
                    if ver:
                        found.setdefault((pkg, ver), s.src)
        return found

    async def manifests(self, ctx):
        paths = list(MANIFESTS)
        results = await ctx.gather([ctx.probe(p, MANIFESTS[p][1]) for p in paths])
        pkgs = []
        for p, res in zip(paths, results):
            if not res or res[0] != "confirmed":
                continue
            r = res[1]
            eco = MANIFESTS[p][0]
            ctx.add(check_id="A03-MANIFEST", owasp=OW, url=r.url, status=CONFIRMED, confidence="certain",
                    vector=V["info_disclosure"], severity="medium" if "lock" in p else "low",
                    title=f"Dependency manifest exposed: {p}",
                    description=f"The dependency manifest {p} is publicly readable, revealing the exact software bill of materials.",
                    impact="Attackers can map dependencies to known CVEs and plan targeted (including dependency-confusion) attacks.",
                    remediation="Exclude build and dependency files from the deployed web root.",
                    cwe="CWE-538", references=REF, evidence=r.evidence())
            pkgs += self._parse_manifest(p, r, eco)
        return pkgs[:150]

    def _parse_manifest(self, p, r, eco):
        out = []
        try:
            if p == "/package.json" or p == "/composer.json":
                d = json.loads(r.text)
                deps = {}
                for k in ("dependencies", "devDependencies", "require"):
                    deps.update(d.get(k) or {})
                for n, v in deps.items():
                    m = re.search(r"(\d+\.\d+\.\d+)", str(v))
                    if m and not n.startswith(("php", "ext-")):
                        out.append((n, m.group(1), eco, r.url))
            elif p == "/package-lock.json":
                d = json.loads(r.text)
                for k, v in (d.get("packages") or {}).items():
                    if k.startswith("node_modules/") and v.get("version"):
                        out.append((k.split("node_modules/")[-1], v["version"], eco, r.url))
                for k, v in (d.get("dependencies") or {}).items():
                    if isinstance(v, dict) and v.get("version"):
                        out.append((k, v["version"], eco, r.url))
            elif p == "/composer.lock":
                d = json.loads(r.text)
                for pk in d.get("packages", []):
                    out.append((pk["name"], pk["version"].lstrip("v"), eco, r.url))
            elif p == "/requirements.txt":
                for m in re.finditer(r"^([A-Za-z0-9_.\-]+)\s*==\s*([\w.]+)", r.text, re.M):
                    out.append((m.group(1), m.group(2), eco, r.url))
            elif p == "/Gemfile.lock":
                for m in re.finditer(r"^    ([\w\-]+) \(([\d.]+)\)", r.text, re.M):
                    out.append((m.group(1), m.group(2), eco, r.url))
        except (ValueError, KeyError, AttributeError):
            pass
        seen, uniq = set(), []
        for t in out:
            if (t[0], t[1]) not in seen:
                seen.add((t[0], t[1]))
                uniq.append(t)
        return uniq

    async def osv(self, ctx, pkgs):
        ctx.log(f"Querying OSV.dev for {len(pkgs)} component(s)")
        try:
            async with httpx.AsyncClient(timeout=20) as c:
                q = {"queries": [{"package": {"name": n, "ecosystem": e}, "version": v} for n, v, e, _ in pkgs]}
                r = await retry.send(lambda: c.post(f"{config.OSV_API}/querybatch", json=q))   # a query, not a write
                r.raise_for_status()
                results = r.json().get("results", [])
                details = {}
                ids = []
                for res in results:
                    for vuln in (res.get("vulns") or [])[:15]:
                        if vuln["id"] not in ids:
                            ids.append(vuln["id"])
                failed = 0   # in a row
                for vid in ids[:60]:
                    if failed >= retry.STOP_AFTER:
                        break
                    try:
                        d = await retry.send(lambda: c.get(f"{config.OSV_API}/vulns/{vid}"))
                        failed = failed + 1 if d.status_code in retry.STATUS else 0
                        if d.status_code == 200:
                            details[vid] = d.json()
                    except httpx.HTTPError:
                        failed += 1
                lost = len(ids[:60]) - len(details)
                if lost:
                    ctx.shared.setdefault("unfinished", {})[self.id] = (
                        f"{lost} advisories could not be loaded from OSV.dev; severities may be too low")
        except (httpx.HTTPError, ValueError) as e:
            ctx.log(f"OSV.dev lookup failed: {e}", "warn")
            ctx.shared.setdefault("unfinished", {})[self.id] = "The vulnerability database (OSV.dev) could not be reached"
            for n, v, eco, src in pkgs:
                ctx.add(check_id="A03-COMPONENT", owasp=OW, url=src, parameter=f"{n}@{v}", status=INFORMATIONAL,
                        severity="info", confidence="firm", title=f"Component identified: {n} {v}",
                        description=f"{n} {v} ({eco}) identified; vulnerability database was unreachable.", references=REF)
            return
        for (n, v, eco, src), res in zip(pkgs, results):
            vulns = res.get("vulns") or []
            if not vulns:
                ctx.add(check_id="A03-COMPONENT", owasp=OW, url=src, parameter=f"{n}@{v}", status=INFORMATIONAL,
                        severity="info", confidence="firm", title=f"Component identified: {n} {v} (no known vulnerabilities)",
                        description=f"{n} {v} ({eco}) has no advisories in OSV.dev at scan time.", references=REF)
                continue
            best_score, best_vec, rows, cves = 0.0, "", [], []
            for vu in vulns:
                d = details.get(vu["id"], {})
                aliases = [a for a in d.get("aliases", []) if a.startswith("CVE-")]
                cves += aliases
                sc, vec = None, ""
                for sev in d.get("severity", []) or []:
                    if sev.get("type", "").startswith("CVSS_V3"):
                        vec = sev.get("score", "")
                        sc = cvss3_score(vec)
                if sc is None:
                    label = str((d.get("database_specific") or {}).get("severity", "")).upper()
                    sc = {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}.get(label, 5.0)
                if sc > best_score:
                    best_score, best_vec = sc, vec
                rows.append(f"{vu['id']} ({', '.join(aliases) or 'no CVE'}) – {d.get('summary') or 'see advisory'} [CVSS {sc}]")
            sev = severity_from_score(best_score)
            f = ctx.add(check_id="A03-VULN-COMPONENT", owasp=OW, url=src, parameter=f"{n}@{v}", status=CONFIRMED,
                        confidence="firm", vector=best_vec, severity=sev,
                        title=f"Vulnerable component: {n} {v} ({len(vulns)} known advisor{'y' if len(vulns) == 1 else 'ies'})",
                        description=f"{n} version {v} ({eco}) matches {len(vulns)} advisories in OSV.dev:\n- " + "\n- ".join(rows[:15]),
                        impact="Known-vulnerable components may be exploitable with public exploits (e.g. XSS, prototype pollution, RCE) depending on how they are used.",
                        remediation=f"Upgrade {n} to the latest patched release and remove unused libraries. Track components with an SBOM / SCA tool.",
                        cwe="CWE-1395", references=REF + [f"https://osv.dev/vulnerability/{vulns[0]['id']}"] + [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves[:5]],
                        evidence={"snippet": f"Detected {n}@{v} from {src}", "url": src, "advisories": rows[:30],
                                  "cves": sorted(set(cves))})
            if f.cvss_score is None:
                f.cvss_score = best_score

    def eol(self, ctx):
        banners = " ".join(ctx.shared.get("version_headers", [])) + " " + ctx.baseline.h("server") + " " + ctx.baseline.h("x-powered-by")
        done = set()
        for rx, test, prod, note in EOL:
            m = rx.search(banners)
            if m and prod not in done:
                done.add(prod)
                try:
                    bad = test(*m.groups())
                except (ValueError, TypeError):
                    bad = False
                if bad:
                    ctx.add(check_id="A03-EOL", owasp=OW, url=ctx.target_url, parameter=prod, status=POTENTIAL, confidence="firm",
                            severity="medium", vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
                            title=f"End-of-life software version disclosed: {m.group(0)}",
                            description=f"The banner '{m.group(0)}' indicates an unsupported release. {note} Vendors sometimes backport fixes, so verify the actual patch level.",
                            impact="Unsupported software accumulates unpatched vulnerabilities.",
                            remediation=f"Upgrade {prod} to a supported release and hide version banners.",
                            cwe="CWE-1104", references=REF)

    def generators(self, ctx):
        for g in ctx.site.generators:
            if re.search(r"\d", g):
                ctx.add(check_id="A03-GENERATOR", owasp=OW, url=ctx.target_url, parameter=g, status=INFORMATIONAL, severity="low",
                        confidence="certain", vector=V["version_disclosure"], title=f"CMS/platform version disclosed: {g}",
                        description=f"The page's generator meta tag discloses '{g}'. Verify this release against the vendor's security advisories.",
                        impact="Allows attackers to target known vulnerabilities in the specific platform version and its plugins.",
                        remediation="Keep the platform and plugins patched and remove version-revealing meta tags.",
                        cwe="CWE-200", references=REF)

    def third_party(self, ctx):
        domains = {}
        for s in ctx.site.scripts:
            if s.src and not s.inline:
                h = urlsplit(s.src).hostname or ""
                if h and h != ctx.host:
                    domains.setdefault(h, set()).add(s.src)
        for h, srcs in domains.items():
            base = next((d for d in RISKY_DOMAINS if h == d or h.endswith("." + d)), None)
            if base:
                ctx.add(check_id="A03-RISKY-CDN", owasp=OW, url=sorted(srcs)[0], parameter=h, status=CONFIRMED,
                        confidence="certain", severity="high" if "polyfill" in base or "boot" in base or "staticfile" in base or "union" in base else "medium",
                        vector=V["compromised_cdn"] if any(x in base for x in ("polyfill", "boot", "staticfile", "union")) else V["sri"],
                        title=f"Script loaded from risky/compromised source: {h}",
                        description=f"Scripts are loaded from {h}. {RISKY_DOMAINS[base]}",
                        impact="A compromised script host can execute arbitrary JavaScript in every visitor's browser.",
                        remediation="Remove the dependency or self-host a vetted copy with Subresource Integrity.",
                        cwe="CWE-829", references=REF + ["https://sansec.io/research/polyfill-supply-chain-attack"],
                        evidence={"snippet": "\n".join(sorted(srcs)[:20]), "url": ctx.target_url})
        if domains:
            ctx.add(check_id="A03-THIRD-PARTY", owasp=OW, url=ctx.target_url, status=INFORMATIONAL, severity="info",
                    confidence="certain", dedupe="site", title=f"Third-party script inventory ({len(domains)} external domain(s))",
                    description="JavaScript is loaded from: " + ", ".join(sorted(domains)) + ". Each third party can run code with full access to the page.",
                    remediation="Minimise third-party scripts, self-host where possible, apply SRI and a strict CSP allow-list.",
                    cwe="CWE-829", references=REF,
                    evidence={"snippet": "\n".join(f"{h}: {len(v)} script(s)" for h, v in sorted(domains.items())), "url": ctx.target_url})
