"""A04:2025 Cryptographic Failures."""
import asyncio
import datetime as dt
import re
import socket
import ssl
from urllib.parse import parse_qsl, urlsplit

from ..net import parse_set_cookie
from .base import CONFIRMED, NOT_ASSESSABLE, POTENTIAL, Check, V
from .signatures import SECRETS, mask

OW = "A04"
REF = ["https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/"]
SENSITIVE_PARAMS = re.compile(r"^(?:password|passwd|pwd|pass|secret|token|access_token|id_token|refresh_token|api_?key|apikey|auth|session|sessionid|sid|ssn|credit_?card|cc|cvv)$", re.I)


def _tls_probe(host, ip, port, minv=None, maxv=None, verify=True):
    ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if minv:
        ctx.minimum_version = minv
    if maxv:
        ctx.maximum_version = maxv
    if minv and minv < ssl.TLSVersion.TLSv1_2:
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    with socket.create_connection((ip, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            return {"version": s.version(), "cipher": s.cipher(), "cert": s.getpeercert() if verify else None}


class A04(Check):
    id = OW
    name = "Cryptographic Failures"
    title = "A04:2025 – Cryptographic Failures"
    description = "HTTPS enforcement, TLS protocol and certificate validation, HSTS quality, cookie Secure flag, mixed content, sensitive data in URLs and exposed secrets."
    tests = ["HTTPS availability and HTTP→HTTPS redirect", "TLS certificate validity, hostname & expiry",
             "Legacy protocol support (TLS 1.0 / 1.1)", "Negotiated cipher strength", "HSTS policy strength",
             "Cookie Secure flag", "Mixed content on HTTPS pages", "Forms submitting to cleartext HTTP",
             "Sensitive data in URL query strings", "Secrets / API keys exposed in pages and JavaScript"]
    not_assessable = ["Encryption of data at rest and key management", "Password hashing algorithms used server-side"]

    async def run(self, ctx):
        await self.https(ctx)
        if ctx.is_https:
            await self.tls(ctx)
            self.hsts(ctx)
        self.cookies(ctx)
        self.mixed(ctx)
        self.url_secrets(ctx)
        self.secrets(ctx)
        ctx.add(check_id="A04-AT-REST", owasp=OW, title="Data-at-rest encryption and password storage not externally assessable",
                status=NOT_ASSESSABLE, severity="info", confidence="certain", dedupe="site",
                description="Whether stored data is encrypted and whether passwords are hashed with a modern adaptive algorithm (Argon2id, bcrypt, scrypt) cannot be verified externally.",
                remediation="Use Argon2id/bcrypt for passwords, encrypt sensitive data at rest with managed keys, and classify data by sensitivity.",
                references=REF)

    async def https(self, ctx):
        host_port = urlsplit(ctx.target_url).netloc
        if not ctx.is_https:
            r = await ctx.get(f"https://{host_port.split(':')[0]}/", follow_redirects=False)
            ok = r is not None
            ctx.add(check_id="A04-NO-HTTPS", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    vector=V["no_https"], severity="high" if not ok else "medium", dedupe="site",
                    title="Site served over cleartext HTTP" + ("" if ok else " (HTTPS unavailable)"),
                    description="The target was scanned over HTTP." + (" An HTTPS endpoint exists but HTTP is not forced to it." if ok else " No HTTPS endpoint responded."),
                    impact="All traffic, including credentials and session cookies, can be read and modified by network attackers.",
                    remediation="Serve the site exclusively over HTTPS with a valid certificate, redirect HTTP to HTTPS and enable HSTS.",
                    cwe="CWE-319", references=REF, evidence=ctx.baseline.evidence())
            return
        http_url = "http://" + host_port.split(":")[0] + (urlsplit(ctx.target_url).path or "/")
        r = await ctx.get(http_url, follow_redirects=False)
        if r is None:
            return
        loc = r.h("location")
        if r.status in (301, 302, 307, 308) and loc.startswith("https://"):
            return
        if r.status < 400:
            ctx.add(check_id="A04-NO-REDIRECT", owasp=OW, url=http_url, status=CONFIRMED, confidence="certain",
                    vector=V["no_https"], severity="medium", dedupe="site", title="HTTP does not redirect to HTTPS",
                    description=f"A request to {http_url} returned HTTP {r.status} instead of redirecting to HTTPS.",
                    impact="Users following http:// links or typing the bare domain use an unencrypted connection.",
                    remediation="Return a 301 redirect from every HTTP URL to its HTTPS equivalent and enable HSTS.",
                    cwe="CWE-319", references=REF, evidence=r.evidence())

    async def tls(self, ctx):
        sp = urlsplit(ctx.target_url)
        port = sp.port or 443
        ips = await ctx.client._resolve(ctx.host, port)
        ip = ips[0]
        try:
            info = await asyncio.to_thread(_tls_probe, ctx.host, ip, port)
            ctx.shared["tls"] = {"version": info["version"], "cipher": info["cipher"][0] if info["cipher"] else ""}
            cert = info["cert"] or {}
            exp = cert.get("notAfter")
            if exp:
                exp_dt = dt.datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z")
                days = (exp_dt - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days  # notAfter is GMT
                ctx.shared["tls"]["expires_days"] = days
                issuer = dict(x[0] for x in cert.get("issuer", []))
                ctx.shared["tls"]["issuer"] = issuer.get("organizationName", "")
                if days < 21:
                    ctx.add(check_id="A04-CERT-EXPIRY", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                            severity="low", dedupe="site", title=f"TLS certificate expires in {days} days",
                            description=f"The certificate expires on {exp}.", impact="An expired certificate breaks HTTPS and trains users to ignore warnings.",
                            remediation="Automate renewal (e.g. ACME) and monitor certificate expiry.", cwe="CWE-298", references=REF)
            cipher = (info["cipher"] or ("",))[0]
            if re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5|anon", cipher, re.I):
                ctx.add(check_id="A04-WEAK-CIPHER", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                        vector=V["weak_tls"], dedupe="site", title=f"Weak cipher negotiated: {cipher}",
                        description=f"The server negotiated the weak cipher suite {cipher}.", impact="Weak ciphers can be broken to decrypt traffic.",
                        remediation="Allow only AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy.", cwe="CWE-327", references=REF)
        except ssl.SSLCertVerificationError as e:
            ctx.add(check_id="A04-CERT-INVALID", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    vector=V["tls_cert"], dedupe="site", title="Invalid TLS certificate",
                    description=f"Certificate validation failed: {e.verify_message or e}.",
                    impact="Browsers show warnings; users who click through are exposed to man-in-the-middle attacks.",
                    remediation="Install a certificate from a trusted CA that matches the hostname and includes the full chain.",
                    cwe="CWE-295", references=REF, evidence={"snippet": str(e)})
        except (OSError, ssl.SSLError) as e:
            ctx.log(f"TLS handshake inspection failed: {e}", "warn")
        legacy = []
        for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
            try:
                res = await asyncio.to_thread(_tls_probe, ctx.host, ip, port, v, v, False)
                if res["version"] in ("TLSv1", "TLSv1.1"):
                    legacy.append(name)
            except ValueError:
                ctx.shared.setdefault("tls_untestable", []).append(name)
            except (OSError, ssl.SSLError):
                pass
        if legacy:
            ctx.add(check_id="A04-LEGACY-TLS", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    vector=V["confidentiality_h"], dedupe="site", title=f"Deprecated TLS protocol(s) accepted: {', '.join(legacy)}",
                    description=f"The server completed handshakes using {', '.join(legacy)}, which are deprecated (RFC 8996).",
                    impact="Legacy protocols have known weaknesses (BEAST, weak MAC constructions) and fail compliance requirements such as PCI DSS.",
                    remediation="Disable TLS 1.0 and 1.1; support TLS 1.2 and 1.3 only.", cwe="CWE-326", references=REF)

    def hsts(self, ctx):
        h = ctx.baseline.h("strict-transport-security")
        if not h:
            return
        m = re.search(r"max-age\s*=\s*\"?(\d+)", h, re.I)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            ctx.add(check_id="A04-HSTS-SHORT", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    severity="low", vector=V["missing_header_low"], dedupe="site", title=f"HSTS max-age too short ({age}s)",
                    description=f"Strict-Transport-Security: {h}. A max-age below 180 days provides weak protection.",
                    impact="Protection lapses quickly, re-exposing users to SSL stripping.", remediation="Use max-age=31536000; includeSubDomains.",
                    cwe="CWE-319", references=REF, evidence={"snippet": "Strict-Transport-Security: " + h})

    def cookies(self, ctx):
        if not ctx.is_https:
            return
        seen = set()
        for url, raw in ctx.client.cookie_log:
            c = parse_set_cookie(raw)
            if c["name"] in seen or c["attrs"].get("max-age") == "0":
                continue
            seen.add(c["name"])
            if "secure" not in c["attrs"]:
                sens = re.search(r"sess|sid|auth|token|jwt|login|remember|user", c["name"], re.I)
                ctx.add(check_id="A04-COOKIE-SECURE", owasp=OW, url=url, parameter=c["name"], status=CONFIRMED,
                        confidence="certain", vector=V["session_cookie"] if sens else V["cookie_flag"],
                        title=f"Cookie without Secure flag: {c['name']}",
                        description=f"The cookie '{c['name']}' is set without the Secure attribute, so browsers will also send it over cleartext HTTP.",
                        impact="Network attackers can capture the cookie by inducing an HTTP request." + (" This appears to be an authentication/session cookie." if sens else ""),
                        remediation="Set the Secure attribute on all cookies (ideally with HttpOnly and SameSite).",
                        cwe="CWE-614", references=REF, evidence={"snippet": "Set-Cookie: " + c["name"] + "=" + mask(c["value"]) + raw[len(c['name']) + 1 + len(c['value']):], "url": url})

    def mixed(self, ctx):
        for p in ctx.site.pages.values():
            if not p.url.startswith("https://") or not p.resp.is_html:
                continue
            active = [s.src for s in ctx.site.scripts if s.page == p.url and s.src and s.src.startswith("http://")]
            active += [f["src"] for f in ctx.site.iframes if f["page"] == p.url and f["src"].startswith("http://")]
            passive = re.findall(r"<img[^>]+src=[\"'](http://[^\"']+)", p.resp.text, re.I)[:5]
            if active:
                ctx.add(check_id="A04-MIXED-ACTIVE", owasp=OW, url=p.url, status=CONFIRMED, confidence="certain",
                        vector=V["insecure_script"], title="Active mixed content (scripts/frames over HTTP)",
                        description="The HTTPS page loads active content over HTTP: " + ", ".join(active[:10]),
                        impact="A network attacker can replace the script and take over the page.",
                        remediation="Load all resources over HTTPS; add CSP 'upgrade-insecure-requests'.", cwe="CWE-319", references=REF,
                        evidence={"snippet": "\n".join(active[:20]), "url": p.url})
            elif passive:
                ctx.add(check_id="A04-MIXED-PASSIVE", owasp=OW, url=p.url, status=CONFIRMED, confidence="certain", severity="low",
                        vector=V["missing_header_low"], title="Passive mixed content (images over HTTP)",
                        description="The HTTPS page loads images over HTTP: " + ", ".join(passive), cwe="CWE-319",
                        remediation="Serve all assets over HTTPS.", references=REF, evidence={"snippet": "\n".join(passive), "url": p.url})
        for f in ctx.site.forms:
            if f.action.startswith("http://") and f.page_url.startswith("https://"):
                ctx.add(check_id="A04-FORM-HTTP", owasp=OW, url=f.page_url, status=CONFIRMED, confidence="certain",
                        vector=V["cleartext_creds"] if f.has_password else V["no_https"],
                        title="Form submits data over cleartext HTTP",
                        description=f"A form on an HTTPS page posts to {f.action} over HTTP.",
                        impact="Submitted data, possibly including credentials, is transmitted unencrypted.",
                        remediation="Change form actions to HTTPS.", cwe="CWE-319", references=REF, evidence={"snippet": f.html[:1500], "url": f.page_url})

    def url_secrets(self, ctx):
        for u in ctx.site.param_urls + sorted(ctx.site.js_endpoints):
            for k, v in parse_qsl(urlsplit(u).query, keep_blank_values=True):
                if SENSITIVE_PARAMS.match(k) and len(v) >= 4:
                    ctx.add(check_id="A04-URL-SENSITIVE", owasp=OW, url=u.split("?")[0], parameter=k, status=POTENTIAL,
                            confidence="firm", vector=V["confidentiality_h"],
                            title=f"Sensitive value transmitted in URL parameter '{k}'",
                            description=f"A link passes '{k}' in the query string ({k}={mask(v)}).",
                            impact="URLs are stored in browser history, server/proxy logs and leak through the Referer header.",
                            remediation="Send secrets in POST bodies or headers, never in URLs; use short-lived tokens.",
                            cwe="CWE-598", references=REF)

    def secrets(self, ctx):
        bodies = [(p.url, p.resp.text) for p in ctx.site.pages.values()]
        bodies += [(s.src or s.page, s.content) for s in ctx.site.scripts if s.content and (s.inline or (urlsplit(s.src).hostname == ctx.host))]
        seen = set()
        for url, text in bodies:
            for name, rx in SECRETS.items():
                for m in rx.finditer(text[:1_000_000]):
                    val = m.group(1) if m.groups() and m.group(1) else m.group(0)
                    if name == "Generic credential assignment" and re.fullmatch(r"(?i)(?:x+|\*+|your[_\w]*|changeme|placeholder|example\w*|test\w*)", val):
                        continue
                    key = (name, val)
                    if key in seen:
                        continue
                    seen.add(key)
                    s, e = max(0, m.start() - 80), m.end() + 80
                    snippet = text[s:e].replace(val, mask(val))
                    generic = name == "Generic credential assignment"
                    ctx.add(check_id="A04-SECRET", owasp=OW, url=url, parameter=name, status=POTENTIAL if generic else CONFIRMED,
                            confidence="tentative" if generic else "firm",
                            vector=V["info_disclosure"] if generic else V["secret_exposure"],
                            title=f"Exposed secret: {name}",
                            description=f"A value matching the pattern for a {name} ({mask(val)}) is present in content served to all visitors.",
                            impact="Leaked keys can give attackers direct access to cloud services, APIs or infrastructure.",
                            remediation="Remove the secret from client-side code, rotate it immediately, and keep secrets server-side.",
                            cwe="CWE-798", references=REF, evidence={"snippet": snippet, "url": url})
