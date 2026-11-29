"""A08:2025 Software or Data Integrity Failures."""
import base64
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from ..net import parse_set_cookie
from .base import CONFIRMED, NOT_ASSESSABLE, POTENTIAL, Check, V
from .signatures import mask

OW = "A08"
REF = ["https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/"]
SER = [
    ("Java serialized object", re.compile(r"^(?:rO0AB|H4sIAAAAAAAA|aced0005)")),
    ("PHP serialized object", re.compile(r"^(?:O|a|C):\d+:[\"{]")),
    ("Python pickle", re.compile(r"^(?:gASV|gAN|gAJ|KGRwMA|Y19fYnVpbHRpbl9f)")),
    (".NET BinaryFormatter", re.compile(r"^AAEAAAD/////")),
    ("node-serialize function", re.compile(r"_\$\$ND_FUNC\$\$_")),
    ("YAML object tag", re.compile(r"!!python/|!ruby/object|!!javax")),
]
MUTABLE = re.compile(r"@latest\b|unpkg\.com/[^@/]+/|cdn\.jsdelivr\.net/npm/[^@/]+/|/master/|/main/.*\.js$|cdn\.jsdelivr\.net/gh/[^@]+/[^@]+/")


class A08(Check):
    id = OW
    name = "Software or Data Integrity Failures"
    title = "A08:2025 – Software or Data Integrity Failures"
    description = "Subresource Integrity on third-party resources, unpinned/mutable script sources, scripts and downloads over insecure channels, and serialized-object indicators in client-controlled data."
    tests = ["Subresource Integrity (SRI) on cross-origin scripts", "SRI on cross-origin stylesheets",
             "Mutable / unpinned CDN script URLs (@latest, branch refs)", "Scripts loaded over cleartext HTTP",
             "Software downloads over insecure channel", "Serialized object indicators (Java/PHP/Python/.NET) in cookies, parameters & hidden fields",
             "ASP.NET ViewState MAC indicators"]
    not_assessable = ["CI/CD pipeline integrity, update signing and auto-update mechanisms on servers",
                      "Server-side deserialization of request bodies (would require exploit payloads)"]

    async def run(self, ctx):
        self.sri(ctx)
        self.mutable(ctx)
        self.downloads(ctx)
        self.serialization(ctx)
        ctx.add(check_id="A08-PIPELINE", owasp=OW, title="Update and CI/CD integrity not externally assessable", status=NOT_ASSESSABLE,
                severity="info", confidence="certain", dedupe="site",
                description="Verification of code/update signing, CI/CD access control and artifact provenance cannot be observed from outside.",
                remediation="Sign releases and updates, verify signatures before deployment, protect CI/CD with least privilege and review changes (SLSA).",
                references=REF + ["https://slsa.dev/"])

    def sri(self, ctx):
        missing_js, missing_css = {}, {}
        for s in ctx.site.scripts:
            if not s.src or s.inline:
                continue
            host = urlsplit(s.src).hostname
            if host == ctx.host or s.integrity:
                continue
            (missing_js if s.kind == "script" else missing_css).setdefault(s.src, s.page)
            if s.src.startswith("http://"):
                ctx.add(check_id="A08-SCRIPT-HTTP", owasp=OW, url=s.page, parameter=s.src, status=CONFIRMED, confidence="certain",
                        vector=V["insecure_script"], title="External resource loaded over cleartext HTTP",
                        description=f"{s.src} is loaded over HTTP without integrity protection.",
                        impact="Any network attacker can replace the code that runs in the page.",
                        remediation="Load all resources via HTTPS with SRI.", cwe="CWE-494", references=REF)
        if missing_js:
            ctx.add(check_id="A08-SRI-SCRIPT", owasp=OW, url=next(iter(missing_js.values())), status=CONFIRMED, confidence="certain",
                    vector=V["sri"], severity="medium", dedupe="site",
                    title=f"Cross-origin scripts without Subresource Integrity ({len(missing_js)})",
                    description="These third-party scripts are loaded without an integrity attribute:\n- " + "\n- ".join(sorted(missing_js)[:25]),
                    impact="If the third-party host or CDN is compromised, malicious code runs with full access to the page (e.g. Magecart skimming).",
                    remediation="Add integrity='sha384-…' and crossorigin='anonymous' to third-party <script> tags, or self-host pinned copies.",
                    cwe="CWE-353", references=REF + ["https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity"],
                    evidence={"snippet": "\n".join(sorted(missing_js)[:25]), "url": ctx.target_url})
        if missing_css:
            ctx.add(check_id="A08-SRI-STYLE", owasp=OW, url=next(iter(missing_css.values())), status=CONFIRMED, confidence="certain",
                    severity="low", vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", dedupe="site",
                    title=f"Cross-origin stylesheets without Subresource Integrity ({len(missing_css)})",
                    description="Third-party stylesheets lack integrity attributes:\n- " + "\n- ".join(sorted(missing_css)[:25]),
                    impact="A compromised CSS host can deface pages or exfiltrate data via CSS injection techniques.",
                    remediation="Add SRI hashes to third-party stylesheets.", cwe="CWE-353", references=REF,
                    evidence={"snippet": "\n".join(sorted(missing_css)[:25]), "url": ctx.target_url})

    def mutable(self, ctx):
        for s in ctx.site.scripts:
            if s.src and urlsplit(s.src).hostname != ctx.host and MUTABLE.search(s.src):
                ctx.add(check_id="A08-MUTABLE-SRC", owasp=OW, url=s.page, parameter=s.src, status=CONFIRMED, confidence="firm",
                        severity="medium", vector=V["sri"], title="Script loaded from unpinned / mutable URL",
                        description=f"{s.src} does not pin an exact version (e.g. @latest or branch reference); its content can change without review.",
                        impact="A malicious or breaking upstream release is automatically executed on your site.",
                        remediation="Pin exact versions and add SRI hashes.", cwe="CWE-829", references=REF)

    def downloads(self, ctx):
        insecure = [d for d in ctx.site.downloads if d.startswith("http://")]
        if insecure:
            ctx.add(check_id="A08-DOWNLOAD-HTTP", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    severity="medium", vector=V["insecure_script"], dedupe="site", title="Software downloads offered over HTTP",
                    description="Executable/installer links use cleartext HTTP:\n- " + "\n- ".join(insecure[:15]),
                    impact="Attackers on the network can substitute malware for the download.",
                    remediation="Serve downloads over HTTPS and publish signed checksums / code signatures.", cwe="CWE-494", references=REF)

    def _check_value(self, ctx, where, name, value, url):
        candidates = [value, unquote(value)]
        try:
            candidates.append(base64.b64decode(unquote(value) + "===", validate=False).decode("latin-1"))
        except Exception:
            pass
        for label, rx in SER:
            if any(rx.search(c) for c in candidates if c):
                ctx.add(check_id="A08-DESERIALIZATION", owasp=OW, url=url, parameter=name, status=POTENTIAL, confidence="tentative",
                        vector=V["deserialization"], severity="high", title=f"Serialized object in client-controlled {where}: {name}",
                        description=f"The {where} '{name}' contains data that looks like a {label} ({mask(value[:40])}). If the server deserializes it without integrity protection, attackers may achieve code execution.",
                        impact="Insecure deserialization commonly leads to remote code execution, privilege escalation or authentication bypass.",
                        remediation="Do not deserialize untrusted data; use JSON with schema validation, or sign/HMAC serialized data and verify before parsing.",
                        cwe="CWE-502", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"],
                        evidence={"snippet": f"{name}={value[:200]}", "url": url})
                return

    def serialization(self, ctx):
        for url, raw in ctx.client.cookie_log:
            c = parse_set_cookie(raw)
            if len(c["value"]) > 8:
                self._check_value(ctx, "cookie", c["name"], c["value"], url)
        for u in ctx.site.param_urls:
            for k, v in parse_qsl(urlsplit(u).query):
                if len(v) > 8:
                    self._check_value(ctx, "query parameter", k, v, u.split("?")[0])
        for f in ctx.site.forms:
            for i in f.inputs:
                v = i.get("value") or ""
                if i.get("type") == "hidden" and len(v) > 8:
                    if i["name"] == "__VIEWSTATE":
                        if v.startswith("/wE") and not any(x["name"] == "__VIEWSTATEENCRYPTED" for x in f.inputs):
                            ctx.add(check_id="A08-VIEWSTATE", owasp=OW, url=f.page_url, parameter="__VIEWSTATE", status=POTENTIAL,
                                    confidence="tentative", severity="low", vector=V["version_disclosure"], dedupe="site",
                                    title="Unencrypted ASP.NET ViewState",
                                    description="ViewState is not encrypted and can be decoded by clients. MAC validation cannot be verified externally; if disabled, it enables deserialization attacks.",
                                    remediation="Ensure EnableViewStateMac is true (default), keep machineKey secret, and encrypt ViewState containing sensitive data.",
                                    cwe="CWE-642", references=REF)
                        continue
                    self._check_value(ctx, "hidden field", i["name"], v, f.page_url)
