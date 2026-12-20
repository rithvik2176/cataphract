"""A07:2025 Authentication Failures."""
import base64
import json
import re
from urllib.parse import urlencode

from ..net import parse_set_cookie
from .base import CONFIRMED, INFORMATIONAL, NOT_ASSESSABLE, POTENTIAL, Check, V, default_value, rand_token, similarity
from .signatures import mask

OW = "A07"
REF = ["https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/"]
SESSION_NAMES = re.compile(r"sess|sid$|^sid|auth|token|jwt|login|remember|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session|_session$|identity", re.I)
LOCKOUT = re.compile(r"too many|locked|lockout|try again (?:later|in)|temporarily (?:blocked|disabled)|rate limit|captcha", re.I)
CAPTCHA = re.compile(r"g-recaptcha|h-captcha|cf-turnstile|captcha", re.I)


def _b64json(seg):
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg))


class A07(Check):
    id = OW
    name = "Authentication Failures"
    title = "A07:2025 – Authentication Failures"
    description = "Login surface discovery, credential transport, session cookie hardening, session IDs in URLs, JWT weaknesses, HTTP Basic auth and brute-force protection."
    tests = ["Authentication interface discovery", "Credentials transmitted over HTTP", "Password field autocomplete",
             "Session cookie HttpOnly / SameSite / persistence", "Session identifier length (entropy indicator)",
             "Session identifiers in URLs", "JWT 'alg: none' / weak token indicators",
             "JWT signed with a guessable HMAC secret (offline check against common secrets)",
             "JWT verification effectiveness on authenticated scans: corrupted and stripped signatures, alg 'none', "
             "RS256→HS256 key confusion with the published JWKS, kid injection, expired/issuer/audience claims",
             "HTTP Basic authentication over cleartext",
             "Brute-force protection (CAPTCHA / lockout / throttling; active test opt-in)"]
    not_assessable = ["Password policy strength and breached-password checks (requires registration)",
                      "MFA enforcement, session invalidation on logout/password change (requires valid credentials)"]

    async def run(self, ctx):
        logins = [f for f in ctx.site.forms if f.has_password]
        if not logins:
            ctx.add(check_id="A07-NO-LOGIN", owasp=OW, title="No authentication interface discovered", status=NOT_ASSESSABLE,
                    severity="info", confidence="firm", dedupe="site",
                    description="No password form was found within crawl scope. Authentication controls could not be assessed; supply a login URL as the target or increase crawl depth.",
                    references=REF)
        for f in logins:
            self.login_form(ctx, f)
        self.session_cookies(ctx)
        self.session_in_url(ctx)
        self.jwt(ctx)
        await self.jwt_session(ctx)
        self.basic_auth(ctx)
        if logins:
            if ctx.cfg.submit_forms:
                await self.brute_force(ctx, logins[0])
            elif not CAPTCHA.search(logins[0].html) and not ctx.shared.get("rate_limited"):
                ctx.add(check_id="A07-BRUTE-PASSIVE", owasp=OW, url=logins[0].action, status=POTENTIAL, confidence="tentative",
                        severity="low", vector=V["no_rate_limit"], dedupe="site", title="No visible brute-force protection on login",
                        description="The login form has no CAPTCHA and no rate limiting was observed. Active lockout testing is disabled (enable 'Submit forms' to test with a few invalid logins).",
                        impact="Credential stuffing and password guessing may be possible at scale.",
                        remediation="Implement progressive delays, account/IP throttling, MFA and breached-password detection.",
                        cwe="CWE-307", references=REF, evidence={"snippet": logins[0].html[:1500], "url": logins[0].page_url})
        ctx.add(check_id="A07-MFA", owasp=OW, title="MFA, password policy and session lifecycle not externally assessable", status=NOT_ASSESSABLE,
                severity="info", confidence="certain", dedupe="site",
                description="Verifying MFA, password complexity/breach checks, session rotation on login and invalidation on logout requires valid test credentials.",
                remediation="Test with dedicated accounts: verify session ID rotation after login, server-side logout, idle/absolute timeouts and MFA coverage.",
                references=REF)

    def login_form(self, ctx, f):
        if f.page_url.startswith("http://") or f.action.startswith("http://"):
            ctx.add(check_id="A07-CLEARTEXT-LOGIN", owasp=OW, url=f.action, status=CONFIRMED, confidence="certain",
                    vector=V["cleartext_creds"], severity="high", title="Credentials submitted over unencrypted HTTP",
                    description=f"The login form on {f.page_url} is served or submitted over HTTP (action: {f.action}).",
                    impact="Usernames and passwords can be intercepted by anyone on the network path.",
                    remediation="Serve login pages and submit credentials exclusively over HTTPS with HSTS.",
                    cwe="CWE-319", references=REF, evidence={"snippet": f.html[:1500], "url": f.page_url})
        for i in f.inputs:
            if i.get("type") == "password" and (i.get("autocomplete") or "").lower() not in ("off", "new-password", "current-password", "one-time-code"):
                ctx.add(check_id="A07-AUTOCOMPLETE", owasp=OW, url=f.page_url, parameter=i["name"], status=INFORMATIONAL,
                        severity="info", confidence="certain", title="Password field without autocomplete hint",
                        description="The password input lacks an autocomplete attribute ('current-password' / 'new-password'). Modern guidance favours password managers, so this is informational.",
                        remediation="Set autocomplete='current-password' or 'new-password' to support password managers correctly.",
                        cwe="CWE-522", references=REF)

    def session_cookies(self, ctx):
        seen = set()
        for url, raw in ctx.client.cookie_log:
            c = parse_set_cookie(raw)
            if c["name"] in seen or c["attrs"].get("max-age") == "0" or not SESSION_NAMES.search(c["name"]):
                continue
            seen.add(c["name"])
            ev = {"snippet": "Set-Cookie: " + c["name"] + "=" + mask(c["value"]) + "; " + "; ".join(k + (("=" + v) if v else "") for k, v in c["attrs"].items()), "url": url}
            if "httponly" not in c["attrs"]:
                ctx.add(check_id="A07-COOKIE-HTTPONLY", owasp=OW, url=url, parameter=c["name"], status=CONFIRMED, confidence="firm",
                        vector=V["session_cookie"], severity="medium", title=f"Session cookie without HttpOnly: {c['name']}",
                        description=f"The session-like cookie '{c['name']}' is accessible to JavaScript (no HttpOnly flag).",
                        impact="Any XSS flaw can be used to steal the session token and hijack the account.",
                        remediation="Set HttpOnly on all session and authentication cookies.", cwe="CWE-1004", references=REF, evidence=ev)
            ss = c["attrs"].get("samesite", "").lower()
            if ss not in ("lax", "strict"):
                ctx.add(check_id="A07-COOKIE-SAMESITE", owasp=OW, url=url, parameter=c["name"], status=CONFIRMED, confidence="firm",
                        vector=V["missing_header_low"], severity="low", title=f"Session cookie without SameSite=Lax/Strict: {c['name']}",
                        description=f"'{c['name']}' has SameSite={ss or 'unset'}" + (" (browsers default to Lax, but explicit configuration is recommended)." if not ss else "."),
                        impact="Cookies sent on cross-site requests enable CSRF and some cross-site leak attacks.",
                        remediation="Set SameSite=Lax (or Strict) on session cookies.", cwe="CWE-1275", references=REF, evidence=ev)
            val = c["value"]
            if 0 < len(val) < 16 and re.fullmatch(r"[\w\-]+", val):
                ctx.add(check_id="A07-SESSION-SHORT", owasp=OW, url=url, parameter=c["name"], status=POTENTIAL, confidence="tentative",
                        severity="medium", vector=V["session_cookie"], title=f"Short session identifier: {c['name']} ({len(val)} chars)",
                        description="The session identifier is shorter than 16 characters, which may indicate insufficient entropy (OWASP recommends ≥64 bits of entropy).",
                        impact="Low-entropy session IDs can be guessed or brute-forced.",
                        remediation="Use the framework's CSPRNG-based session manager with at least 128-bit identifiers.",
                        cwe="CWE-331", references=REF, evidence=ev)
            if "expires" in c["attrs"] or "max-age" in c["attrs"]:
                ma = c["attrs"].get("max-age", "")
                if (ma.isdigit() and int(ma) > 30 * 86400) or re.search(r"20[3-9]\d", c["attrs"].get("expires", "")):
                    ctx.add(check_id="A07-SESSION-PERSIST", owasp=OW, url=url, parameter=c["name"], status=POTENTIAL, confidence="tentative",
                            severity="low", vector="CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", title=f"Long-lived persistent session cookie: {c['name']}",
                            description="The session cookie persists for longer than 30 days.",
                            impact="Sessions on shared or stolen devices remain valid for a long time.",
                            remediation="Use session cookies or short lifetimes with server-side idle and absolute timeouts.",
                            cwe="CWE-613", references=REF, evidence=ev)

    def session_in_url(self, ctx):
        rx = re.compile(r"(?:;jsessionid=|[?&](?:PHPSESSID|sessionid|session_id|sid|ASPSESSIONID\w*)=)[\w\-]{8,}", re.I)
        for u in list(ctx.site.pages) + [l for p in ctx.site.pages.values() for l in p.links][:2000]:
            m = rx.search(u)
            if m:
                ctx.add(check_id="A07-SESSION-URL", owasp=OW, url=u.split("?")[0].split(";")[0], status=CONFIRMED, confidence="firm",
                        vector=V["session_cookie"], severity="medium", dedupe="site", title="Session identifier exposed in URL",
                        description=f"A session token is embedded in URLs ({m.group(0)[:20]}…).",
                        impact="Session IDs leak via Referer headers, logs and shared links, enabling session hijacking/fixation.",
                        remediation="Track sessions with cookies only; disable URL rewriting (e.g. tracking-mode COOKIE).", cwe="CWE-598", references=REF)
                return

    def jwt(self, ctx):
        """JWT checks. The weak-secret test is offline: the observed token's own HMAC is recomputed with well-known
        default secrets; nothing is sent to the target and no forged token is ever used."""
        rx = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
        sources = [(u, raw) for u, raw in ctx.client.cookie_log] + [(p.url, p.resp.text[:300000]) for p in ctx.site.pages.values()]
        for url, text in sources:
            for m in rx.finditer(text):
                tok = m.group(0)
                try:
                    hdr = _b64json(tok.split(".")[0])
                    body = _b64json(tok.split(".")[1])
                except Exception:
                    continue
                alg = str(hdr.get("alg", "")).lower()
                weak = weak_hmac_secret(tok, alg)
                if weak is not None:
                    ctx.add(check_id="A07-JWT-WEAK-SECRET", owasp=OW, url=url, status=CONFIRMED, confidence="certain",
                            vector=V["jwt_weak_secret"], dedupe="site", title="JWT signed with a guessable secret",
                            description=f"A {alg.upper()} token issued by the application verifies with a well-known default "
                                        f"secret ({weak[:2]}{'*' * max(0, len(weak) - 2)}, {len(weak)} characters). The check "
                                        "recomputes the token's own signature offline; no forged token was sent.",
                            impact="Anyone who guesses the secret can mint valid tokens for any user or role, including administrators.",
                            remediation="Rotate the signing secret to a random value of at least 256 bits from a secret manager, "
                                        "invalidate existing tokens, and consider asymmetric signing (RS256/EdDSA).",
                            cwe="CWE-1391", references=REF + ["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"],
                            evidence={"url": url, "algorithm": alg.upper(), "secret_length": len(weak),
                                      "token_prefix": tok.split(".")[0][:20] + "..."})
                if alg == "none" or not tok.split(".")[2]:
                    ctx.add(check_id="A07-JWT-NONE", owasp=OW, url=url, status=CONFIRMED, confidence="firm", vector=V["jwt_none"],
                            title="Unsigned JWT (alg: none) issued", description="The application issues a JWT with alg 'none' / an empty signature.",
                            impact="If the server accepts unsigned tokens, attackers can forge arbitrary identities.",
                            remediation="Always sign tokens and pin accepted algorithms server-side.", cwe="CWE-347", references=REF,
                            evidence={"snippet": f"header={hdr}", "url": url})
                sens = [k for k in body if re.search(r"pass|secret|ssn|card", k, re.I)]
                if sens:
                    ctx.add(check_id="A07-JWT-SENSITIVE", owasp=OW, url=url, status=CONFIRMED, confidence="firm", severity="medium",
                            vector=V["info_disclosure"], title="Sensitive claims in JWT payload",
                            description=f"The JWT payload (base64, not encrypted) contains: {', '.join(sens)}.",
                            remediation="Never place secrets in JWT claims; use opaque references.", cwe="CWE-312", references=REF)
                if "exp" not in body:
                    ctx.add(check_id="A07-JWT-NOEXP", owasp=OW, url=url, status=POTENTIAL, confidence="firm", severity="low",
                            vector=V["cookie_flag"], title="JWT without expiry (exp) claim", dedupe="site",
                            description="A JWT was observed with no 'exp' claim; tokens may be valid indefinitely.",
                            remediation="Issue short-lived tokens with exp and implement rotation/revocation.", cwe="CWE-613", references=REF,
                            evidence={"snippet": f"header={hdr} claims={list(body)}", "url": url})

    async def jwt_session(self, ctx):
        """Authenticated scans: does the server actually verify the supplied session JWT? (see jwt_validation.py)"""
        from . import jwt_validation
        st = jwt_validation.session_token(jwt_validation.session_headers(ctx))
        if not st:
            return
        hdr = jwt_validation.parse(st[2])[0]
        alg = str(hdr.get("alg", "")).lower()
        weak = weak_hmac_secret(st[2], alg)
        if weak is not None:
            ctx.add(check_id="A07-JWT-WEAK-SECRET", owasp=OW, url=ctx.target_url, status=CONFIRMED, confidence="certain",
                    vector=V["jwt_weak_secret"], dedupe="site", title="JWT signed with a guessable secret",
                    description=f"The session token supplied for this scan ({alg.upper()}) verifies with a well-known default secret "
                                f"({weak[:2]}{'*' * max(0, len(weak) - 2)}, {len(weak)} characters), recomputed offline.",
                    impact="Anyone who guesses the secret can mint valid tokens for any user or role, including administrators.",
                    remediation="Rotate the signing secret to a random value of at least 256 bits from a secret manager, "
                                "invalidate existing tokens, and consider asymmetric signing (RS256/EdDSA).",
                    cwe="CWE-1391", references=REF, evidence={"algorithm": alg.upper(), "secret_length": len(weak), "source": "session token"})
        if ctx.feature("web.control_validation"):
            await jwt_validation.run(ctx, weak)

    def basic_auth(self, ctx):
        for p in ctx.site.pages.values():
            wa = p.resp.h("www-authenticate")
            if wa.lower().startswith("basic") and p.url.startswith("http://"):
                ctx.add(check_id="A07-BASIC-HTTP", owasp=OW, url=p.url, status=CONFIRMED, confidence="certain",
                        vector=V["cleartext_creds"], severity="high", title="HTTP Basic authentication over cleartext HTTP",
                        description="The server requests Basic credentials over HTTP; they are only base64-encoded.",
                        impact="Credentials are trivially intercepted.", remediation="Use HTTPS and prefer form/SSO authentication with MFA.",
                        cwe="CWE-523", references=REF, evidence=p.resp.evidence())

    async def brute_force(self, ctx, f):
        user = f"owaspscan_{rand_token(8)}"
        params = {}
        for i in f.inputs:
            if i.get("type") == "password":
                params[i["name"]] = "Invalid#" + rand_token(10)
            elif i.get("type") in ("text", "email") and not params.get("_u"):
                params[i["name"]] = user + ("@example.invalid" if i.get("type") == "email" or "mail" in i["name"].lower() else "")
            elif i.get("type") not in ("file",):
                params[i["name"]] = default_value(i)
        rs = []
        n = 8
        for _ in range(n):
            r = await ctx.req("POST" if f.method == "POST" else "GET",
                              f.action if f.method == "POST" else f.action + "?" + urlencode(params),
                              content=urlencode(params) if f.method == "POST" else None,
                              headers={"Content-Type": "application/x-www-form-urlencoded"} if f.method == "POST" else None)
            if r:
                rs.append(r)
        if len(rs) < 3:
            return
        blocked = [r for r in rs if r.status in (429, 423, 403) or LOCKOUT.search(r.text) or CAPTCHA.search(r.text)]
        slower = rs[-1].elapsed > rs[0].elapsed * 3 and rs[-1].elapsed > 1.5
        changed = similarity(rs[0].text, rs[-1].text) < 0.8
        if blocked or slower or changed:
            ctx.add(check_id="A07-BRUTE-OK", owasp=OW, url=f.action, status=INFORMATIONAL, severity="info", confidence="firm",
                    dedupe="site", title="Brute-force protection indicators observed",
                    description=f"After {n} invalid login attempts for a non-existent account, the response changed (" +
                                ("lockout/CAPTCHA/429 observed" if blocked else "progressive delay" if slower else "response content changed") + ").",
                    references=REF, evidence=(blocked or rs)[-1].evidence())
        else:
            ctx.add(check_id="A07-NO-BRUTE", owasp=OW, url=f.action, status=POTENTIAL, confidence="firm", vector=V["brute_force"],
                    severity="medium", dedupe="site", title="No brute-force protection on login",
                    description=f"{n} consecutive invalid login attempts (random non-existent username '{user}') produced identical responses with no lockout, CAPTCHA, delay or HTTP 429.",
                    impact="Attackers can perform password guessing and credential-stuffing attacks without restriction.",
                    remediation="Throttle attempts per account and IP, add CAPTCHA after failures, enforce MFA and monitor for credential stuffing.",
                    cwe="CWE-307", references=REF, evidence=rs[-1].evidence())


# Well-known default and tutorial JWT secrets. A match means the token can be forged by anyone.
WEAK_JWT_SECRETS = [
    "secret", "secretkey", "secret_key", "secret-key", "mysecret", "my_secret", "mysecretkey", "your-256-bit-secret",
    "your_jwt_secret", "jwt_secret", "jwtsecret", "jwt-secret", "JWT_SECRET", "changeme", "change_me", "changeit",
    "password", "passw0rd", "123456", "12345678", "1234567890", "qwerty", "admin", "default", "key", "private",
    "privatekey", "private_key", "supersecret", "super_secret", "supersecretkey", "topsecret", "s3cr3t", "secret123",
    "secret1234", "test", "testing", "development", "dev", "token", "tokensecret", "auth", "authsecret", "shhhhh",
    "shhhhhared-secret", "keyboard cat", "hello", "letmein", "example", "sample", "demo", "app_secret", "appsecret",
    "SECRET_KEY", "django-insecure", "your-secret-key", "your_secret_key", "replace-me", "CHANGE_ME", "none", "null",
]


def weak_hmac_secret(token: str, alg: str):
    """Return the default secret that verifies this HS256/384/512 token, or None."""
    import base64
    import hashlib
    import hmac as _hmac
    algs = {"hs256": hashlib.sha256, "hs384": hashlib.sha384, "hs512": hashlib.sha512}
    if alg not in algs:
        return None
    try:
        h, p, sig = token.split(".")
        want = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
    except (ValueError, TypeError):
        return None
    msg = f"{h}.{p}".encode()
    for secret in WEAK_JWT_SECRETS:
        if _hmac.compare_digest(_hmac.new(secret.encode(), msg, algs[alg]).digest(), want):
            return secret
    return None
