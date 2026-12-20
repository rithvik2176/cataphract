"""JWT verification effectiveness testing (authenticated scans).

The passive JWT checks in A07 look at tokens the application issues. This module tests whether the server actually
*verifies* the token it is given: it takes the customer's own test session token, finds an endpoint whose response
depends on that token, and replays the request with deliberately broken variants of the same token.

A variant is "accepted" only when its response matches the authenticated baseline and differs from the response
without the token. Each verdict is repeated once before it is reported.

Rules of engagement:
* Only the customer-supplied test session is modified. The identity claims (sub, user id, role, ...) are never
  changed, so no variant impersonates another user or role; privilege escalation with forged identities stays in
  attack-path validation behind the Enterprise opt-in.
* GET requests only, to URLs already discovered on the scanned origin; JWKS is fetched only from the same origin.
* Forged variants exist in memory for the duration of the request and are never stored; evidence keeps the
  variant's header and claim names, not the token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from .base import CONFIRMED, INFORMATIONAL, NOT_ASSESSABLE, V, similarity

OW = "A07"
REF = ["https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/",
       "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
       "https://portswigger.net/web-security/jwt"]
JWT_RX = re.compile(r"\beyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]*")
LOGIN_HINT = re.compile(r"login|signin|sign-in|auth|sso", re.I)
JWKS_PATHS = ("/.well-known/jwks.json", "/jwks.json", "/.well-known/openid-configuration", "/oauth/jwks", "/api/jwks")
DIGEST = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def parse(token: str) -> Optional[Tuple[Dict, Dict, str]]:
    try:
        h, b, s = token.split(".")
        return json.loads(b64d(h)), json.loads(b64d(b)), s
    except (ValueError, json.JSONDecodeError):
        return None


def encode(header: Dict, claims: Dict, key: Optional[bytes] = None, alg: Optional[str] = None) -> str:
    """Encode a token; signs with HMAC when `key` is given, otherwise leaves an empty signature."""
    h = b64e(json.dumps(header, separators=(",", ":")).encode())
    b = b64e(json.dumps(claims, separators=(",", ":")).encode())
    if key is None:
        return f"{h}.{b}."
    d = DIGEST[(alg or header.get("alg", "HS256")).upper()]
    return f"{h}.{b}.{b64e(hmac.new(key, f'{h}.{b}'.encode(), d).digest())}"


def flip_signature(token: str) -> str:
    h, b, s = token.split(".")
    if not s:
        return token
    raw = bytearray(b64d(s))
    raw[len(raw) // 2] ^= 0x41
    return f"{h}.{b}.{b64e(bytes(raw))}"


def rsa_jwk_to_pem(jwk: Dict) -> Optional[bytes]:
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
        n = int.from_bytes(b64d(jwk["n"]), "big")
        e = int.from_bytes(b64d(jwk["e"]), "big")
        return RSAPublicNumbers(e, n).public_key().public_bytes(serialization.Encoding.PEM,
                                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        return None


def session_headers(ctx) -> Dict[str, str]:
    """The scan's session headers: pasted ones, plus a token from a recorded sign-in (login.py)."""
    if hasattr(ctx, "session_headers"):
        return ctx.session_headers()
    return dict(getattr(ctx.cfg, "custom_headers", None) or {})


def session_token(headers: Dict[str, str]) -> Optional[Tuple[str, str, str]]:
    """(header name, full header value, token) of the first JWT in the supplied session headers."""
    for k, v in (headers or {}).items():
        m = JWT_RX.search(v or "")
        if m and parse(m.group(0)):
            return k, v, m.group(0)
    return None


class Verdict:
    ACCEPTED, REJECTED, INCONCLUSIVE = "accepted", "rejected", "inconclusive"


async def run(ctx, weak_secret: Optional[str] = None) -> Optional[Dict]:
    """Returns the control record stored in ctx.shared['controls']['jwt'] (also when not testable)."""
    found = session_token(session_headers(ctx))
    if not found:
        return None
    hname, hval, token = found
    header, claims, sig = parse(token)
    alg = str(header.get("alg", "")).upper()
    record = {"control": "jwt", "algorithm": alg, "tests": [], "endpoint": None}
    ctx.shared.setdefault("controls", {})["jwt"] = record

    async def send(url, value: Optional[str]):
        hv = None if value is None else hval.replace(token, value)
        return await ctx.get(url, headers={hname: hv}, follow_redirects=False, max_body=200_000, send_cookies=False)

    # 1. an endpoint whose response depends on the token, with a stable authenticated response
    cands: List[str] = [ctx.target_url]
    for u in list(ctx.site.pages)[:20] + sorted(ctx.site.js_endpoints)[:20]:
        full = urljoin(ctx.target_url, u)
        if urlsplit(full).hostname == ctx.host and full not in cands:
            cands.append(full)
    probe = None
    for url in cands[:15]:
        auth = await send(url, token)
        anon = await send(url, None)
        if not auth or not anon or not (200 <= auth.status < 300):
            continue
        anon_login = anon.status in (301, 302, 303, 307, 308) and LOGIN_HINT.search(anon.h("location"))
        differs = anon.status != auth.status or similarity(auth.text, anon.text) < 0.85
        if not (differs or anon_login):
            continue
        auth2 = await send(url, token)
        if not auth2 or auth2.status != auth.status:
            continue
        stab = similarity(auth.text, auth2.text)
        if stab < 0.9:
            continue
        probe = (url, auth, anon, stab)
        break
    if not probe:
        record["state"] = "not_testable"
        record["reason"] = "No discovered endpoint returned a different, stable response with and without the session token."
        ctx.add(check_id="A07-JWT-NOT-TESTABLE", owasp=OW, status=NOT_ASSESSABLE, severity="info", confidence="firm", dedupe="site",
                title="JWT verification could not be tested",
                description="A JWT was supplied for the authenticated scan, but no crawled endpoint's response depended on it "
                            "(same response with and without the token), so signature, algorithm and expiry handling could not be "
                            "exercised. Scan a URL that requires the session, such as an account or API page.",
                references=REF)
        return record
    url, auth, anon, stab = probe
    record["endpoint"] = url
    need = max(0.85, stab - 0.05)

    def judge(r) -> str:
        if r is None:
            return Verdict.INCONCLUSIVE
        if r.status == auth.status and similarity(r.text, auth.text) >= need and (
                anon.status != auth.status or similarity(r.text, anon.text) < similarity(r.text, auth.text)):
            return Verdict.ACCEPTED
        if r.status == anon.status or r.status in (400, 401, 403) or (r.status in (301, 302, 303, 307, 308)):
            return Verdict.REJECTED
        return Verdict.INCONCLUSIVE

    async def attempt(name: str, variant: str, detail: str) -> str:
        v = judge(await send(url, variant))
        if v == Verdict.ACCEPTED:  # repeat before reporting
            v = judge(await send(url, variant))
            if v != Verdict.ACCEPTED:
                v = Verdict.INCONCLUSIVE
        record["tests"].append({"name": name, "result": v, "detail": detail})
        return v

    def report(cid: str, title: str, desc: str, remediation: str, cwe: str, variant_desc: Dict, severity_vec: str = "jwt_none"):
        ctx.add(check_id=cid, owasp=OW, url=url, status=CONFIRMED, confidence="certain", vector=V[severity_vec], dedupe="site",
                title=title, description=desc + f" Tested against {url}: the authenticated response (HTTP {auth.status}) was "
                                                 f"reproduced twice with the tampered token, while the request without a token "
                                                 f"returned HTTP {anon.status}.",
                impact="Anyone can present a token the server should refuse and be treated as an authenticated user; combined "
                       "with editable claims this becomes impersonation of any account, including administrators.",
                remediation=remediation, cwe=cwe, references=REF,
                evidence={"url": url, "authenticated_status": auth.status, "unauthenticated_status": anon.status,
                          "variant": variant_desc, "how_detected": "Replayed the request with a tampered copy of the supplied session token"})

    # 2. signature must be verified
    if sig:
        v = await attempt("invalid_signature", flip_signature(token), "Signature bytes altered, header and claims unchanged")
        if v == Verdict.ACCEPTED:
            report("A07-JWT-SIG-NOT-VERIFIED", "JWT signature is not verified",
                   "The server accepted the session token after its signature was corrupted.",
                   "Verify every token with a JWT library's verify/decode-with-key function (never decode-only), with an "
                   "explicit algorithm allow-list, e.g. jwt.decode(token, key, algorithms=['RS256']) or jsonwebtoken.verify().",
                   "CWE-347", {"header": header, "signature": "altered"})
        v = await attempt("stripped_signature", ".".join(token.split(".")[:2]) + ".", "Signature removed")
        if v == Verdict.ACCEPTED:
            report("A07-JWT-SIG-STRIPPED", "JWT accepted without a signature",
                   "The server accepted the session token with its signature removed.",
                   "Reject tokens without a valid signature; pin the accepted algorithms server-side.", "CWE-347",
                   {"header": header, "signature": "empty"})
    for none_alg in ("none", "None", "NONE"):
        v = await attempt(f"alg_{none_alg}", encode({**header, "alg": none_alg}, claims), f"alg set to '{none_alg}', no signature")
        if v == Verdict.ACCEPTED:
            report("A07-JWT-ALG-NONE-ACCEPTED", "Server accepts unsigned JWTs (alg: none)",
                   f"The server accepted the session token re-encoded with alg '{none_alg}' and no signature.",
                   "Pin the accepted algorithm list (never include 'none'); most libraries do this when algorithms= is passed.",
                   "CWE-327", {"header": {**header, "alg": none_alg}, "signature": "empty"})
            break
        if v == Verdict.REJECTED:
            break

    # 3. algorithm confusion (RS/ES/PS public key used as an HMAC secret)
    if alg[:2] in ("RS", "PS", "ES"):
        pems = await _public_keys(ctx)
        tested = False
        for pem in pems[:3]:
            for key in (pem, pem.strip(), pem.strip() + b"\n"):
                tested = True
                v = await attempt("alg_confusion", encode({**header, "alg": "HS256"}, claims, key=key),
                                  "Re-signed with HS256 using the server's published RSA public key as the HMAC secret")
                if v == Verdict.ACCEPTED:
                    report("A07-JWT-ALG-CONFUSION", "JWT algorithm confusion (RS256 → HS256)",
                           "The server accepted a token re-signed with HS256 using its own published public key as the secret, so "
                           "anyone can sign tokens.",
                           "Verify with an explicit algorithm allow-list that matches the key type (algorithms=['RS256']).",
                           "CWE-347", {"header": {**header, "alg": "HS256"}, "key": "published JWKS key (PEM)"})
                    break
                if v == Verdict.REJECTED:
                    break
            else:
                continue
            break
        if not tested:
            record["tests"].append({"name": "alg_confusion", "result": "not_testable", "detail": "No same-origin JWKS found"})

    # 4. kid header injection
    if "kid" in header:
        v = await attempt("kid_traversal", encode({**header, "alg": "HS256", "kid": "../../../../../../../../dev/null"}, claims, key=b""),
                          "kid pointed at /dev/null and signed with an empty HMAC key")
        if v == Verdict.ACCEPTED:
            report("A07-JWT-KID-INJECTION", "JWT 'kid' header lets the client choose the verification key",
                   "The server accepted a token whose kid header pointed at /dev/null, signed with an empty key.",
                   "Look kid up in a fixed key set (never a file path or database query built from it).", "CWE-22",
                   {"header": {"alg": "HS256", "kid": "../../../../dev/null"}})

    # 5. claim validation: needs a key that signs the session (the offline weak-secret check recovered it)
    now = int(time.time())
    if "exp" in claims and isinstance(claims.get("exp"), (int, float)) and claims["exp"] < now:
        record["tests"].append({"name": "expired_session", "result": Verdict.ACCEPTED,
                                "detail": "The supplied session token is already expired and the server still accepted it"})
        ctx.add(check_id="A07-JWT-EXPIRED-ACCEPTED", owasp=OW, url=url, status=CONFIRMED, confidence="certain", vector=V["session_cookie"],
                dedupe="site", title="Expired JWT accepted",
                description=f"The supplied session token expired {(now - int(claims['exp'])) // 60} minutes ago, yet {url} still "
                            f"returned the authenticated response (HTTP {auth.status}).",
                impact="Stolen or leaked tokens remain usable indefinitely.", remediation="Validate exp (and nbf) on every request; "
                "keep clock-skew leeway under a minute.", cwe="CWE-613", references=REF,
                evidence={"url": url, "expired_seconds_ago": now - int(claims["exp"])})
    if weak_secret and alg in DIGEST:
        key = weak_secret.encode()
        checks = [("expired", {**claims, "exp": now - 3600, "iat": now - 7200}, "exp one hour in the past",
                   "A07-JWT-EXP-NOT-VALIDATED", "Server does not validate JWT expiry", "CWE-613")]
        if "iss" in claims:
            checks.append(("issuer", {**claims, "iss": "https://cataphract-untrusted-issuer.invalid"}, "iss changed to an untrusted issuer",
                           "A07-JWT-ISS-NOT-VALIDATED", "Server does not validate the JWT issuer", "CWE-345"))
        if "aud" in claims:
            checks.append(("audience", {**claims, "aud": "cataphract-other-audience"}, "aud changed to another audience",
                           "A07-JWT-AUD-NOT-VALIDATED", "Server does not validate the JWT audience", "CWE-345"))
        for name, cl, detail, cid, title, cwe in checks:
            v = await attempt(name, encode(header, cl, key=key, alg=alg), detail + " (re-signed with the recovered secret)")
            if v == Verdict.ACCEPTED:
                report(cid, title, f"With the signing secret recovered offline, a token with {detail} was accepted.",
                       "Validate exp, nbf, iss and aud on every request (pass issuer= and audience= to the verify call).",
                       cwe, {"claims_changed": [name]}, severity_vec="session_cookie")
    elif "exp" in claims:
        record["tests"].append({"name": "claim_validation", "result": "not_testable",
                                "detail": "Testing exp/iss/aud enforcement needs a token signed with the server's key"})

    results = [t["result"] for t in record["tests"]]
    record["state"] = ("bypassed" if Verdict.ACCEPTED in results else
                       "tested" if Verdict.REJECTED in results else "not_testable")
    if record["state"] == "tested":
        ctx.add(check_id="A07-JWT-VALIDATION-OK", owasp=OW, url=url, status=INFORMATIONAL, severity="info", confidence="firm",
                dedupe="site", title="JWT verification held under tampering",
                description="The server rejected every tampered variant of the session token: "
                            + ", ".join(f"{t['name']} ({t['result']})" for t in record["tests"]) + ".",
                references=REF, evidence={"url": url, "tests": record["tests"]})
    return record


async def _public_keys(ctx) -> List[bytes]:
    pems: List[bytes] = []
    for path in JWKS_PATHS:
        r = await ctx.get(ctx.url(path), max_body=200_000)
        if not r or r.status != 200:
            continue
        try:
            doc = json.loads(r.text)
        except ValueError:
            continue
        if "jwks_uri" in doc:
            ju = urljoin(ctx.target_url, str(doc["jwks_uri"]))
            if urlsplit(ju).hostname != ctx.host:
                continue
            r2 = await ctx.get(ju, max_body=200_000)
            try:
                doc = json.loads(r2.text) if r2 and r2.status == 200 else {}
            except ValueError:
                doc = {}
        for k in doc.get("keys", []) if isinstance(doc, dict) else []:
            if k.get("kty") == "RSA":
                pem = rsa_jwk_to_pem(k)
                if pem and pem not in pems:
                    pems.append(pem)
        if pems:
            break
    return pems
