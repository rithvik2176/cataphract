"""Security control effectiveness: what a scan learned about each defence, beyond "a finding exists".

Every control gets exactly one state:

  absent        the control was looked for and not there (e.g. no rate limit within the burst)
  weak          present but misconfigured (e.g. a CSP with 'unsafe-inline', cookies without SameSite)
  present       observed, but its effectiveness was not attacked in this scan (e.g. Basic profile)
  correct       its configuration was inspected and is correct; nothing attacked it
  tested        an attack against it was attempted and the control held
  bypassed      an attack got through it, with evidence (a confirmed finding)
  not_testable  this scan could not assess it (no forms, no session supplied, no endpoint that depends on a token)

States come from two sources only: the findings of the scan (by check id) and the records the active checks write
into ctx.shared["controls"] while they test a control (JWT verification, rate limiting, CSRF enforcement, access
control bypass, input filtering). Nothing is marked tested or correct unless the module that would have found the
failure actually ran.
"""
from __future__ import annotations

from typing import Dict, List, Optional

STATES = ("bypassed", "absent", "weak", "present", "not_testable", "correct", "tested")
LABELS = {
    "transport": "Transport security (HTTPS, HSTS, TLS)",
    "security_headers": "Browser security headers (CSP, framing)",
    "session_cookies": "Session cookie protection",
    "authentication_tokens": "Session token verification (JWT)",
    "brute_force": "Login brute-force protection",
    "rate_limit": "Rate limiting",
    "csrf": "Cross-site request forgery protection",
    "cors": "Cross-origin resource sharing policy",
    "access_control": "Access control on protected paths",
    "output_encoding": "Output encoding (XSS)",
    "query_safety": "Query parameterisation (SQL/NoSQL injection)",
    "input_filter": "Input filtering / WAF",
    "error_handling": "Error handling",
    "mfa": "Multi-factor authentication",
}


def _fps(findings: List[Dict], ids) -> List[Dict]:
    ids = set(ids)
    return [f for f in findings if f.get("check_id") in ids and f.get("status") in ("confirmed", "potential")]


def build(findings: List[Dict], modules_ran: List[str], shared: Optional[Dict] = None, site: Optional[Dict] = None,
          active: bool = True, authenticated: bool = False) -> Dict:
    shared = shared or {}
    site = site or {}
    ran = set(modules_ran)
    out: List[Dict] = []

    def add(cid: str, state: str, detail: str, evidence: Optional[List[Dict]] = None, tests: Optional[List[Dict]] = None):
        out.append({"id": cid, "name": LABELS[cid], "state": state, "detail": detail,
                    "findings": [f.get("fingerprint") for f in (evidence or [])][:10], "tests": (tests or [])[:20]})

    def by_findings(cid, module, bypass_ids=(), absent_ids=(), weak_ids=(), ok_state="correct", ok_detail="", tests=None):
        if module not in ran:
            return add(cid, "not_testable", f"Module {module} did not run in this scan.")
        proven = [f for f in _fps(findings, bypass_ids) if f.get("status") == "confirmed"]
        if proven:  # a bypass needs a confirmed finding; potential ones only make the control look weak
            return add(cid, "bypassed", proven[0].get("title", ""), proven, tests)
        for ids, st in ((absent_ids, "absent"), (tuple(weak_ids) + tuple(bypass_ids), "weak")):
            hit = _fps(findings, ids)
            if hit:
                return add(cid, st, hit[0].get("title", "") + (" (indicator; needs confirmation)" if hit[0].get("status") == "potential" else ""), hit, tests)
        add(cid, ok_state, ok_detail, None, tests)

    by_findings("transport", "A04", absent_ids=("A04-NO-HTTPS",),
                weak_ids=("A04-NO-REDIRECT", "A02-HDR-HSTS", "A04-HSTS-SHORT", "A04-LEGACY-TLS", "A04-WEAK-CIPHER", "A04-CERT-INVALID",
                          "A04-CERT-EXPIRY", "A04-MIXED-ACTIVE"),
                ok_detail="HTTPS enforced with HSTS and a modern TLS configuration.")
    by_findings("security_headers", "A02", absent_ids=("A02-HDR-CSP",), weak_ids=("A02-CSP-WEAK", "A02-HDR-CLICKJACK"),
                ok_detail="A Content-Security-Policy and framing protection are set.")
    by_findings("session_cookies", "A07", weak_ids=("A07-COOKIE-HTTPONLY", "A07-COOKIE-SAMESITE", "A04-COOKIE-SECURE",
                                                    "A07-SESSION-URL", "A07-SESSION-SHORT"),
                ok_detail="Session cookies observed carry HttpOnly, Secure and SameSite (or none were set).")

    # session token verification
    jwt = shared.get("jwt")
    jwt_bad = _fps(findings, ("A07-JWT-WEAK-SECRET", "A07-JWT-SIG-NOT-VERIFIED", "A07-JWT-SIG-STRIPPED", "A07-JWT-ALG-NONE-ACCEPTED",
                              "A07-JWT-ALG-CONFUSION", "A07-JWT-KID-INJECTION", "A07-JWT-EXP-NOT-VALIDATED", "A07-JWT-EXPIRED-ACCEPTED",
                              "A07-JWT-ISS-NOT-VALIDATED", "A07-JWT-AUD-NOT-VALIDATED", "API2-JWT-FORGERY"))
    if jwt_bad:
        add("authentication_tokens", "bypassed", jwt_bad[0]["title"], jwt_bad, (jwt or {}).get("tests"))
    elif jwt:
        add("authentication_tokens", jwt.get("state", "not_testable"),
            jwt.get("reason") or f"{len(jwt.get('tests', []))} tampered variants tested against {jwt.get('endpoint')}.", None, jwt.get("tests"))
    else:
        add("authentication_tokens", "not_testable", "Supply a JWT session (authenticated profile) to test signature, algorithm and expiry "
                                                    "enforcement." if not authenticated else "The supplied session is not a JWT.")

    by_findings("brute_force", "A07", bypass_ids=("A06-RATE-LIMIT-BYPASS",), absent_ids=("A07-NO-BRUTE",),
                weak_ids=("A07-BRUTE-PASSIVE",),
                ok_state="tested" if _fps_any(findings, "A07-BRUTE-OK") else ("not_testable" if _fps_any(findings, "A07-NO-LOGIN") else "present"),
                ok_detail="Invalid logins were throttled or locked out." if _fps_any(findings, "A07-BRUTE-OK") else
                "Login protection not attacked (enable form submission to send a few invalid logins).")

    rl = shared.get("rate_limit")
    if _fps(findings, ("A06-RATE-LIMIT-BYPASS",)):
        hit = _fps(findings, ("A06-RATE-LIMIT-BYPASS",))
        add("rate_limit", "bypassed", hit[0]["title"], hit, (rl or {}).get("tests"))
    elif rl:
        detail = {"absent": f"A burst of {rl.get('burst', 15)} requests was never limited.",
                  "present": "Limiting observed; bypass techniques were not attempted (Basic profile).",
                  "tested": "Limiting observed and it held against spoofed client-IP headers and path variants."}.get(rl.get("state"), "")
        add("rate_limit", rl.get("state", "present"), detail, _fps(findings, ("A06-NO-RATE-LIMIT",)), rl.get("tests"))
    else:
        add("rate_limit", "not_testable", "Module A06 did not run.")

    csrf = shared.get("csrf")
    if _fps(findings, ("A01-CSRF-TOKEN-NOT-VALIDATED",)):
        hit = _fps(findings, ("A01-CSRF-TOKEN-NOT-VALIDATED",))
        add("csrf", "bypassed", hit[0]["title"], hit, (csrf or {}).get("tests"))
    elif _fps(findings, ("A01-CSRF", "A01-GQL-CSRF")):
        hit = _fps(findings, ("A01-CSRF", "A01-GQL-CSRF"))
        add("csrf", "absent", hit[0]["title"], hit)
    elif csrf and csrf.get("state") == "tested":
        add("csrf", "tested", "Forms rejected submissions with a missing or forged token.", None, csrf.get("tests"))
    elif "A01" not in ran:
        add("csrf", "not_testable", "Module A01 did not run.")
    elif not any(f.get("method") == "POST" for f in site.get("forms") or []):
        add("csrf", "not_testable", "No POST forms were discovered.")
    else:
        add("csrf", "present", "Forms carry anti-CSRF tokens; enforcement is tested when form submission is enabled.")

    by_findings("cors", "A01", bypass_ids=("A01-CORS-REFLECT", "API8-CORS"), weak_ids=("A01-CORS-WILDCARD",), ok_state="tested",
                ok_detail="Arbitrary, null, prefix- and suffix-matched origins were not trusted.")

    ac = shared.get("access_control") or {}
    indicator_ids = ("A01-IDOR", "A01-ADMIN-EXPOSED", "A01-API-UNAUTH", "API2-NO-AUTH", "API1-BOLA-WRITE", "API5-BFLA-WRITE")
    # Attack simulation proves these by live probing; it also upgrades an indicator above to confirmed in place.
    hit = (_fps(findings, ("A01-AUTHZ-BYPASS", "API1-BOLA", "API5-BFLA", "A01-GQL-UNAUTH-DATA",
                           "SIM-UNAUTH-ACCESS", "SIM-IDOR-CONFIRMED", "SIM-PRIV-ESC-VERTICAL"))
           + [f for f in _fps(findings, indicator_ids) if f.get("status") == "confirmed"])
    if hit:
        add("access_control", "bypassed", hit[0]["title"], hit, ac.get("tests"))
    elif _fps(findings, indicator_ids):
        hit = _fps(findings, indicator_ids)
        add("access_control", "weak", hit[0]["title"] + " (indicator; needs confirmation)", hit, ac.get("tests"))
    elif ac:
        add("access_control", ac.get("state", "present"),
            f"{len(ac.get('paths', []))} protected path(s) held against header, path-normalisation and spoofed-client tricks."
            if ac.get("state") == "tested" else "No path answered 401/403, so bypass techniques had nothing to test.", None, ac.get("tests"))
    else:
        add("access_control", "not_testable" if not active else "present", "Bypass tests run on the Advanced and Authenticated profiles.")

    by_findings("output_encoding", "A05", bypass_ids=("A05-XSS-REFLECTED", "A05-XSS-STORED", "A05-XSS-ATTR", "A05-XSS-FILTER-BYPASS",
                                                      "A05-DOM-XSS"),
                weak_ids=("A05-XSS-SCRIPT",), ok_state="tested" if not _fps_any(findings, "A05-NO-INPUTS") else "not_testable",
                ok_detail="Injected markers were encoded in every tested input." if not _fps_any(findings, "A05-NO-INPUTS") else
                "No inputs were discovered to test.")
    by_findings("query_safety", "A05", bypass_ids=("A05-SQLI-ERROR", "A05-SQLI-TIME", "A05-NOSQLI-ERROR", "API-SQLI-ERROR", "A05-CMDI", "A05-SSTI"),
                weak_ids=("A05-SQLI-BOOLEAN", "A05-NOSQLI-OPERATOR"),
                ok_state="tested" if not _fps_any(findings, "A05-NO-INPUTS") else "not_testable",
                ok_detail="Error-, boolean- and time-based payloads produced no injection signal." if not _fps_any(findings, "A05-NO-INPUTS")
                else "No inputs were discovered to test.")
    inf = shared.get("input_filter")
    if inf:
        hit = _fps(findings, ("A05-XSS-FILTER-BYPASS",))
        add("input_filter", inf.get("state", "present"), "A filter blocked or stripped the plain payload; " +
            ("a variation got through." if hit else "every variation was blocked too (fix the encoding anyway; filters are not a defence)."),
            hit, inf.get("tests"))
    else:
        add("input_filter", "not_testable", "No input filter blocked a payload in this scan, so there was nothing to bypass.")
    by_findings("error_handling", "A10", weak_ids=("A10-STACK-TRACE", "A10-PATH-DISCLOSURE", "A10-UNHANDLED-500", "A09-DEBUG-MODE"),
                bypass_ids=("A09-DEBUG-ENDPOINT",), ok_detail="Malformed requests returned generic errors.")
    add("mfa", "not_testable", "MFA enforcement needs a test account and its second factor; Cataphract does not assess it externally.")

    order = {s: i for i, s in enumerate(STATES)}
    counts = {s: 0 for s in STATES}
    for c in out:
        counts[c["state"]] += 1
    out.sort(key=lambda c: order.get(c["state"], 9))
    return {"controls": out, "counts": counts}


def _fps_any(findings: List[Dict], cid: str) -> bool:
    return any(f.get("check_id") == cid for f in findings)
