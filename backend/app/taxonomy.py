"""Vulnerability classes: Cataphract's own, framework-neutral way of organizing findings.

Every check already carries a CWE (the industry's weakness dictionary). Findings are grouped by what the weakness *is*
(injection, access control, SSRF, cryptography...) rather than by which list happens to mention it. OWASP Top 10,
OWASP API Top 10, OWASP LLM Top 10 and the compliance frameworks stay available as *mappings* on every finding; none
of them limits what is tested.

Classification order: the finding's CWE, then its check ID prefix (cloud and tool findings), then the engine module.
Each CWE belongs to exactly one class, so a finding is never counted twice.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

# (id, name, what it covers, CWEs)
CLASSES: List[Dict] = [
    {"id": "injection", "name": "Injection",
     "desc": "Untrusted input interpreted as code or query: SQL, NoSQL, OS command, template, XML entity (XXE), LDAP, "
             "header/CRLF and expression injection.",
     "cwes": [74, 77, 78, 88, 89, 90, 91, 93, 94, 95, 113, 611, 643, 652, 776, 917, 943, 1336]},
    {"id": "xss", "name": "Cross-site scripting and client-side",
     "desc": "Script execution in users' browsers and client-side weaknesses: reflected, stored and DOM XSS, output "
             "encoding, clickjacking, tokens in web storage, untrusted third-party scripts.",
     "cwes": [79, 80, 83, 87, 116, 1021, 922, 829, 830, 1395]},
    {"id": "access", "name": "Access control and authorization",
     "desc": "Users reaching data or functions they shouldn't: IDOR/BOLA, missing function-level checks, path traversal, "
             "forced browsing, open redirects, CSRF, mass assignment and privilege issues.",
     "cwes": [22, 23, 35, 59, 213, 250, 269, 284, 285, 352, 425, 601, 639, 650, 732, 862, 863, 915, 1220]},
    {"id": "ssrf", "name": "Server-side request forgery",
     "desc": "The server fetching attacker-chosen URLs, including cloud metadata and internal services.",
     "cwes": [918]},
    {"id": "auth", "name": "Authentication and sessions",
     "desc": "Logging in and staying logged in: missing authentication, brute-force protection, credential transport, "
             "session cookies and lifetime, token signing (JWT), weak secrets.",
     "cwes": [287, 290, 294, 306, 307, 308, 330, 331, 345, 347, 384, 521, 522, 523, 598, 613, 614, 640, 1004, 1275, 1391]},
    {"id": "crypto", "name": "Cryptography and transport",
     "desc": "TLS, certificates, ciphers, HSTS, cleartext transport and data protection at rest.",
     "cwes": [295, 297, 298, 299, 311, 319, 324, 326, 327, 328, 757, 759, 916]},
    {"id": "secrets", "name": "Secrets and sensitive data",
     "desc": "Credentials, keys and personal data exposed in pages, scripts, files, responses or model output.",
     "cwes": [312, 359, 532, 540, 615, 798, 200, 201, 538]},
    {"id": "exposure", "name": "Misconfiguration and exposure",
     "desc": "Insecure defaults and things that shouldn't be reachable: security headers, CORS, debug consoles, directory "
             "listings, exposed files and admin panels, verbose errors, public cloud resources.",
     "cwes": [16, 209, 215, 489, 548, 644, 693, 756, 942, 1188, 1059]},
    {"id": "components", "name": "Vulnerable and outdated components",
     "desc": "Known-vulnerable libraries and servers, end-of-life software, exposed dependency manifests, unpinned or "
             "unverified third-party code.",
     "cwes": [494, 937, 1035, 1104, 353, 1357]},
    {"id": "integrity", "name": "Deserialization and data integrity",
     "desc": "Untrusted serialized objects and unverified data or software updates.",
     "cwes": [502, 565, 642, 784]},
    {"id": "logic", "name": "Business logic and abuse",
     "desc": "Rules the application should enforce but doesn't: step skipping, value tampering, rate limits, "
             "anti-automation, resource consumption, unrestricted file upload.",
     "cwes": [434, 472, 602, 770, 799, 840, 841, 1284, 400]},
    {"id": "errors", "name": "Error handling and resilience",
     "desc": "Unhandled exceptions, malformed-input handling and fail-open behaviour.",
     "cwes": [20, 248, 754, 755]},
    {"id": "logging", "name": "Logging and detection",
     "desc": "Logs, monitoring and disclosure contacts that let you notice and respond to attacks.",
     "cwes": [223, 778, 1053]},
    {"id": "ai", "name": "AI and LLM application security",
     "desc": "Prompt injection (direct and indirect), system-prompt leakage, insecure output handling, excessive agency "
             "and unbounded consumption in LLM-backed features.",
     "cwes": [1427, 1426]},
    {"id": "identity", "name": "Cloud identity and access",
     "desc": "IAM in cloud accounts: root account hygiene, MFA, key age, administrator principals, wildcard policies, "
             "privilege-escalation paths and risky trust relationships.",
     "cwes": []},
    {"id": "network", "name": "Network and infrastructure exposure",
     "desc": "Internet-reachable admin, database and remote-access ports; instance metadata exposure; exposed services "
             "and subdomain takeover candidates found by attack-surface discovery.",
     "cwes": []},
    {"id": "domain", "name": "Email and domain security",
     "desc": "Whether your domain can be spoofed or hijacked: SPF, DMARC, DNSSEC and certificate-authority restrictions.",
     "cwes": []},
]
BY_ID = {c["id"]: c for c in CLASSES}
_CWE: Dict[int, str] = {}
for _c in CLASSES:
    for _n in _c["cwes"]:
        assert _n not in _CWE, f"CWE-{_n} is in two classes"
        _CWE[_n] = _c["id"]

# Check-ID prefixes for findings without a CWE (cloud checks, external tools), most specific first.
_PREFIX = [
    ("AWS-IAM-", "identity"), ("AWS-EC2-SG-", "network"), ("AWS-EC2-IMDS", "network"), ("AWS-S3-", "exposure"),
    ("AWS-RDS-PUBLIC", "exposure"), ("AWS-RDS-", "crypto"), ("AWS-EBS-", "crypto"), ("AWS-KMS-", "crypto"),
    ("AWS-CT-", "logging"), ("DOM-", "domain"), ("ASM-TAKEOVER", "network"), ("ASM-", "network"),
    ("LLM", "ai"), ("NUCLEI-", "exposure"), ("SCA-", "components"),
]
# Last resort: the engine module that produced it.
_MODULE = {"A01": "access", "A02": "exposure", "A03": "components", "A04": "crypto", "A05": "injection",
           "A06": "logic", "A07": "auth", "A08": "integrity", "A09": "logging", "A10": "errors",
           "API1": "access", "API2": "auth", "API3": "access", "API4": "logic", "API5": "access", "API6": "logic",
           "API7": "ssrf", "API8": "exposure", "API9": "exposure", "API10": "integrity"}
_CWE_RX = re.compile(r"CWE-(\d+)")


# Checks whose class is fixed regardless of the CWE they carry: a vulnerable dependency is a component problem even
# when its advisory's CWE is, say, XSS inside that library.
_FIXED = (("SCA-", "components"),)


def classify(f: Dict) -> str:
    cid0 = str(f.get("check_id") or "").upper()
    for p, cls in _FIXED:
        if cid0.startswith(p):
            return cls
    m = _CWE_RX.search(str(f.get("cwe") or ""))
    if m and int(m.group(1)) in _CWE:
        return _CWE[int(m.group(1))]
    cid = str(f.get("check_id") or "").upper()
    for p, cls in _PREFIX:
        if cid.startswith(p):
            return cls
    return _MODULE.get(str(f.get("owasp") or "").upper(), "exposure")


def name(cls_id: Optional[str]) -> str:
    return BY_ID.get(cls_id or "", {}).get("name", "Other")


def public() -> List[Dict]:
    return [{"id": c["id"], "name": c["name"], "desc": c["desc"], "cwes": [f"CWE-{n}" for n in c["cwes"]]} for c in CLASSES]
