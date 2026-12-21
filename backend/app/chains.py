"""Attack-chain correlation: how individually modest findings combine into a serious attack.

Runs on a finished scan's findings and sends no requests. Each chain is a sequence of steps; every step is either
backed by a finding from this scan (with that finding's own status, confirmed or potential) or is an explicit
hypothesis that names what was not observed (usually a victim action or a fact Cataphract cannot see from outside).

Honesty rules:
  * a chain is "confirmed" only when every step is a confirmed finding; anything else is a "hypothesis";
  * a hypothesis chain is never rated critical (critical is capped to high until the chain is proven);
  * chains never claim exploitation. Where attack-path validation can prove a chain end to end, the chain says so
    (`validate_with: "attack_path"`), and the proof comes from that run, not from correlation.

Attack-path validation (pentest/engine.py) reuses these rules for its correlated paths, so there is one rule set.
"""
from __future__ import annotations

import hashlib
import re
from typing import Callable, Dict, List, Optional

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
OPEN = ("confirmed", "potential")
XSS = ("A05-XSS-REFLECTED", "A05-XSS-STORED", "A05-XSS-ATTR", "A05-XSS-FILTER-BYPASS", "A06-UPLOAD-STORED-XSS", "LLM05-XSS-VIA-OUTPUT")
JWT_BROKEN = ("A07-JWT-WEAK-SECRET", "A07-JWT-SIG-NOT-VERIFIED", "A07-JWT-SIG-STRIPPED", "A07-JWT-ALG-NONE-ACCEPTED",
              "A07-JWT-ALG-CONFUSION", "A07-JWT-KID-INJECTION", "API2-JWT-FORGERY")
SECRET_LEAK = ("A04-SECRET", "A01-PATH-TRAVERSAL", "A01-MGMT-EXPOSED", "A02-EXPOSED-FILE", "A09-LOG-EXPOSED")
RESET_RX = re.compile(r"forgot|reset|recover", re.I)
OAUTH_RX = re.compile(r"oauth|authorize|openid|redirect_uri|/sso|saml|callback", re.I)


class Index:
    def __init__(self, findings: List[Dict], site: Optional[Dict] = None, target_info: Optional[Dict] = None, cfg: Optional[Dict] = None):
        self.findings = [f for f in findings if f.get("status") in OPEN]
        self.all = findings
        self.site = site or {}
        self.target_info = target_info or {}
        self.cfg = cfg or {}
        self.by: Dict[str, List[Dict]] = {}
        for f in self.findings:
            self.by.setdefault(f.get("check_id", ""), []).append(f)

    def of(self, *ids: str) -> List[Dict]:
        out = []
        for i in ids:
            out += self.by.get(i, [])
        return sorted(out, key=lambda f: (f.get("status") != "confirmed", -SEV_RANK.get(f.get("severity"), 0)))

    def first(self, *ids: str) -> Optional[Dict]:
        o = self.of(*ids)
        return o[0] if o else None

    def ran(self, check_id: str) -> bool:
        return any(f.get("check_id") == check_id for f in self.all)

    def urls(self) -> List[str]:
        s = self.site
        out = [p.get("url", "") if isinstance(p, dict) else str(p) for p in (s.get("pages") or [])]
        out += [str(u) for u in (s.get("js_endpoints") or [])]
        out += [f.get("action", "") for f in (s.get("forms") or []) if isinstance(f, dict)]
        return out

    def forms(self) -> List[Dict]:
        return [f for f in (self.site.get("forms") or []) if isinstance(f, dict)]

    def authenticated(self) -> bool:
        return bool((self.cfg or {}).get("custom_headers") or (self.cfg or {}).get("login"))


def step(title: str, detail: str, finding: Optional[Dict] = None, role: str = "pivot") -> Dict:
    if finding is None:
        return {"title": title, "detail": detail, "status": "hypothesis", "role": role}
    return {"title": title, "detail": detail, "status": finding.get("status"), "role": role,
            "finding": finding.get("fingerprint"), "check_id": finding.get("check_id"), "severity": finding.get("severity"),
            "url": finding.get("url"), "parameter": finding.get("parameter")}


RULES: List[Callable[[Index], Optional[Dict]]] = []


def rule(fn):
    RULES.append(fn)
    return fn


def chain(cid: str, title: str, severity: str, steps: List[Dict], impact: str, fix_first: str, validate_with: Optional[str] = None) -> Dict:
    return {"rule": cid, "title": title, "severity": severity, "steps": steps, "impact": impact, "fix_first": fix_first,
            "validate_with": validate_with}


# ------------------------------------------------------------------ rules
@rule
def session_hijack(ix: Index):
    x = ix.first(*XSS)
    weak = ix.first("A07-COOKIE-HTTPONLY", "A07-TOKEN-IN-STORAGE")
    if not (x and weak):
        return None
    stored = x["check_id"] in ("A05-XSS-STORED", "A06-UPLOAD-STORED-XSS")
    where = "a cookie without HttpOnly" if weak["check_id"] == "A07-COOKIE-HTTPONLY" else "browser storage"
    return chain("session_hijack", "Session hijacking through XSS", "critical" if stored else "high", [
        step("Inject script", x.get("title", ""), x, "entry"),
        step("Session credential readable by script", f"The session is held in {where}", weak),
        step("Victim loads the page", "The victim opens a link the attacker crafted" if not stored
             else "Every user who views the stored content runs the script"),
        step("Send the session to the attacker", "document.cookie / localStorage read and exfiltrated", None, "impact")],
        "The attacker takes over the victim's authenticated session (including administrators who view stored content).",
        "Fix the XSS with output encoding; move session tokens to HttpOnly, Secure, SameSite cookies.", "attack_path")


@rule
def cors_theft(ix: Index):
    c = next((f for f in ix.of("A01-CORS-REFLECT", "API8-CORS") if "credential" in (f.get("title", "") + f.get("description", "")).lower()), None)
    if not c:
        return None
    return chain("cors_theft", "Cross-origin theft of authenticated data", "high", [
        step("Attacker origin trusted with credentials", c.get("title", ""), c, "entry"),
        step("Logged-in victim visits the attacker's page", "Requires a victim with an active session"),
        step("Read the victim's authenticated responses", "fetch(..., {credentials: 'include'}) from the attacker origin", None, "impact")],
        "Any website a logged-in user visits can read their data and anti-CSRF tokens from this origin.",
        "Validate Origin against an exact allow-list; never reflect Origin together with Access-Control-Allow-Credentials.")


@rule
def csrf_action(ix: Index):
    c = ix.first("A01-CSRF-TOKEN-NOT-VALIDATED", "A01-CSRF", "A01-GQL-CSRF")
    s = ix.first("A07-COOKIE-SAMESITE")
    if not (c and s):
        return None
    sev = "high" if c["check_id"] == "A01-CSRF-TOKEN-NOT-VALIDATED" and c["status"] == "confirmed" else "medium"
    return chain("csrf_action", "Cross-site request forgery of a state-changing action", sev, [
        step("State-changing request without effective CSRF defence", c.get("title", ""), c, "entry"),
        step("Session cookie sent on cross-site requests", s.get("title", ""), s),
        step("Victim visits an attacker page that auto-submits the form", "Requires a logged-in victim", None, "impact")],
        "An attacker performs the form's action (profile change, transfer, settings) as the victim.",
        "Enforce anti-CSRF tokens server-side and set SameSite=Lax or Strict on session cookies.")


@rule
def ui_redress(ix: Index):
    cj = ix.first("A02-HDR-CLICKJACK")
    forms = [f for f in ix.forms() if f.get("method") == "POST" and not f.get("has_password")]
    if not (cj and forms):
        return None
    return chain("clickjacking", "Clickjacking of a state-changing form", "medium", [
        step("Page can be framed by any site", cj.get("title", ""), cj, "entry"),
        step("Framed page contains an action form", f"POST form at {forms[0].get('action')}"),
        step("Victim is tricked into clicking through an invisible frame", "Requires victim interaction", None, "impact")],
        "Victims perform actions they did not intend while seeing a decoy page.",
        "Send Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: DENY for old browsers).")


@rule
def credential_attack(ix: Index):
    login = [f for f in ix.forms() if f.get("has_password")]
    rl = ix.first("A06-RATE-LIMIT-BYPASS", "A07-NO-BRUTE", "A06-NO-RATE-LIMIT", "A07-BRUTE-PASSIVE")
    if not (login and rl):
        return None
    bypass = rl["check_id"] == "A06-RATE-LIMIT-BYPASS"
    steps = [step("Unlimited login attempts", rl.get("title", ""), rl, "entry"),
             step("Password-only login", f"Login form at {login[0].get('action')}; MFA was not observed (needs a test account to verify)")]
    reset = [f for f in ix.forms() if RESET_RX.search(f.get("action", "") + " " + f.get("page_url", ""))]
    if reset:
        steps.append(step("Reset and one-time codes are guessable at this rate",
                          f"Password-reset flow at {reset[0].get('action')} is subject to the same missing limit"))
    steps.append(step("Credential stuffing with leaked password lists", "Not performed: Cataphract never guesses real passwords", None, "impact"))
    return chain("credential_attack", "Account takeover through automated credential attacks",
                 "high" if bypass and rl["status"] == "confirmed" else "medium", steps,
                 "Accounts with reused or weak passwords are taken over at scale.",
                 "Limit attempts per account and per real client IP, add MFA, and check passwords against breach corpora.")


@rule
def token_forgery(ix: Index):
    j = ix.first(*JWT_BROKEN)
    if not j:
        return None
    admin = ix.first("A01-ADMIN-EXPOSED", "A01-ADMIN-LOGIN", "A01-API-UNAUTH", "API5-BFLA", "API5-BFLA-WRITE")
    steps = [step("Mint session tokens the server accepts", j.get("title", ""), j, "entry"),
             step("Set privileged claims (role/admin/sub)", "The forged token's claims are attacker-chosen"),
             step("Act as any user or administrator", "Privileged endpoints trust the token's claims", admin, "impact")]
    return chain("token_forgery", "Privilege escalation by forging session tokens", "critical", steps,
                 "Full impersonation of any account, including administrators, without credentials.",
                 "Verify JWTs with a strong key and an explicit algorithm allow-list; rotate the signing key.", "attack_path")


@rule
def secret_to_session(ix: Index):
    leak = ix.first(*SECRET_LEAK)
    uses_jwt = any(f.get("check_id", "").startswith("A07-JWT") for f in ix.all) or ix.authenticated()
    if not leak or not uses_jwt or ix.first(*JWT_BROKEN):
        return None
    return chain("secret_to_session", "Leaked configuration may let attackers sign sessions", "critical", [
        step("Read server-side files or configuration", leak.get("title", ""), leak, "entry"),
        step("Recover the session signing key", "Configuration commonly holds SECRET_KEY / JWT_SECRET; not verified by correlation"),
        step("Forge an administrator session", "Attack-path validation proves this offline against the supplied session", None, "impact")],
        "From an anonymous file read to administrator access.",
        "Remove the file exposure first, then rotate every secret the exposed files contained.", "attack_path")


@rule
def ssrf_cloud(ix: Index):
    s = ix.first("A01-SSRF", "API7-SSRF")
    if not s:
        return None
    meta = "metadata" in (s.get("title", "") + s.get("description", "")).lower()
    return chain("ssrf_cloud", "SSRF to cloud credentials", "critical" if meta else "high", [
        step("Make the server send requests", s.get("title", ""), s, "entry"),
        step("Reach the cloud metadata service", "Confirmed by the scan's metadata probe" if meta
             else "Not observed: depends on where the server runs and whether IMDSv2 is enforced", s if meta else None),
        step("Obtain the instance role's temporary credentials", "Not performed without the Enterprise opt-in", None, "impact")],
        "Cloud API access with the server's own role: data stores, secrets and often lateral movement.",
        "Allow-list outbound destinations, block link-local addresses, and enforce IMDSv2 with hop limit 1.", "attack_path")


@rule
def source_disclosure(ix: Index):
    g = next((f for f in ix.of("A02-EXPOSED-FILE") if re.search(r"\.git|\.svn|\.hg|source|backup|\.zip|\.tar|\.bak", f.get("title", "") + f.get("url", ""), re.I)), None)
    if not g:
        return None
    return chain("source_disclosure", "Source code disclosure exposes secrets and hidden routes", "high", [
        step("Download repository or backup files", g.get("title", ""), g, "entry"),
        step("Recover source code and commit history", "Tools rebuild the tree from exposed .git objects"),
        step("Extract hard-coded credentials and unlinked admin routes", "Not performed", None, "impact")],
        "Attackers read the application's code and every secret ever committed to it.",
        "Block dot-directories and backups at the web server, then rotate secrets found in the repository.")


@rule
def reset_poisoning(ix: Index):
    h = ix.first("A05-HOST-HEADER")
    reset = [u for u in ix.urls() if RESET_RX.search(u)]
    if not (h and reset):
        return None
    return chain("reset_poisoning", "Password-reset poisoning through Host header injection", "high", [
        step("Server builds links from the Host header", h.get("title", ""), h, "entry"),
        step("Password reset e-mails contain those links", f"Reset flow found at {reset[0]}; link construction not observed"),
        step("Victim clicks the poisoned link; the reset token goes to the attacker's host", "Requires victim interaction", None, "impact")],
        "Account takeover of any user whose e-mail address the attacker knows.",
        "Build absolute URLs from a configured canonical host, never from the request's Host header.")


@rule
def oauth_redirect(ix: Index):
    r = ix.first("A01-OPEN-REDIRECT")
    if not r:
        return None
    oauth = [u for u in ix.urls() if OAUTH_RX.search(u)]
    if not oauth:
        return chain("open_redirect_phishing", "Trusted-domain phishing through an open redirect", "low", [
            step("Redirect to any site from a trusted link", r.get("title", ""), r, "entry"),
            step("Victim lands on an attacker's look-alike login page", "Requires victim interaction", None, "impact")],
            "Phishing links that pass a quick look and many URL filters.", "Redirect only to relative paths or an allow-list.")
    return chain("oauth_redirect", "OAuth token theft through an open redirect", "high", [
        step("Redirect to any site from a trusted link", r.get("title", ""), r, "entry"),
        step("Use the redirect as an allowed redirect_uri", f"OAuth/SSO endpoints found ({oauth[0]}); prefix-matched redirect_uri not verified"),
        step("Authorization code or token delivered to the attacker", "Requires a victim to start the sign-in", None, "impact")],
        "Account takeover through the identity provider's own flow.",
        "Fix the open redirect and register exact redirect_uri values with the identity provider.")


@rule
def mass_exfiltration(ix: Index):
    b = ix.first("SIM-IDOR-CONFIRMED", "API1-BOLA", "API1-BOLA-ENUM", "A01-IDOR")
    if not b:
        return None
    extra = ix.first("API3-EXCESSIVE-DATA", "API4-UNBOUNDED-PAGE", "API4-NO-RATE-LIMIT", "A06-NO-RATE-LIMIT")
    steps = [step("Read another user's object", b.get("title", ""), b, "entry"),
             step("Enumerate identifiers", "Sequential or predictable identifiers let the request be repeated for every record")]
    if extra:
        steps.append(step("Nothing slows the enumeration or trims the response", extra.get("title", ""), extra))
    steps.append(step("Download every user's records", "Not performed", None, "impact"))
    return chain("mass_exfiltration", "Mass data exfiltration through broken object-level authorization",
                 "critical" if b.get("status") == "confirmed" and extra else "high", steps,
                 "A single account (or none) can read the whole dataset.",
                 "Check object ownership on every request in the data-access layer; use non-guessable identifiers as defence in depth.")


@rule
def role_escalation(ix: Index):
    m = ix.first("API3-MASS-ASSIGNMENT")
    if not m:
        return None
    f = ix.first("API5-BFLA", "API5-BFLA-WRITE")
    steps = [step("Write fields the client should not control", m.get("title", ""), m, "entry"),
             step("Set a role or permission field on your own account", "Depends on whether role fields are bindable; not verified")]
    if f:
        steps.append(step("Call administrative functions", f.get("title", ""), f))
    steps.append(step("Administrator privileges", "Not performed", None, "impact"))
    return chain("role_escalation", "Privilege escalation through mass assignment", "critical" if f else "high", steps,
                 "A regular user grants themselves administrator rights.",
                 "Bind request bodies to explicit allow-listed DTOs; never to persistence models.")


@rule
def network_session_theft(ix: Index):
    t = ix.first("A04-NO-HTTPS", "A04-NO-REDIRECT", "A04-MIXED-ACTIVE", "A02-HDR-HSTS")
    c = ix.first("A04-COOKIE-SECURE")
    if not (t and c):
        return None
    return chain("network_session_theft", "Session theft by a network attacker", "medium", [
        step("Traffic can be downgraded or sent over HTTP", t.get("title", ""), t, "entry"),
        step("Session cookie sent without the Secure flag", c.get("title", ""), c),
        step("Attacker on the same network (public Wi-Fi) captures the cookie", "Requires a network position", None, "impact")],
        "Session takeover for users on untrusted networks.", "Serve only HTTPS with HSTS and set Secure on every cookie.")


@rule
def debug_rce(ix: Index):
    d = next((f for f in ix.of("A09-DEBUG-ENDPOINT", "A09-DEBUG-MODE") if re.search(r"werkzeug|console|debugger|pin", f.get("title", "") + f.get("description", ""), re.I)), None)
    if not d:
        return None
    return chain("debug_rce", "Remote code execution through an exposed debugger", "critical", [
        step("Interactive debugger reachable", d.get("title", ""), d, "entry"),
        step("Debugger PIN derivable or absent", "Werkzeug PINs derive from machine values that file-read bugs expose; not verified"),
        step("Run Python on the server", "Not performed", None, "impact")],
        "Full server compromise.", "Disable debug mode in production; never expose the debugger.")


@rule
def graphql_recon(ix: Index):
    i = ix.first("A01-GQL-INTROSPECTION")
    u = ix.first("A01-GQL-UNAUTH-DATA")
    if not (i and u):
        return None
    return chain("graphql_recon", "Schema discovery to unauthenticated data access in GraphQL", "high", [
        step("Download the full schema", i.get("title", ""), i, "entry"),
        step("Query fields that return data without a session", u.get("title", ""), u, "impact")],
        "Attackers find and pull every unprotected type in minutes.",
        "Add field-level authorization; disable introspection in production as defence in depth.")


@rule
def agent_hijack(ix: Index):
    pi = ix.first("LLM01-PROMPT-INJECTION", "LLM01-INDIRECT-INJECTION", "LLM01-INDIRECT-INGESTION", "LLM01-INDIRECT")
    if not pi:
        return None
    tools = ix.first("LLM06-HIGH-IMPACT-TOOLS")
    exfil = ix.first("LLM02-MARKDOWN-EXFIL", "LLM05-MARKDOWN-EXFIL")
    secret = ix.first("LLM02-SECRET-DISCLOSURE", "LLM02-INTERNAL-DATA", "LLM07-SYSTEM-PROMPT-LEAK")
    indirect = pi["check_id"] != "LLM01-PROMPT-INJECTION"
    if tools:
        return chain("agent_hijack", "Prompt injection drives the assistant's high-impact tools", "critical", [
            step("Override the assistant's instructions" + (" through content it ingests" if indirect else ""), pi.get("title", ""), pi, "entry"),
            step("Assistant holds tools with side effects", tools.get("title", ""), tools),
            step("Tools act with the assistant's permissions, not the user's", "Authorization boundary between agent and user not observed", None, "impact")],
            "Attackers make the assistant send, change or delete data on a user's behalf" + (" without the user typing anything." if indirect else "."),
            "Require user confirmation for side-effecting tools and authorize every tool call as the requesting user.")
    if exfil:
        return chain("zero_click_exfil", "Prompt injection exfiltrates conversation data through rendered links", "high", [
            step("Override the assistant's instructions", pi.get("title", ""), pi, "entry"),
            step("Responses render attacker-controlled image/link URLs", exfil.get("title", ""), exfil),
            step("Conversation data leaves in the URL when the client renders it", "No click needed when images auto-load", None, "impact")],
            "Silent leakage of chat history and retrieved documents.", "Do not render untrusted URLs from model output; allow-list image hosts.")
    if secret:
        return chain("prompt_data_leak", "Prompt injection discloses protected data", "high", [
            step("Override the assistant's instructions", pi.get("title", ""), pi, "entry"),
            step("Assistant reveals data it holds", secret.get("title", ""), secret, "impact")],
            "System prompts, secrets or other users' data leave through ordinary chat.",
            "Keep secrets out of prompts and context; filter retrieval by the requesting user's permissions.")
    return None


@rule
def stored_xss_admin(ix: Index):
    x = ix.first("A05-XSS-STORED", "A06-UPLOAD-STORED-XSS")
    adm = ix.first("A01-ADMIN-LOGIN", "A01-ADMIN-EXPOSED")
    if not (x and adm) or ix.first("A07-COOKIE-HTTPONLY", "A07-TOKEN-IN-STORAGE"):
        return None
    return chain("stored_xss_admin", "Stored XSS reaching administrators", "high", [
        step("Store script in user-supplied content", x.get("title", ""), x, "entry"),
        step("Administrators review that content", f"Admin interface present ({adm.get('url')}); whether it renders the content is not observed"),
        step("Script performs admin actions in the administrator's browser", "Not performed", None, "impact")],
        "Privilege escalation from any user to administrator through the admin's own browser.",
        "Encode output everywhere the content is shown, including back-office views; add a strict CSP to admin pages.")


@rule
def confirmed_access_control(ix: Index):
    """Attack simulation proved broken access control with live, cross-identity requests."""
    unauth = ix.first("SIM-UNAUTH-ACCESS")
    vesc = ix.first("SIM-PRIV-ESC-VERTICAL")
    idor = ix.first("SIM-IDOR-CONFIRMED")
    entry = unauth or vesc or idor
    if not entry:
        return None
    steps = [step("Reach a resource authorization should protect", entry.get("title", ""), entry, "entry")]
    if vesc:
        steps.append(step("Act with privileges above the account's role", vesc.get("title", ""), vesc))
    if idor:
        steps.append(step("Read other users' objects by changing an identifier", idor.get("title", ""), idor))
    steps.append(step("Access data or functions as another user or an administrator",
                      "Proven by the simulation's recorded requests", None, "impact"))
    return chain("confirmed_access_control", "Broken access control confirmed by attack simulation",
                 "critical" if (vesc or idor) else "high", steps,
                 "Authorization is not enforced server-side; identities reach data and functions that are not theirs.",
                 "Enforce authentication and per-object, per-role authorization checks on every request in the "
                 "data-access layer, server-side.")


# ------------------------------------------------------------------ engine
def correlate(findings: List[Dict], site: Optional[Dict] = None, target_info: Optional[Dict] = None, cfg: Optional[Dict] = None) -> List[Dict]:
    ix = Index(findings, site, target_info, cfg)
    out: List[Dict] = []
    for fn in RULES:
        try:
            c = fn(ix)
        except Exception:  # a broken rule never breaks a scan
            c = None
        if not c:
            continue
        observed = [s for s in c["steps"] if s["status"] != "hypothesis"]
        hypo = [s for s in c["steps"] if s["status"] == "hypothesis"]
        confirmed = observed and all(s["status"] == "confirmed" for s in observed) and not hypo
        c["status"] = "confirmed" if confirmed else "hypothesis"
        if not confirmed and c["severity"] == "critical":
            c["severity"] = "high" if hypo or any(s["status"] == "potential" for s in observed) else c["severity"]
        top = max((SEV_RANK.get(s.get("severity"), 0) for s in observed), default=0)
        c["escalates"] = SEV_RANK.get(c["severity"], 0) > top
        c["findings"] = [s["finding"] for s in observed if s.get("finding")]
        c["evidence_steps"], c["hypothesis_steps"] = len(observed), len(hypo)
        basis = sorted(str(s.get("finding") or f"{s.get('check_id')}|{s.get('url')}") for s in observed)
        c["id"] = "ch-" + hashlib.sha1((c["rule"] + "|" + "|".join(basis)).encode()).hexdigest()[:10]
        out.append(c)
    out.sort(key=lambda c: (c["status"] != "confirmed", -SEV_RANK.get(c["severity"], 0)))
    return out


def apply_to_findings(findings: List[Dict], chains: List[Dict]) -> None:
    """Annotate member findings (finding['chains'] = chain ids) so prioritization and the UI can use membership."""
    by_fp: Dict[str, List[str]] = {}
    for c in chains:
        for fp in c["findings"]:
            by_fp.setdefault(fp, []).append(c["id"])
    for f in findings:
        if f.get("fingerprint") in by_fp:
            f["chains"] = by_fp[f["fingerprint"]]
