"""OpenID Connect single sign-on (per organization).

Security properties
* Authorization-code flow with PKCE (S256), a single-use nonce and a state value bound to
  the initiating browser via a short-lived HttpOnly cookie (prevents login CSRF / code injection).
* ID tokens are verified against the IdP's JWKS with an explicit algorithm allow-list
  (never "none"/HS*), plus iss, aud, exp/iat (60 s leeway), nonce and email_verified.
* Users may only sign in through an org's IdP for e-mail domains that org has *verified*
  (Attack-surface domain verification), so one tenant cannot claim another tenant's users.
* JIT provisioning never grants more than the configured default role (viewer/member).
* All IdP URLs go through the SSRF policy; production requires https issuers.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
from typing import Dict, Optional, Tuple
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from . import config, security, store
from .models import ScanConfig
from .net import SafeClient, TargetError

ALLOWED_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"]
BINDING_COOKIE = "cataphract_sso"
_pending: Dict[str, Dict] = {}
_jwks_cache: Dict[str, Tuple[float, Dict]] = {}


class SsoError(Exception):
    pass


def callback_url() -> str:
    return config.PUBLIC_URL.rstrip("/") + "/auth/sso/callback"


def get_config(org_id: str) -> Optional[Dict]:
    s = store.org_settings(org_id).get("sso")
    return s if s and s.get("enabled") else None


def org_for_email(email: str) -> Optional[str]:
    domain = email.rsplit("@", 1)[-1].lower()
    for o in store.q("SELECT id, settings FROM orgs"):
        s = (store.jload(o["settings"], {}) or {}).get("sso") or {}
        if s.get("enabled") and domain in [d.lower() for d in s.get("domains", [])]:
            return o["id"]
    return None


async def _http(method: str, url: str, data: Optional[Dict] = None) -> Dict:
    sp = urlsplit(url)
    if sp.scheme != "https" and not (config.ALLOW_PRIVATE and sp.scheme == "http"):
        raise SsoError("Identity provider URLs must use https")
    client = SafeClient(url, ScanConfig(max_requests=50, concurrency=1, delay_ms=0, timeout_s=10), asyncio.Event())
    try:
        kw = {}
        if data is not None:
            kw = {"content": urlencode(data), "headers": {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}}
        r = await client.request(method, url, follow_redirects=False, send_cookies=False, max_body=500_000, **kw)
    except (httpx.HTTPError, TargetError) as e:
        raise SsoError(f"Identity provider unreachable: {type(e).__name__}")
    finally:
        await client.close()
    try:
        body = json.loads(r.text)
    except ValueError:
        raise SsoError(f"Identity provider returned non-JSON (HTTP {r.status})")
    if r.status >= 400:
        raise SsoError(f"Identity provider error HTTP {r.status}: {str(body.get('error', ''))[:80] if isinstance(body, dict) else ''}")
    return body


async def discover(issuer: str) -> Dict:
    issuer = issuer.rstrip("/")
    doc = await _http("GET", issuer + "/.well-known/openid-configuration")
    if doc.get("issuer", "").rstrip("/") != issuer:
        raise SsoError("Discovery document issuer does not match the configured issuer")
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not doc.get(k):
            raise SsoError(f"Discovery document is missing {k}")
    return doc


async def start(org_id: str, login_hint: str = "") -> Tuple[str, str]:
    cfg = get_config(org_id)
    if not cfg:
        raise SsoError("SSO is not enabled for this organization")
    doc = await discover(cfg["issuer"])
    state, nonce, verifier, binding = (secrets.token_urlsafe(24) for _ in range(4))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    now = time.time()
    for k in [k for k, v in _pending.items() if v["exp"] < now]:
        _pending.pop(k, None)
    _pending[state] = {"org_id": org_id, "nonce": nonce, "verifier": verifier, "binding": hashlib.sha256(binding.encode()).hexdigest(),
                       "exp": now + 600}
    params = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": callback_url(), "scope": "openid email profile",
              "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
    if login_hint:
        params["login_hint"] = login_hint
    return doc["authorization_endpoint"] + ("&" if "?" in doc["authorization_endpoint"] else "?") + urlencode(params), binding


async def _jwks(uri: str, refresh: bool = False) -> Dict:
    hit = _jwks_cache.get(uri)
    if hit and not refresh and hit[0] > time.time():
        return hit[1]
    keys = await _http("GET", uri)
    _jwks_cache[uri] = (time.time() + 3600, keys)
    return keys


async def finish(code: str, state: str, binding: str) -> Tuple[str, Dict]:
    p = _pending.pop(state or "", None)  # single use
    if not p or p["exp"] < time.time():
        raise SsoError("Sign-in session expired or invalid. Start again.")
    if not binding or not secrets.compare_digest(p["binding"], hashlib.sha256(binding.encode()).hexdigest()):
        raise SsoError("Sign-in was not started from this browser.")
    cfg = get_config(p["org_id"])
    if not cfg:
        raise SsoError("SSO was disabled for this organization")
    secret = security.get_secret(p["org_id"], cfg["credential_id"]) or ""
    doc = await discover(cfg["issuer"])
    tok = await _http("POST", doc["token_endpoint"], {"grant_type": "authorization_code", "code": code, "redirect_uri": callback_url(),
                                                      "client_id": cfg["client_id"], "client_secret": secret, "code_verifier": p["verifier"]})
    idt = tok.get("id_token")
    if not idt:
        raise SsoError("Identity provider did not return an ID token")
    claims = await verify_id_token(idt, doc, cfg, p["nonce"])
    return p["org_id"], claims


async def verify_id_token(idt: str, doc: Dict, cfg: Dict, nonce: str) -> Dict:
    try:
        header = jwt.get_unverified_header(idt)
    except jwt.PyJWTError:
        raise SsoError("Malformed ID token")
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        raise SsoError(f"ID token algorithm {alg!r} is not allowed")
    key = None
    for attempt in (False, True):  # refresh JWKS once on unknown kid (key rotation)
        jwks = await _jwks(doc["jwks_uri"], refresh=attempt)
        cands = [k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")] or ([] if header.get("kid") else jwks.get("keys", [])[:1])
        if cands:
            key = jwt.PyJWK(cands[0]).key
            break
    if key is None:
        raise SsoError("Signing key not found in the identity provider's JWKS")
    try:
        claims = jwt.decode(idt, key, algorithms=[alg], audience=cfg["client_id"], issuer=cfg["issuer"].rstrip("/"), leeway=60,
                            options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.ExpiredSignatureError:
        raise SsoError("ID token expired")
    except jwt.InvalidAudienceError:
        raise SsoError("ID token audience mismatch")
    except jwt.InvalidIssuerError:
        raise SsoError("ID token issuer mismatch")
    except jwt.PyJWTError as e:
        raise SsoError(f"ID token rejected: {type(e).__name__}")
    if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise SsoError("ID token nonce mismatch (possible replay)")
    email = str(claims.get("email", "")).strip().lower()
    if not email or claims.get("email_verified") is not True:
        raise SsoError("Identity provider did not assert a verified e-mail address")
    if email.rsplit("@", 1)[-1] not in [d.lower() for d in cfg.get("domains", [])]:
        raise SsoError("This e-mail domain is not allowed to sign in to this organization")
    claims["email"] = email
    return claims


def provision(org_id: str, claims: Dict, ip: str) -> str:
    """Find or create the user and membership (JIT). Returns user id."""
    cfg = get_config(org_id) or {}
    email = claims["email"]
    u = store.q("SELECT id, disabled, created_by_org FROM users WHERE email=?", (email,), one=True)
    if u and u["disabled"]:
        raise SsoError("This account is disabled")
    if u and u["created_by_org"] and u["created_by_org"] != org_id:
        # Another organization's admin chose this account's password; linking it here would let them sign in to this org.
        store.audit(org_id, u["id"], "sso.blocked_managed_account", email, {"created_by_org": u["created_by_org"]}, ip)
        raise SsoError("This e-mail already has an account managed by another organization. Contact support to resolve it.")
    member = u and store.q("SELECT 1 AS x FROM memberships WHERE org_id=? AND user_id=?", (org_id, u["id"]), one=True)
    if not member:  # a new seat: same plan limit as adding a member by hand
        from . import entitlements
        seats = entitlements.entitlements(org_id)["seats"]
        used = store.q("SELECT COUNT(*) AS n FROM memberships WHERE org_id=?", (org_id,), one=True)["n"]
        if seats is not None and used + 1 > seats:
            store.audit(org_id, u["id"] if u else None, "sso.seat_limit", email, {"seats": seats}, ip)
            raise SsoError(f"Your organization has no free seats ({used}/{seats}). Ask an admin to free a seat or upgrade the plan.")
    if not u:
        uid = store.new_id("usr")
        # Unusable password hash: SSO-provisioned users cannot log in with a password.
        store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)",
                (uid, email, str(claims.get("name", ""))[:120], "sso$!" + secrets.token_hex(16), time.time()))
        store.audit(org_id, uid, "sso.user_provisioned", email, ip=ip)
    else:
        uid = u["id"]
    if not store.q("SELECT 1 AS x FROM memberships WHERE org_id=? AND user_id=?", (org_id, uid), one=True):
        role = cfg.get("default_role") if cfg.get("default_role") in ("viewer", "member") else "viewer"
        store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org_id, uid, role, time.time()))
        store.audit(org_id, uid, "sso.membership_provisioned", email, {"role": role}, ip)
    return uid


def enforced(org_id: str) -> bool:
    s = store.org_settings(org_id).get("sso") or {}
    return bool(s.get("enabled") and s.get("enforce"))
