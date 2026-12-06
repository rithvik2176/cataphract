"""CLI authentication: the OAuth 2.0 device authorization grant (RFC 8628), CLI devices and personal tokens.

Flow:
  1. The CLI calls POST /api/v1/auth/device and receives a device code (kept secret by the CLI) and a short user code.
  2. The user opens the console at /#/device, signed in as themselves (password, MFA or SSO, under the org's normal
     rules), checks that the code matches their terminal and approves a set of scopes for the org they are working in.
  3. The CLI polls POST /api/v1/auth/token with the device code and receives an access token (1 hour) and a refresh
     token (30 days). Every refresh issues a new pair; presenting a refresh token twice revokes the device, because only
     a copy could do that.

Tokens: "ctpa_<id>_<secret>" (access) and "ctpr_<id>_<secret>" (refresh). Only SHA-256 hashes are stored. A token acts
as the user who approved it, with the user's LIVE role and membership: removing the member, disabling the account or
lowering the role takes effect on the next request, and an org that enforces SSO rejects devices approved from a
password session (owner break-glass excepted, as for console sessions).

Scopes narrow what a device may do; they never widen the role:
  read       findings, projects, reports                 viewer
  scan       upload snapshots and start analyses         member
  remediate  investigations, fix jobs, verifications     member
  approve    approve fixes that need a human             admin (and the repository policy's approver role)
CLI tokens are accepted only on /api/v1 routes (main.guard), and those routes check scopes explicitly.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from typing import Dict, List, Optional, Tuple

from . import store
from .security import ROLES, Principal

SCHEMA = """
CREATE TABLE IF NOT EXISTS cli_device_codes (
  id TEXT PRIMARY KEY, device_code_hash TEXT NOT NULL, user_code TEXT NOT NULL, client TEXT NOT NULL, hostname TEXT,
  os TEXT, ip TEXT, status TEXT NOT NULL, org_id TEXT, user_id TEXT, scopes TEXT, device_id TEXT, approved_method TEXT,
  poll_interval INTEGER NOT NULL, last_poll {FLOAT}, created {FLOAT} NOT NULL, expires {FLOAT} NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_cli_device_codes_hash ON cli_device_codes(device_code_hash);
CREATE INDEX IF NOT EXISTS ix_cli_device_codes_user ON cli_device_codes(user_code, status);
CREATE TABLE IF NOT EXISTS cli_devices (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, user_id TEXT NOT NULL, name TEXT NOT NULL, hostname TEXT, os TEXT,
  scopes TEXT NOT NULL, approved_method TEXT NOT NULL, approved_ip TEXT, created {FLOAT} NOT NULL, last_used {FLOAT},
  revoked {FLOAT}, revoked_reason TEXT);
CREATE INDEX IF NOT EXISTS ix_cli_devices_user ON cli_devices(user_id, org_id);
CREATE INDEX IF NOT EXISTS ix_cli_devices_org ON cli_devices(org_id);
CREATE TABLE IF NOT EXISTS cli_tokens (
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL, kind TEXT NOT NULL, secret_hash TEXT NOT NULL, created {FLOAT} NOT NULL,
  expires {FLOAT} NOT NULL, used {FLOAT});
CREATE INDEX IF NOT EXISTS ix_cli_tokens_device ON cli_tokens(device_id);
CREATE INDEX IF NOT EXISTS ix_cli_tokens_expires ON cli_tokens(expires)
"""

SCOPES: Dict[str, str] = {"read": "viewer", "scan": "member", "remediate": "member", "approve": "admin"}
DEVICE_CODE_TTL = 600
POLL_INTERVAL = 5
ACCESS_TTL = 3600
REFRESH_TTL = 30 * 86400
# No 0/O, 1/I/L, 5/S, 2/Z: codes are read off one screen and typed or compared on another.
USER_CODE_ALPHABET = "ABCDEFGHJKMNPQRTUVWXY346789"
TOKEN_RX = re.compile(r"^(ctpa|ctpr)_([a-f0-9]{16})_([A-Za-z0-9_-]{30,60})$")
USER_CODE_RX = re.compile(r"^[A-Z0-9]{4}-?[A-Z0-9]{4}$")


class DeviceFlowError(Exception):
    """An RFC 8628 / RFC 6749 error code: authorization_pending, slow_down, access_denied, expired_token,
    invalid_grant, invalid_request."""

    def __init__(self, code: str, description: str = "", status: int = 400):
        super().__init__(code)
        self.code, self.description, self.status = code, description, status


def _h(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _user_code() -> str:
    raw = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def normalize_user_code(code: str) -> Optional[str]:
    c = re.sub(r"[\s-]", "", (code or "").upper())
    return f"{c[:4]}-{c[4:]}" if len(c) == 8 and USER_CODE_RX.match(c) else None


def allowed_scopes(role: str) -> List[str]:
    return [s for s, minimum in SCOPES.items() if ROLES.index(role) >= ROLES.index(minimum)]


def _clean(s: str, n: int) -> str:
    return re.sub(r"[^\w .:/()@+-]", "", str(s or ""))[:n]


# ------------------------------------------------------------------ step 1: the CLI asks for a code
def start(client: str, version: str, hostname: str, os_name: str, ip: str) -> Dict:
    now = time.time()
    store.x("DELETE FROM cli_device_codes WHERE expires < ?", (now - 86400,))
    device_code = secrets.token_urlsafe(32)
    for _ in range(5):  # user codes are short; retry the rare collision with a live code
        user_code = _user_code()
        if not store.q("SELECT 1 AS x FROM cli_device_codes WHERE user_code=? AND expires>?", (user_code, now), one=True):
            break
    else:
        raise DeviceFlowError("temporarily_unavailable", "Try again", 503)
    store.x("""INSERT INTO cli_device_codes (id, device_code_hash, user_code, client, hostname, os, ip, status, poll_interval, created, expires)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (store.new_id("dvc"), _h(device_code), user_code, _clean(f"{client} {version}".strip(), 80), _clean(hostname, 120),
             _clean(os_name, 60), ip[:64], "pending", POLL_INTERVAL, now, now + DEVICE_CODE_TTL))
    return {"device_code": device_code, "user_code": user_code, "expires_in": DEVICE_CODE_TTL, "interval": POLL_INTERVAL}


# ------------------------------------------------------------------ step 2: the user approves in the console
def pending(user_code: str) -> Optional[Dict]:
    code = normalize_user_code(user_code)
    if not code:
        return None
    return store.q("SELECT * FROM cli_device_codes WHERE user_code=? AND status='pending' AND expires>?", (code, time.time()), one=True)


def describe(user_code: str, p: Principal) -> Optional[Dict]:
    r = pending(user_code)
    if not r:
        return None
    return {"user_code": r["user_code"], "client": r["client"], "hostname": r["hostname"], "os": r["os"], "ip": r["ip"],
            "requested": r["created"], "expires": r["expires"], "org": {"id": p.org_id, "name": p.org_name}, "role": p.role,
            "user": p.email,
            "available_scopes": allowed_scopes(p.role)}


def decide(user_code: str, p: Principal, approve: bool, scopes: List[str], ip: str) -> Dict:
    """Approve (or deny) a pending code for the principal's current org. Raises ValueError for a bad request,
    LookupError when the code is unknown or expired."""
    r = pending(user_code)
    if not r:
        raise LookupError("This code is unknown, already used or expired. Run `cataphract auth login` again.")
    if not approve:
        store.x("UPDATE cli_device_codes SET status='denied', user_id=?, org_id=? WHERE id=? AND status='pending'",
                (p.user_id, p.org_id, r["id"]))
        store.audit(p.org_id, p.user_id, "cli.device_denied", r["hostname"] or "", {"client": r["client"], "ip": r["ip"]}, ip)
        return {"status": "denied"}
    want = sorted(set(scopes or []))
    unknown = [s for s in want if s not in SCOPES]
    if unknown:
        raise ValueError(f"Unknown scope: {', '.join(unknown)}")
    over = [s for s in want if s not in allowed_scopes(p.role)]
    if over:
        raise ValueError(f"Your role ({p.role}) cannot grant: {', '.join(over)}")
    if "read" not in want:
        want = sorted(set(want) | {"read"})  # every device can at least read what it acts on
    now = time.time()
    did = store.new_id("dev")
    name = (r["hostname"] or "CLI device")[:80]
    # Claim the code first (single use even under concurrent approvals), then create the device.
    if not store.x("UPDATE cli_device_codes SET status='approved', user_id=?, org_id=?, scopes=?, device_id=?, approved_method=? "
                   "WHERE id=? AND status='pending'", (p.user_id, p.org_id, ",".join(want), did, p.auth_method, r["id"])):
        raise LookupError("This code was already used.")
    store.x("""INSERT INTO cli_devices (id, org_id, user_id, name, hostname, os, scopes, approved_method, approved_ip, created)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (did, p.org_id, p.user_id, name, r["hostname"], r["os"], ",".join(want), p.auth_method, ip[:64], now))
    store.audit(p.org_id, p.user_id, "cli.device_approved", name,
                {"device": did, "client": r["client"], "scopes": want, "requesting_ip": r["ip"]}, ip)
    return {"status": "approved", "device_id": did, "scopes": want}


# ------------------------------------------------------------------ step 3: the CLI exchanges the code for tokens
def _issue(device_id: str) -> Dict:
    now = time.time()
    out = {}
    for kind, prefix, ttl in (("access", "ctpa", ACCESS_TTL), ("refresh", "ctpr", REFRESH_TTL)):
        tid, secret = secrets.token_hex(8), secrets.token_urlsafe(32)
        store.x("INSERT INTO cli_tokens (id, device_id, kind, secret_hash, created, expires) VALUES (?,?,?,?,?,?)",
                (tid, device_id, kind, _h(secret), now, now + ttl))
        out[kind] = f"{prefix}_{tid}_{secret}"
    return {"access_token": out["access"], "refresh_token": out["refresh"], "token_type": "Bearer", "expires_in": ACCESS_TTL}


def exchange_device_code(device_code: str) -> Dict:
    r = store.q("SELECT * FROM cli_device_codes WHERE device_code_hash=?", (_h(device_code or ""),), one=True)
    if not r:
        raise DeviceFlowError("invalid_grant", "Unknown device code")
    now = time.time()
    if r["status"] == "pending":
        if r["expires"] < now:
            raise DeviceFlowError("expired_token", "The code expired before it was approved")
        if r["last_poll"] and now - r["last_poll"] < r["poll_interval"]:
            # RFC 8628 3.5: polling too fast; the client must add 5 seconds to its interval from now on.
            store.x("UPDATE cli_device_codes SET poll_interval=?, last_poll=? WHERE id=?", (r["poll_interval"] + 5, now, r["id"]))
            raise DeviceFlowError("slow_down", f"Poll every {r['poll_interval'] + 5} seconds")
        store.x("UPDATE cli_device_codes SET last_poll=? WHERE id=?", (now, r["id"]))
        raise DeviceFlowError("authorization_pending", "Waiting for approval in the browser")
    if r["status"] == "denied":
        raise DeviceFlowError("access_denied", "The request was denied")
    if r["status"] != "approved":
        raise DeviceFlowError("invalid_grant", "This code was already exchanged")
    # Single exchange: whoever flips approved -> exchanged gets the tokens.
    if not store.x("UPDATE cli_device_codes SET status='exchanged' WHERE id=? AND status='approved'", (r["id"],)):
        raise DeviceFlowError("invalid_grant", "This code was already exchanged")
    return {**_issue(r["device_id"]), **_identity(r["device_id"])}


def refresh(refresh_token: str, ip: str = "") -> Dict:
    m = TOKEN_RX.match(refresh_token or "")
    if not m or m.group(1) != "ctpr":
        raise DeviceFlowError("invalid_grant", "Malformed refresh token")
    t = store.q("SELECT * FROM cli_tokens WHERE id=? AND kind='refresh'", (m.group(2),), one=True)
    if not t or not hmac.compare_digest(t["secret_hash"], _h(m.group(3))):
        raise DeviceFlowError("invalid_grant", "Unknown refresh token")
    dev = store.q("SELECT * FROM cli_devices WHERE id=?", (t["device_id"],), one=True)
    if not dev or dev["revoked"]:
        raise DeviceFlowError("invalid_grant", "This device was signed out")
    now = time.time()
    if t["used"] or not store.x("UPDATE cli_tokens SET used=? WHERE id=? AND used IS NULL", (now, t["id"])):
        # A refresh token is valid once. Seeing it again means two holders: revoke the device for both.
        revoke_device(dev["id"], "refresh token reuse detected")
        store.audit(dev["org_id"], dev["user_id"], "cli.token_reuse_detected", dev["name"], {"device": dev["id"]}, ip)
        raise DeviceFlowError("invalid_grant", "Refresh token reuse detected; this device was signed out for safety")
    if t["expires"] < now:
        raise DeviceFlowError("invalid_grant", "Refresh token expired; run `cataphract auth login`")
    if not resolve_device(dev["id"]):
        raise DeviceFlowError("invalid_grant", "This device's user no longer has access to the organization")
    store.x("DELETE FROM cli_tokens WHERE device_id=? AND (expires<? OR used IS NOT NULL) AND id<>?", (dev["id"], now, t["id"]))
    return {**_issue(dev["id"]), **_identity(dev["id"])}


def _identity(device_id: str) -> Dict:
    p = resolve_device(device_id)
    return {"user": {"id": p.user_id, "email": p.email}, "org": {"id": p.org_id, "name": p.org_name}, "role": p.role,
            "scopes": sorted(p.scopes or []), "device_id": device_id} if p else {}


# ------------------------------------------------------------------ resolving a request's token
def resolve_device(device_id: str) -> Optional[Principal]:
    r = store.q("""SELECT d.id AS device_id, d.org_id, d.user_id, d.scopes, d.approved_method, d.revoked, d.last_used,
                          u.email, u.name, u.disabled, m.role, o.name AS org_name, o.settings
                   FROM cli_devices d JOIN users u ON u.id=d.user_id
                   JOIN memberships m ON m.user_id=d.user_id AND m.org_id=d.org_id
                   JOIN orgs o ON o.id=d.org_id WHERE d.id=?""", (device_id,), one=True)
    if not r or r["revoked"] or r["disabled"]:
        return None
    sso_cfg = (store.jload(r["settings"], {}) or {}).get("sso") or {}
    if sso_cfg.get("enabled") and sso_cfg.get("enforce") and r["approved_method"] != f"sso:{r['org_id']}" and r["role"] != "owner":
        return None  # same rule as console sessions (security.principal_from_request)
    live = set(allowed_scopes(r["role"]))
    scopes = frozenset(s for s in (r["scopes"] or "").split(",") if s in live)
    if not r["last_used"] or time.time() - r["last_used"] > 60:
        store.x("UPDATE cli_devices SET last_used=? WHERE id=?", (time.time(), device_id))
    return Principal(r["user_id"], r["email"], r["name"] or "", r["org_id"], r["org_name"], r["role"], "", "cli",
                     scopes=scopes, device_id=device_id)


def principal_for(header: str) -> Tuple[bool, Optional[Principal]]:
    """(is_cli_token, principal). is_cli_token is True whenever the header carries a ctpa_/ctpr_ token, valid or not,
    so the guard answers 401 instead of falling through to another scheme."""
    raw = (header or "").removeprefix("Bearer ").strip()
    m = TOKEN_RX.match(raw)
    if not m:
        return (raw.startswith(("ctpa_", "ctpr_")), None)
    if m.group(1) != "ctpa":
        return (True, None)  # refresh tokens are only accepted by the token endpoint
    t = store.q("SELECT device_id, secret_hash, expires FROM cli_tokens WHERE id=? AND kind='access'", (m.group(2),), one=True)
    if not t or t["expires"] < time.time() or not hmac.compare_digest(t["secret_hash"], _h(m.group(3))):
        return (True, None)
    return (True, resolve_device(t["device_id"]))


# ------------------------------------------------------------------ revocation and listing
def revoke_device(device_id: str, reason: str) -> bool:
    n = store.x("UPDATE cli_devices SET revoked=?, revoked_reason=? WHERE id=? AND revoked IS NULL", (time.time(), reason[:120], device_id))
    store.x("DELETE FROM cli_tokens WHERE device_id=?", (device_id,))
    return bool(n)


def revoke_user(user_id: str, reason: str, org_id: Optional[str] = None) -> int:
    rows = store.q("SELECT id FROM cli_devices WHERE user_id=? AND revoked IS NULL" + (" AND org_id=?" if org_id else ""),
                   (user_id, org_id) if org_id else (user_id,))
    return sum(1 for r in rows if revoke_device(r["id"], reason))


def list_devices(org_id: str, user_id: Optional[str] = None) -> List[Dict]:
    sql = """SELECT d.id, d.user_id, u.email, d.name, d.hostname, d.os, d.scopes, d.approved_method, d.created, d.last_used,
                    d.revoked, d.revoked_reason
             FROM cli_devices d JOIN users u ON u.id=d.user_id WHERE d.org_id=?"""
    args: Tuple = (org_id,)
    if user_id:
        sql += " AND d.user_id=?"
        args += (user_id,)
    rows = store.q(sql + " ORDER BY d.created DESC LIMIT 500", args)
    for r in rows:
        r["scopes"] = [s for s in (r["scopes"] or "").split(",") if s]
    return rows
