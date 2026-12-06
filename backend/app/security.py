"""Authentication, sessions, CSRF, RBAC, login throttling and secret encryption."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from fastapi import HTTPException, Request

from . import config, store

SESSION_COOKIE = "cataphract_session"
CSRF_HEADER = "x-cataphract-csrf"
ROLES = ["viewer", "member", "admin", "owner"]
EMAIL_RX = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")


# --- passwords ---------------------------------------------------------------
def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${h.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc.hex(), h)
    except (ValueError, TypeError):
        return False


def password_problems(pw: str) -> Optional[str]:
    if len(pw) < 12:
        return "Password must be at least 12 characters."
    if len(pw) > 256:
        return "Password is too long."
    if len(set(pw)) < 5:
        return "Password is too repetitive."
    return None


# Dummy hash to equalise timing when the user does not exist (prevents enumeration).
_DUMMY = hash_password(secrets.token_hex(8))


# --- throttling --------------------------------------------------------------
RATE_SCHEMA = """
CREATE TABLE IF NOT EXISTS rate_counters (
  key TEXT NOT NULL, win INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (key, win))
"""


class Throttle:
    """Rate limiter. Single node: in-memory sliding window. Several nodes (CATAPHRACT_ROLE=api/worker): a fixed-window
    counter in the shared database, incremented atomically, so a limit is enforced across all web nodes rather than
    multiplied by their number (fixed windows can admit up to 2x the limit across a window boundary)."""
    _calls = 0

    def __init__(self, limit: int, window: float, name: str = ""):
        self.limit, self.window = limit, window
        self.name = name or f"t{id(self)}"
        self.hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str) -> bool:
        if config.ROLE in ("api", "worker"):
            return self._check_shared(key)
        return self._check_local(key)

    def _check_shared(self, key: str) -> bool:
        from . import db
        win = int(time.time() // self.window)
        k = f"{self.name}:{key}"[:200]
        d = db.database()
        d.execute("""INSERT INTO rate_counters (key, win, count) VALUES (?,?,1)
                     ON CONFLICT (key, win) DO UPDATE SET count = rate_counters.count + 1""", (k, win))
        n = d.query("SELECT count FROM rate_counters WHERE key=? AND win=?", (k, win))[0]["count"]
        Throttle._calls += 1
        if Throttle._calls % 500 == 0:  # housekeeping: forget closed windows
            d.execute("DELETE FROM rate_counters WHERE key LIKE ? AND win < ?", (f"{self.name}:%", win - 2))
        return n <= self.limit

    def _check_local(self, key: str) -> bool:
        now = time.time()
        dq = self.hits[key]
        while dq and dq[0] < now - self.window:
            dq.popleft()
        if len(dq) >= self.limit:
            return False
        dq.append(now)
        return True


login_throttle = Throttle(limit=8, window=900, name="login")
ip_throttle = Throttle(limit=40, window=900, name="ip")


# --- sessions ----------------------------------------------------------------
def _th(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(user_id: str, org_id: str, ip: str, ua: str, method: str = "password") -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    store.x("INSERT INTO sessions (token_hash, user_id, org_id, created, expires, ip, ua, method, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
            (_th(token), user_id, org_id, now, now + config.SESSION_HOURS * 3600, ip, ua[:200], method, now))
    store.x("DELETE FROM sessions WHERE expires < ?", (now,))
    return token


def destroy_session(token: str):
    store.x("DELETE FROM sessions WHERE token_hash=?", (_th(token),))


@dataclass
class Principal:
    user_id: str
    email: str
    name: str
    org_id: str
    org_name: str
    role: str
    token: str
    auth_method: str = "password"
    # CLI devices only: the scopes the device was granted, narrowed to the live role (None = every scope, i.e. a
    # console session), and the device, for the audit trail.
    scopes: Optional[frozenset] = None
    device_id: str = ""

    def has_scope(self, scope: str) -> bool:
        return self.scopes is None or scope in self.scopes

    def can(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


def client_ip(request: Request) -> str:
    """Proxy-aware client address (one implementation for throttles, trials, audit and rate limits)."""
    from .deploy import client_ip as _ip
    return _ip(request)


def principal_from_request(request: Request) -> Optional[Principal]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 200:
        return None
    row = store.q("""SELECT s.user_id, s.org_id, s.expires, s.method, s.created, s.last_seen, u.email, u.name, u.disabled, m.role, o.name AS org_name, o.settings
                     FROM sessions s JOIN users u ON u.id=s.user_id
                     JOIN memberships m ON m.user_id=s.user_id AND m.org_id=s.org_id
                     JOIN orgs o ON o.id=s.org_id WHERE s.token_hash=?""", (_th(token),), one=True)
    now = time.time()
    if not row or row["expires"] < now or row["disabled"]:
        return None
    if config.SESSION_IDLE_MINUTES > 0:
        seen = row["last_seen"] or row["created"]
        if now - seen > config.SESSION_IDLE_MINUTES * 60:
            store.x("DELETE FROM sessions WHERE token_hash=?", (_th(token),))
            return None
        if now - seen > 60:  # refresh at most once a minute, so requests do not each write
            store.x("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, _th(token)))
    sso_cfg = (store.jload(row["settings"], {}) or {}).get("sso") or {}
    if sso_cfg.get("enabled") and sso_cfg.get("enforce") and row["method"] != f"sso:{row['org_id']}" and row["role"] != "owner":
        return None  # org requires SSO: password sessions (except owner break-glass) are not accepted
    return Principal(row["user_id"], row["email"], row["name"] or "", row["org_id"], row["org_name"], row["role"], token, row["method"])


def require(request: Request, role: str = "viewer") -> Principal:
    p = getattr(request.state, "principal", None)
    if p is None:
        raise HTTPException(401, "Authentication required")
    if not p.can(role):
        raise HTTPException(403, f"Requires {role} role")
    return p


def csrf_ok(request: Request) -> bool:
    """State-changing requests must carry the custom header (unforgeable cross-site
    without CORS) and, when present, a same-origin Origin header."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    if request.headers.get(CSRF_HEADER) != "1":
        return False
    origin = request.headers.get("origin")
    if origin:
        host = request.headers.get("host", "")
        if origin.split("://", 1)[-1].rstrip("/") != host:
            return False
    return True


# --- secret encryption -------------------------------------------------------
_fernet: Optional[MultiFernet] = None
_primary: Optional[Fernet] = None
_primary_key: str = ""


def primary_key() -> str:
    """The current master key (url-safe base64). Kept here because Fernet objects do not expose their key."""
    primary_fernet()
    return _primary_key


def primary_fernet() -> Fernet:
    """The current master key: everything new is encrypted with it."""
    global _primary, _primary_key
    if _primary is None:
        key = config.MASTER_KEY
        if not key:
            kf = config.DATA_DIR / "master.key"
            if not kf.exists():
                config.DATA_DIR.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(kf), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(Fernet.generate_key())
            key = kf.read_bytes().strip().decode()
        _primary_key = key.decode() if isinstance(key, bytes) else key
        _primary = Fernet(_primary_key.encode())
    return _primary


def fernet() -> MultiFernet:
    """Encrypts with the current master key; decrypts with it or any CATAPHRACT_MASTER_KEY_PREVIOUS key, so a key can
    be rotated without downtime (see app/rotate_keys.py)."""
    global _fernet
    if _fernet is None:
        _fernet = MultiFernet([primary_fernet()] + [Fernet(k.encode()) for k in config.MASTER_KEYS_PREVIOUS])
    return _fernet


def reset_keys():
    """Forget cached keys (tests and the rotation command after changing settings)."""
    global _fernet, _primary, _primary_key
    _fernet = _primary = None
    _primary_key = ""


def put_secret(org_id: str, kind: str, value: str, meta: Optional[Dict] = None) -> str:
    cid = store.new_id("cred")
    import json
    store.x("INSERT INTO credentials (id, org_id, kind, ciphertext, meta, created) VALUES (?,?,?,?,?,?)",
            (cid, org_id, kind, fernet().encrypt(value.encode()), json.dumps(meta or {}), time.time()))
    return cid


def get_secret(org_id: str, cred_id: str) -> Optional[str]:
    r = store.q("SELECT ciphertext FROM credentials WHERE id=? AND org_id=?", (cred_id, org_id), one=True)
    if not r:
        return None
    try:
        return fernet().decrypt(r["ciphertext"]).decode()
    except InvalidToken:
        return None


def delete_secret(org_id: str, cred_id: str):
    store.x("DELETE FROM credentials WHERE id=? AND org_id=?", (cred_id, org_id))


def sign(value: str) -> str:
    """HMAC-sign short values (OAuth state) with a key derived from the master key."""
    # The first 16 bytes of a Fernet key are its signing half: the same derivation as before, so OAuth states issued
    # by an earlier release stay valid, without reaching into Fernet's private attributes (gone in newer cryptography).
    k = hashlib.sha256(b"cataphract-state" + base64.urlsafe_b64decode(primary_key())[:16]).digest()
    return hmac.new(k, value.encode(), hashlib.sha256).hexdigest()
