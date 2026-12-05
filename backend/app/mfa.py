"""Time-based one-time passwords (RFC 6238, SHA-1, 6 digits, 30 s) for sign-in MFA, and password-reset tokens.

Secrets are stored encrypted with the server's master key. A code is accepted once: the last step used is stored, so a
code read over someone's shoulder cannot be replayed in the same 30-second window.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

from . import store

STEP = 30
DIGITS = 6
WINDOW = 1  # accept the previous and next step for clock skew

RESET_SCHEMA = """
CREATE TABLE IF NOT EXISTS password_resets (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created {FLOAT} NOT NULL, expires {FLOAT} NOT NULL,
  used INTEGER NOT NULL DEFAULT 0, issued_by TEXT);
"""
RESET_TTL = 3600


def init():
    from . import db
    d = db.database()
    d.add_column("users", "mfa_secret TEXT")      # Fernet ciphertext of the base32 secret; set only once confirmed
    d.add_column("users", "mfa_pending TEXT")     # secret being enrolled, before the first code confirms it
    d.add_column("users", "mfa_last_step INTEGER")
    d.script(RESET_SCHEMA)


# --- TOTP ----------------------------------------------------------------------
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** DIGITS)
    return str(n).zfill(DIGITS)


def matching_step(secret: str, code: str, now: Optional[float] = None) -> Optional[int]:
    """The time step `code` is valid for (within the skew window), or None."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != DIGITS:
        return None
    cur = int((time.time() if now is None else now) // STEP)
    for s in range(cur - WINDOW, cur + WINDOW + 1):
        if hmac.compare_digest(_code(secret, s), code):
            return s
    return None


def otpauth_uri(secret: str, email: str) -> str:
    return f"otpauth://totp/Cataphract:{quote(email)}?secret={secret}&issuer=Cataphract&digits={DIGITS}&period={STEP}"


def seal(secret: str) -> str:
    from .security import fernet
    return fernet().encrypt(secret.encode()).decode()


def unseal(blob: str) -> str:
    from .security import fernet
    return fernet().decrypt(blob.encode()).decode()


def verify_user_code(user_id: str, code: str) -> bool:
    """Check a code against the user's enabled secret and consume its time step."""
    u = store.q("SELECT mfa_secret, mfa_last_step FROM users WHERE id=?", (user_id,), one=True)
    if not u or not u["mfa_secret"]:
        return False
    step = matching_step(unseal(u["mfa_secret"]), code)
    if step is None or (u["mfa_last_step"] is not None and step <= u["mfa_last_step"]):
        return False
    last = u["mfa_last_step"]
    if last is None:
        return bool(store.x("UPDATE users SET mfa_last_step=? WHERE id=? AND mfa_last_step IS NULL", (step, user_id)))
    return bool(store.x("UPDATE users SET mfa_last_step=? WHERE id=? AND mfa_last_step=?", (step, user_id, last)))


def enabled(user_id: str) -> bool:
    u = store.q("SELECT mfa_secret FROM users WHERE id=?", (user_id,), one=True)
    return bool(u and u["mfa_secret"])


# --- password-reset tokens ------------------------------------------------------
def _th(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_reset(user_id: str, issued_by: str = "") -> str:
    """A single-use token valid for an hour. Issuing one revokes the user's earlier unused tokens."""
    token = secrets.token_urlsafe(32)
    now = time.time()
    store.x("DELETE FROM password_resets WHERE user_id=? OR expires < ?", (user_id, now))
    store.x("INSERT INTO password_resets (token_hash, user_id, created, expires, issued_by) VALUES (?,?,?,?,?)",
            (_th(token), user_id, now, now + RESET_TTL, issued_by or None))
    return token


def redeem_reset(token: str) -> Optional[str]:
    """The user id the token resets, consuming the token; None if unknown, used or expired."""
    if not token or len(token) > 200:
        return None
    row = store.q("SELECT user_id, expires, used FROM password_resets WHERE token_hash=?", (_th(token),), one=True)
    if not row or row["used"] or row["expires"] < time.time():
        return None
    # Conditional update: of two concurrent redemptions only one changes the row.
    if not store.x("UPDATE password_resets SET used=1 WHERE token_hash=? AND used=0", (_th(token),)):
        return None
    return row["user_id"]


# --- e-mail verification tokens --------------------------------------------------
VERIFY_TTL = 24 * 3600


def issue_verification(user_id: str, email: str) -> str:
    """A single-use token proving control of `email`, valid for a day. Issuing one revokes the user's earlier ones."""
    token = secrets.token_urlsafe(32)
    now = time.time()
    store.x("DELETE FROM email_verifications WHERE user_id=? OR expires < ?", (user_id, now))
    store.x("INSERT INTO email_verifications (token_hash, user_id, email, created, expires) VALUES (?,?,?,?,?)",
            (_th(token), user_id, email, now, now + VERIFY_TTL))
    return token


def redeem_verification(token: str) -> Optional[str]:
    """Marks the address verified and returns the user id; None if the token is unknown, used, expired, or was issued for
    an address the account no longer has."""
    if not token or len(token) > 200:
        return None
    row = store.q("SELECT user_id, email, expires, used FROM email_verifications WHERE token_hash=?", (_th(token),), one=True)
    if not row or row["used"] or row["expires"] < time.time():
        return None
    if not store.x("UPDATE email_verifications SET used=1 WHERE token_hash=? AND used=0", (_th(token),)):
        return None
    if not store.x("UPDATE users SET email_verified=1 WHERE id=? AND email=?", (row["user_id"], row["email"])):
        return None
    return row["user_id"]


def email_verified(user_id: str) -> bool:
    u = store.q("SELECT email_verified FROM users WHERE id=?", (user_id,), one=True)
    return bool(u and u["email_verified"])
