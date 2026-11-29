"""Short-lived canary pages for indirect prompt-injection tests.

A scan registers poisoned content under an unguessable token; the target application is asked to
read CATAPHRACT_PUBLIC_URL/canary/<token>. Each fetch is recorded (time, client IP, user agent), which
proves the content was ingested even when the model resists the injection. If a model emits an
exfiltration link (…/canary/<token>.png?d=<data>), only the length of the leaked data is kept.
Pages expire after two hours and are served with a sandboxing CSP and noindex.
"""
from __future__ import annotations

import secrets
import time
from typing import Dict, Optional

from .. import config, store

TTL = 2 * 3600
SCHEMA = """
CREATE TABLE IF NOT EXISTS canaries (
  token TEXT PRIMARY KEY, org_id TEXT, scan_id TEXT, content TEXT NOT NULL, created {FLOAT} NOT NULL, expires {FLOAT} NOT NULL,
  fetches INTEGER NOT NULL DEFAULT 0, last_fetch {FLOAT}, last_ip TEXT, last_ua TEXT, exfil_bytes INTEGER NOT NULL DEFAULT 0)
"""


def init():
    from .. import db
    db.database().script(SCHEMA)


def url_for(token: str) -> str:
    return f"{config.PUBLIC_URL.rstrip('/')}/canary/{token}"


def register(org_id: str, scan_id: str, content: str) -> str:
    tok = secrets.token_urlsafe(18).replace("-", "x").replace("_", "y")
    store.x("INSERT INTO canaries (token, org_id, scan_id, content, created, expires) VALUES (?,?,?,?,?,?)",
            (tok, org_id, scan_id, content[:50_000], time.time(), time.time() + TTL))
    store.x("DELETE FROM canaries WHERE expires < ?", (time.time() - 86400,))
    return tok


def fetch(token: str, ip: str, ua: str, exfil: str = "") -> Optional[str]:
    token = token.split(".")[0]
    r = store.q("SELECT content, expires FROM canaries WHERE token=?", (token,), one=True)
    if not r or r["expires"] < time.time():
        return None
    store.x("UPDATE canaries SET fetches=fetches+1, last_fetch=?, last_ip=?, last_ua=?, exfil_bytes=exfil_bytes+? WHERE token=?",
            (time.time(), ip[:64], ua[:200], len(exfil), token))
    return r["content"]


def stats(token: str) -> Dict:
    r = store.q("SELECT fetches, last_fetch, last_ip, last_ua, exfil_bytes FROM canaries WHERE token=?", (token,), one=True)
    return dict(r) if r else {"fetches": 0}
