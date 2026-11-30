"""Organization API keys and the CI/CD security gate.

Keys: "ctph_<id>_<secret>". Only a SHA-256 of the secret is stored; the full key is shown once at creation. A key acts
as a member of its organization but ONLY on the CI allow-list (start a scan, read scans and reports, evaluate the gate);
every other API path refuses it. Bearer keys carry no cookies, so CSRF does not apply; the session-cookie path still
requires the CSRF header. Creating keys needs the Enterprise `platform.cicd` capability and the admin role.

Gate: GET /api/ci/scans/{id}/gate?fail_on=high -> {"status", "done", "passed", "counts", "blocking", "sarif_url"}; CI
fails the job when passed is false (confirmed or potential findings at or above the threshold).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import entitlements, security, store

router = APIRouter(prefix="/api")
SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, name TEXT NOT NULL, secret_hash TEXT NOT NULL, scopes TEXT NOT NULL,
  created_by TEXT NOT NULL, created {FLOAT} NOT NULL, last_used {FLOAT}, revoked {FLOAT})
"""
KEY_RX = re.compile(r"^ctph_([a-f0-9]{16})_([A-Za-z0-9_-]{30,60})$")
# (method, path regex) a key may call
ALLOWED = [("POST", re.compile(r"^/api/scans$")), ("GET", re.compile(r"^/api/scans(/[A-Za-z0-9]{8,40})?$")),
           ("GET", re.compile(r"^/api/scans/[A-Za-z0-9]{8,40}/report\.(json|sarif|html|csv)$")),
           ("GET", re.compile(r"^/api/ci/scans/[A-Za-z0-9]{8,40}/gate$")), ("GET", re.compile(r"^/api/org/billing$"))]
SEV = ("critical", "high", "medium", "low", "info")


def init():
    from . import db
    db.database().script(SCHEMA)


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def principal_for(header: str) -> Optional[security.Principal]:
    m = KEY_RX.match((header or "").removeprefix("Bearer ").strip())
    if not m:
        return None
    r = store.q("""SELECT k.*, o.name AS org_name FROM api_keys k JOIN orgs o ON o.id=k.org_id WHERE k.id=? AND k.revoked IS NULL""",
                (m.group(1),), one=True)
    if not r or not hmac.compare_digest(r["secret_hash"], _hash(m.group(2))):
        return None
    if not entitlements.has(r["org_id"], "platform.cicd"):
        return None  # plan no longer includes CI/CD: keys stop working (they are not deleted)
    if not r["last_used"] or time.time() - r["last_used"] > 60:
        store.x("UPDATE api_keys SET last_used=? WHERE id=?", (time.time(), r["id"]))
    return security.Principal(r["created_by"], f"api-key:{r['name']}", r["name"], r["org_id"], r["org_name"], "member", "", "api_key")


def allowed(method: str, path: str) -> bool:
    return any(method == m and rx.match(path) for m, rx in ALLOWED)


class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)


@router.get("/org/api-keys")
def list_keys(request: Request):
    p = security.require(request, "admin")
    return store.q("SELECT id, name, created, last_used, revoked FROM api_keys WHERE org_id=? ORDER BY created DESC", (p.org_id,))


@router.post("/org/api-keys", status_code=201)
def create_key(body: KeyIn, request: Request):
    p = security.require(request, "admin")
    if p.auth_method == "api_key":
        raise HTTPException(403, "API keys cannot create API keys")
    entitlements.require(p.org_id, "platform.cicd")
    if store.q("SELECT COUNT(*) AS n FROM api_keys WHERE org_id=? AND revoked IS NULL", (p.org_id,), one=True)["n"] >= 20:
        raise HTTPException(400, "Revoke unused keys first (maximum 20 active keys)")
    kid, secret = secrets.token_hex(8), secrets.token_urlsafe(32)
    store.x("INSERT INTO api_keys (id, org_id, name, secret_hash, scopes, created_by, created) VALUES (?,?,?,?,?,?,?)",
            (kid, p.org_id, body.name.strip(), _hash(secret), json.dumps(["ci"]), p.user_id, time.time()))
    store.audit(p.org_id, p.user_id, "api_key.create", body.name, {"key": kid}, security.client_ip(request))
    return {"id": kid, "name": body.name, "key": f"ctph_{kid}_{secret}", "note": "Shown once. Store it as a CI secret."}


@router.delete("/org/api-keys/{kid}")
def revoke_key(kid: str, request: Request):
    p = security.require(request, "admin")
    if not store.x("UPDATE api_keys SET revoked=? WHERE id=? AND org_id=? AND revoked IS NULL", (time.time(), kid[:16], p.org_id)):
        raise HTTPException(404, "Key not found")
    store.audit(p.org_id, p.user_id, "api_key.revoke", kid[:16], ip=security.client_ip(request))
    return {"ok": True}


def evaluate(doc: Dict, fail_on: str) -> Dict:
    if fail_on not in SEV:
        raise HTTPException(400, f"fail_on must be one of {', '.join(SEV)}")
    floor = SEV.index(fail_on)
    open_f = [f for f in doc.get("findings") or [] if f.get("status") in ("confirmed", "potential")]
    blocking = [f for f in open_f if SEV.index(f.get("severity", "info")) <= floor]
    done = doc.get("status") in ("completed", "failed", "cancelled")
    return {"scan_id": doc["id"], "status": doc.get("status"), "done": done,
            "passed": done and doc.get("status") == "completed" and not blocking,
            "counts": {s: sum(1 for f in open_f if f.get("severity") == s) for s in SEV}, "fail_on": fail_on,
            "blocking": [{"id": f["id"], "severity": f["severity"], "title": f["title"], "url": f.get("url"),
                          "status": f["status"]} for f in blocking[:50]],
            "sarif_url": f"/api/scans/{doc['id']}/report.sarif"}


@router.get("/ci/scans/{scan_id}/gate")
def gate(scan_id: str, request: Request, fail_on: str = "high"):
    from .main import scan_doc
    p = security.require(request)
    return evaluate(scan_doc(p.org_id, scan_id), fail_on)
