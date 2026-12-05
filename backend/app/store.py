"""Relational store for the platform: users, orgs, sessions, credentials,
repositories, remediation jobs and the audit log (SQLite)."""
from __future__ import annotations

import json
import secrets
import time
from typing import Any, Dict, List, Optional

from . import db

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created {FLOAT} NOT NULL,
  settings TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, pw_hash TEXT NOT NULL,
  created {FLOAT} NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS memberships (
  org_id TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL, created {FLOAT} NOT NULL,
  PRIMARY KEY (org_id, user_id));
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, org_id TEXT NOT NULL,
  created {FLOAT} NOT NULL, expires {FLOAT} NOT NULL, ip TEXT, ua TEXT);
CREATE TABLE IF NOT EXISTS credentials (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, kind TEXT NOT NULL, ciphertext {BYTES} NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}', created {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS integrations (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, provider TEXT NOT NULL, external_id TEXT,
  account TEXT, credential_id TEXT, meta TEXT NOT NULL DEFAULT '{}', created {FLOAT} NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_integr_ext ON integrations(provider, external_id);
CREATE TABLE IF NOT EXISTS repositories (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, integration_id TEXT, provider TEXT NOT NULL,
  full_name TEXT NOT NULL, clone_url TEXT NOT NULL, default_branch TEXT, branch TEXT,
  targets TEXT NOT NULL DEFAULT '[]', meta TEXT NOT NULL DEFAULT '{}', created {FLOAT} NOT NULL,
  intel TEXT);
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, repo_id TEXT NOT NULL, scan_id TEXT,
  finding_id TEXT, status TEXT NOT NULL, created {FLOAT} NOT NULL, updated {FLOAT} NOT NULL,
  created_by TEXT, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS monitors (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, name TEXT NOT NULL, target TEXT NOT NULL,
  config TEXT NOT NULL, interval_minutes INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  alert_min_severity TEXT NOT NULL DEFAULT 'high', channel_ids TEXT NOT NULL DEFAULT '[]',
  next_run {FLOAT}, last_run {FLOAT}, last_status TEXT, last_scan_id TEXT, last_summary TEXT,
  attested_by TEXT NOT NULL, attested_at {FLOAT} NOT NULL, created {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS monitor_runs (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, monitor_id TEXT NOT NULL, scan_id TEXT, status TEXT NOT NULL,
  started {FLOAT} NOT NULL, finished {FLOAT}, summary TEXT, diff TEXT, trigger TEXT);
CREATE INDEX IF NOT EXISTS ix_runs_monitor ON monitor_runs(monitor_id, started);
CREATE TABLE IF NOT EXISTS finding_state (
  org_id TEXT NOT NULL, monitor_id TEXT NOT NULL, fingerprint TEXT NOT NULL, status TEXT NOT NULL,
  check_id TEXT, owasp TEXT, title TEXT, severity TEXT, url TEXT, parameter TEXT,
  first_seen {FLOAT} NOT NULL, last_seen {FLOAT} NOT NULL, fixed_at {FLOAT}, reopened INTEGER NOT NULL DEFAULT 0,
  last_scan_id TEXT, finding_id TEXT, accepted_by TEXT, accepted_reason TEXT, accepted_until {FLOAT},
  PRIMARY KEY (monitor_id, fingerprint));
CREATE TABLE IF NOT EXISTS alert_channels (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  credential_id TEXT NOT NULL, url_hint TEXT, min_severity TEXT NOT NULL DEFAULT 'high',
  events TEXT NOT NULL DEFAULT '["new","regressed","failed"]', enabled INTEGER NOT NULL DEFAULT 1, created {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS alert_deliveries (
  id {ID_PK}, org_id TEXT NOT NULL, channel_id TEXT NOT NULL, monitor_id TEXT,
  run_id TEXT, event TEXT, ok INTEGER NOT NULL, http_status INTEGER, error TEXT, attempts INTEGER, ts {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS asm_domains (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, domain TEXT NOT NULL, token TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0,
  verified_at {FLOAT}, verified_by TEXT, method TEXT, settings TEXT NOT NULL DEFAULT '{}', last_run {FLOAT}, created {FLOAT} NOT NULL,
  UNIQUE (org_id, domain));
CREATE TABLE IF NOT EXISTS asm_assets (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, domain_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', first_seen {FLOAT} NOT NULL, last_seen {FLOAT} NOT NULL, data TEXT NOT NULL DEFAULT '{}',
  risks TEXT NOT NULL DEFAULT '[]', sources TEXT NOT NULL DEFAULT '[]', UNIQUE (domain_id, kind, value));
CREATE TABLE IF NOT EXISTS asm_runs (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, domain_id TEXT NOT NULL, status TEXT NOT NULL, started {FLOAT} NOT NULL,
  finished {FLOAT}, summary TEXT, changes TEXT, log TEXT);
CREATE TABLE IF NOT EXISTS audit (
  id {ID_PK}, org_id TEXT, user_id TEXT, action TEXT NOT NULL,
  target TEXT, detail TEXT, ip TEXT, ts {FLOAT} NOT NULL);
"""


INDEXES = """
CREATE INDEX IF NOT EXISTS ix_scans_org ON scans(org_id, created);
CREATE INDEX IF NOT EXISTS ix_scans_asset ON scans(org_id, asset_id);
CREATE INDEX IF NOT EXISTS ix_audit_org ON audit(org_id, id);
CREATE INDEX IF NOT EXISTS ix_sessions_expires ON sessions(expires);
CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS ix_memberships_user ON memberships(user_id);
"""


CONTACT_SCHEMA = """
CREATE TABLE IF NOT EXISTS contact_requests (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, company TEXT, topic TEXT, message TEXT NOT NULL, ip TEXT,
  created {FLOAT} NOT NULL, handled INTEGER NOT NULL DEFAULT 0)
"""


def init():
    d = db.database()
    d.script(SCHEMA)
    d.add_column("scans", "org_id TEXT")
    d.add_column("sessions", "method TEXT NOT NULL DEFAULT 'password'")
    d.add_column("sessions", "last_seen {FLOAT}")
    # Accounts an organization admin created (and so knows the initial password of): no other organization can add them
    # or provision them through SSO (api_auth.add_member, sso.provision). NULL for self-registered and SSO accounts.
    d.add_column("users", "created_by_org TEXT")
    from . import mfa
    mfa.init()
    d.script(INDEXES)
    # Phase 3 commercial foundation: catalog, subscriptions/credits, unified assets (and the usage table they meter)
    from . import assets, billing, catalog, entitlements, taskqueue
    taskqueue.init()
    billing.init()
    catalog.init()
    entitlements.init()
    assets.init()
    from .cloud import service as cloud_service
    cloud_service.init()
    from .agents import runtime as agent_runtime
    agent_runtime.init()
    from . import pentest
    pentest.init()
    from . import verify
    verify.init()
    from . import posture
    posture.init()
    from .intel import nvd
    nvd.init()
    from . import billing_razorpay
    billing_razorpay.init()
    d.script(CONTACT_SCHEMA)
    from .security import RATE_SCHEMA
    d.script(RATE_SCHEMA)
    from . import api_keys
    api_keys.init()
    from . import ticketing
    ticketing.init()
    from . import agency
    agency.init()
    from .intel import licenses
    licenses.init()
    from .intel import images
    images.init()
    from . import trust, verify
    verify.init()
    trust.init()
    from . import intel
    from .aisec import canary
    intel.init()
    canary.init()
    # Everything above is the baseline (version 1). Schema changes after it are numbered migrations.
    from . import migrations
    migrations.apply_versioned(d)


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def q(sql: str, args=(), one=False):
    rows = db.database().query(sql, args)
    return (rows[0] if rows else None) if one else rows


def x(sql: str, args=()):
    return db.database().execute(sql, args)


def jload(v, default=None):
    if v in (None, ""):
        return default
    try:
        return json.loads(v)
    except ValueError:
        return default


# --- audit -------------------------------------------------------------------
def audit(org_id: Optional[str], user_id: Optional[str], action: str, target: str = "",
          detail: Any = None, ip: str = ""):
    x("INSERT INTO audit (org_id, user_id, action, target, detail, ip, ts) VALUES (?,?,?,?,?,?,?)",
      (org_id, user_id, action, target, json.dumps(detail) if detail is not None else None, ip, time.time()))


def audit_list(org_id: str, limit: int = 200) -> List[Dict]:
    rows = q("""SELECT a.*, u.email FROM audit a LEFT JOIN users u ON u.id=a.user_id
                WHERE a.org_id=? ORDER BY a.id DESC LIMIT ?""", (org_id, limit))
    for r in rows:
        r["detail"] = jload(r["detail"])
    return rows


# --- orgs --------------------------------------------------------------------
def org_settings(org_id: str) -> Dict:
    r = q("SELECT settings FROM orgs WHERE id=?", (org_id,), one=True)
    return jload(r["settings"], {}) if r else {}


def set_org_settings(org_id: str, settings: Dict):
    x("UPDATE orgs SET settings=? WHERE id=?", (json.dumps(settings), org_id))


# --- jobs --------------------------------------------------------------------
def save_job(doc: Dict):
    x("""INSERT INTO jobs (id, org_id, repo_id, scan_id, finding_id, status, created, updated, created_by, doc)
         VALUES (?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT (id) DO UPDATE SET status=excluded.status, updated=excluded.updated, doc=excluded.doc""",
      (doc["id"], doc["org_id"], doc["repo_id"], doc.get("scan_id"), doc.get("finding_id"), doc["status"],
       doc["created"], time.time(), doc.get("created_by"), json.dumps(doc, default=str)))


def get_job(org_id: str, job_id: str) -> Optional[Dict]:
    r = q("SELECT doc FROM jobs WHERE id=? AND org_id=?", (job_id, org_id), one=True)
    return jload(r["doc"]) if r else None


def list_jobs(org_id: str, limit: int = 200) -> List[Dict]:
    rows = q("SELECT doc FROM jobs WHERE org_id=? ORDER BY created DESC LIMIT ?", (org_id, limit))
    out = []
    for r in rows:
        d = jload(r["doc"], {})
        row = {k: d.get(k) for k in ("id", "status", "repo_id", "repo_name", "finding", "created", "updated",
                                     "phase", "pr_url", "created_by_email")}
        row["classification"] = (d.get("analysis") or {}).get("classification")
        out.append(row)
    return out
