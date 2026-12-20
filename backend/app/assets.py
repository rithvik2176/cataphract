"""Unified asset inventory shared by the Web, Cloud and AI divisions.

An asset is something the customer has registered *and attested they are authorized to test*: a website, an API,
an AI application or a cloud account. Every scan resolves to an asset (auto-registering one, within plan limits, from
the scan's own authorization attestation), so scope, plan asset limits, history and later the attack-path graph all
hang off one record. Monitors, ASM domains and repositories keep their own tables and link to assets by origin.
"""
from __future__ import annotations

import json
import time
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from fastapi import HTTPException

from . import entitlements, store

KINDS = {"website": "web", "api": "web", "ai_app": "ai", "cloud_account": "cloud"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, division TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
  target TEXT NOT NULL, origin TEXT NOT NULL, meta TEXT NOT NULL DEFAULT '{}', business_importance TEXT NOT NULL DEFAULT 'medium',
  attested_by TEXT NOT NULL, attested_at {FLOAT} NOT NULL, created {FLOAT} NOT NULL, archived {FLOAT});
CREATE INDEX IF NOT EXISTS ix_assets_org ON assets(org_id, division, origin);
CREATE TABLE IF NOT EXISTS asset_registrations (
  org_id TEXT NOT NULL, period TEXT NOT NULL, division TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, period, division))
"""
IMPORTANCE = ("low", "medium", "high", "critical")


def init():
    from . import db
    d = db.database()
    d.script(SCHEMA)
    d.add_column("scans", "asset_id TEXT")
    d.add_column("scans", "division TEXT")


def origin_of(url: str) -> str:
    """scheme://host[:port] in lower case; the default port is dropped. Cloud accounts use their own key."""
    if url.startswith("aws:"):
        return url.lower()
    sp = urlsplit(url)
    host = (sp.hostname or "").lower()
    port = sp.port
    default = {"http": 80, "https": 443}.get(sp.scheme)
    return f"{sp.scheme.lower()}://{host}" + (f":{port}" if port and port != default else "")


def _out(r: Dict) -> Dict:
    return {k: r[k] for k in ("id", "division", "kind", "name", "target", "origin", "business_importance", "created", "archived")} | \
           {"meta": store.jload(r["meta"], {})}


def list_assets(org_id: str, division: Optional[str] = None, include_archived: bool = False) -> List[Dict]:
    sql = "SELECT * FROM assets WHERE org_id=?" + ("" if include_archived else " AND archived IS NULL")
    args: list = [org_id]
    if division:
        sql += " AND division=?"
        args.append(division)
    rows = store.q(sql + " ORDER BY created DESC", tuple(args))
    return [_out(r) for r in rows]


def get(org_id: str, asset_id: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM assets WHERE id=? AND org_id=?", (asset_id, org_id), one=True)
    return _out(r) if r else None


def active_count(org_id: str, division: str) -> int:
    return store.q("SELECT COUNT(*) AS n FROM assets WHERE org_id=? AND division=? AND archived IS NULL", (org_id, division), one=True)["n"]


def register(org_id: str, user_id: str, kind: str, name: str, target: str, importance: str = "medium",
             meta: Optional[Dict] = None) -> Dict:
    """Create an asset after the plan's asset limit (active assets) and a churn guard (registrations per month,
    so archiving and re-registering cannot rotate a free plan across unlimited targets)."""
    if kind not in KINDS:
        raise HTTPException(400, f"kind must be one of {', '.join(KINDS)}")
    if importance not in IMPORTANCE:
        raise HTTPException(400, f"business_importance must be one of {', '.join(IMPORTANCE)}")
    division = KINDS[kind]
    origin = origin_of(target)
    if not origin or origin.endswith("://"):
        raise HTTPException(400, "Target must be an absolute URL")
    dup = store.q("SELECT id FROM assets WHERE org_id=? AND kind=? AND origin=? AND archived IS NULL", (org_id, kind, origin), one=True)
    if dup:
        raise HTTPException(409, "This asset is already registered")
    entitlements.check_limit(org_id, division, "assets", active_count(org_id, division))
    lim = entitlements.limit(org_id, division, "assets")
    period = entitlements.month()
    reg = store.q("SELECT count FROM asset_registrations WHERE org_id=? AND period=? AND division=?", (org_id, period, division), one=True)
    if lim is not None and reg and reg["count"] >= max(3, int(lim) * 3):
        raise HTTPException(429, "Too many assets were registered in this division this month. Reuse an existing asset.")
    aid = store.new_id("ast")
    now = time.time()
    store.x("""INSERT INTO assets (id, org_id, division, kind, name, target, origin, meta, business_importance, attested_by, attested_at, created)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (aid, org_id, division, kind, name.strip()[:120] or origin, target[:2048], origin, json.dumps(meta or {}), importance,
             user_id, now, now))
    store.x("""INSERT INTO asset_registrations (org_id, period, division, count) VALUES (?,?,?,1)
               ON CONFLICT (org_id, period, division) DO UPDATE SET count = asset_registrations.count + 1""", (org_id, period, division))
    store.audit(org_id, user_id, "asset.register", origin, {"asset_id": aid, "kind": kind, "authorized_attestation": True})
    return get(org_id, aid)


PASSIVE_OPS = {"passive_scan"}


def _lab_host(host: str) -> bool:
    """Development-only targets (ALLOW_PRIVATE instances): loopback/private literals and reserved test names."""
    import ipaddress
    from . import config
    if not config.ALLOW_PRIVATE:
        return False
    if host == "localhost" or host.endswith((".localhost", ".test")):
        return True
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return False


def verified_domain_for(org_id: str, url: str) -> Optional[str]:
    """The organization's verified domain that covers the URL's host (equal to it, or a parent of it), if any."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if not host:
        return None
    for r in store.q("SELECT domain FROM asm_domains WHERE org_id=? AND verified=1", (org_id,)):
        d = r["domain"].lower().rstrip(".")
        if host == d or host.endswith("." + d):
            return d
    return None


def require_verified_target(org_id: str, url: str, op: str):
    """Scope enforcement for active testing (config.REQUIRE_VERIFIED_TARGETS): the attestation checkbox is not proof of
    authorization when anyone can create an organization, so payload-sending scans need a verified domain."""
    from . import config
    if not config.REQUIRE_VERIFIED_TARGETS or op in PASSIVE_OPS or url.startswith("aws:"):
        return
    host = (urlsplit(url).hostname or "").lower()
    if _lab_host(host) or verified_domain_for(org_id, url):
        return
    raise HTTPException(403, f"Active testing of {host or 'this target'} needs proof that your organization controls it. "
                             "Verify the domain under Attack surface → Domains (a DNS TXT record or a file at /.well-known/), "
                             "then start the scan again. Passive (Basic) scans do not need verification.")


def resolve_for_scan(org_id: str, user_id: str, kind: str, url: str, op: Optional[str] = None) -> Dict:
    """The asset a scan of `url` belongs to; auto-registered from the scan's attestation when within limits.
    `op` is the metered operation: anything but a passive scan must target a verified domain (when required)."""
    require_verified_target(org_id, url, op or "active")
    origin = origin_of(url)
    r = store.q("SELECT * FROM assets WHERE org_id=? AND kind=? AND origin=? AND archived IS NULL", (org_id, kind, origin), one=True)
    if r:
        return _out(r)
    return register(org_id, user_id, kind, origin, url)


def update(org_id: str, asset_id: str, name: Optional[str], importance: Optional[str]) -> Dict:
    a = get(org_id, asset_id)
    if not a or a["archived"]:
        raise HTTPException(404, "Asset not found")
    if importance is not None and importance not in IMPORTANCE:
        raise HTTPException(400, f"business_importance must be one of {', '.join(IMPORTANCE)}")
    store.x("UPDATE assets SET name=?, business_importance=? WHERE id=? AND org_id=?",
            ((name or a["name"]).strip()[:120], importance or a["business_importance"], asset_id, org_id))
    return get(org_id, asset_id)


def archive(org_id: str, asset_id: str, user_id: str):
    """Archive (never delete): scans, findings and reports for the asset are kept and stay viewable."""
    n = store.x("UPDATE assets SET archived=? WHERE id=? AND org_id=? AND archived IS NULL", (time.time(), asset_id, org_id))
    if not n:
        raise HTTPException(404, "Asset not found")
    store.audit(org_id, user_id, "asset.archive", asset_id)


def history(org_id: str, asset_id: str, limit: int = 100) -> List[Dict]:
    from . import db
    rows = db.database().query("SELECT id, target, status, created, finished, summary FROM scans WHERE org_id=? AND asset_id=? "
                               "ORDER BY created DESC LIMIT ?", (org_id, asset_id, limit))
    return [{**r, "summary": json.loads(r["summary"] or "{}")} for r in rows]


# ------------------------------------------------------------------ web scan profiles
# Modules that only observe responses to ordinary requests (headers, TLS, cookies, fingerprints, known-vulnerable
# libraries, exposed files at well-known paths, SRI, passive error disclosure). No attack payloads are sent.
PASSIVE_MODULES = ["A02", "A03", "A04", "A06", "A08"]
PROFILES = {
    "basic": {"label": "Basic", "capability": "web.passive_scan", "op": "passive_scan",
              "tests": "Passive analysis and safe foundational checks: security headers, TLS and certificates, cookies, "
                       "technology fingerprinting, vulnerable JavaScript libraries, exposed files and passive error disclosure."},
    "advanced": {"label": "Advanced", "capability": "web.active_scan", "op": "advanced_web_scan",
                 "tests": "Everything in Basic plus active testing with safe payloads: SQL injection (error, boolean and time-based), "
                          "XSS, command and template injection, SSRF, path traversal, open redirects, CORS, CSRF and exception handling; "
                          "control effectiveness tests (rate-limit bypass, 401/403 bypass, input-filter bypass); replay of confirmed "
                          "findings; attack-chain correlation."},
    "authenticated": {"label": "Authenticated", "capability": "web.authenticated_scan", "op": "authenticated_scan",
                      "tests": "The Advanced profile run behind login with your test account's session, covering pages and "
                               "parameters an anonymous scan cannot reach, plus JWT verification testing of that session (tampered "
                               "signatures, alg none, RS256→HS256 confusion, kid injection, expiry/issuer/audience enforcement)."},
    "autonomous": {"label": "Autonomous", "capability": "web.autonomous_pentest", "op": "autonomous_pentest",
                   "tests": "After an Advanced or Authenticated scan, agents re-exploit proven findings and chain them into "
                            "end-to-end attack paths with evidence (started from the scan's Attack paths tab)."},
}


def web_profile(cfg, requested: Optional[str], org_id: str) -> str:
    """Pick and apply the profile for a web (non-API, non-AI) scan. Mutates `cfg` for the Basic profile."""
    if requested and requested not in ("basic", "advanced", "authenticated"):
        raise HTTPException(400, "profile must be basic, advanced or authenticated (autonomous runs from a finished scan)")
    if requested is None:
        if cfg.has_session:
            requested = "authenticated"
        else:
            # Free includes Advanced only as an opt-in (its credits cover about one a month), so it defaults to Basic.
            ent = entitlements.entitlements(org_id)
            requested = ("advanced" if "web.active_scan" in ent["capabilities"] and ent["divisions"]["web"]["tier"] != "free"
                         else "basic")
    if requested == "authenticated" and not cfg.has_session:
        raise HTTPException(400, "The authenticated profile needs a test session (cookie or authorization header) "
                                 "or sign-in details (config.login)")
    if requested != "authenticated" and cfg.has_session:
        requested = "authenticated"  # credentials supplied means an authenticated assessment, whatever was asked
    if requested == "basic":
        object.__setattr__(cfg, "modules", [m for m in cfg.modules if m in PASSIVE_MODULES] or list(PASSIVE_MODULES))
        object.__setattr__(cfg, "submit_forms", False)
        object.__setattr__(cfg, "max_injection_points", 0)
    return requested
