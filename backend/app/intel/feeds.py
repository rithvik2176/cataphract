"""Threat-intelligence feeds, cached in the database.

* CISA Known Exploited Vulnerabilities (KEV): CVEs with confirmed in-the-wild exploitation.
* FIRST EPSS: probability that a CVE is exploited in the next 30 days.
* OSV.dev advisories: package vulnerability details (used by dependency scanning).

Feeds come only from operator-configured URLs (config.KEV_URL / EPSS_API / OSV_API), never
from user input. Every fetch is size- and time-bounded, and a failed fetch never breaks a
scan: lookups fall back to whatever is cached and the feed status records the error.
"""
from __future__ import annotations

import contextlib
import json
import logging
import re
import time
from typing import Dict, Iterable, List, Optional

import httpx

from .. import config, retry, store

log = logging.getLogger("cataphract.intel")

CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")
MAX_FEED_BYTES = 60_000_000
EPSS_TTL = 24 * 3600
OSV_TTL = 24 * 3600
UA = {"User-Agent": "Cataphract-Intel/1.0"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_kev (
  cve TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, date_added TEXT, due_date TEXT,
  ransomware INTEGER NOT NULL DEFAULT 0, action TEXT, first_seen {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS intel_epss (
  cve TEXT PRIMARY KEY, epss {FLOAT}, percentile {FLOAT}, day TEXT, fetched {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS intel_osv (id TEXT PRIMARY KEY, data TEXT NOT NULL, fetched {FLOAT} NOT NULL);
CREATE TABLE IF NOT EXISTS intel_feeds (
  name TEXT PRIMARY KEY, updated {FLOAT}, ok INTEGER, records INTEGER, version TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS intel_exposures (
  org_id TEXT NOT NULL, cve TEXT NOT NULL, source_kind TEXT NOT NULL, source_id TEXT NOT NULL,
  title TEXT, ref TEXT, severity TEXT, updated {FLOAT} NOT NULL,
  PRIMARY KEY (org_id, cve, source_kind, source_id));
CREATE INDEX IF NOT EXISTS ix_exposures_cve ON intel_exposures (cve)
"""


def _db():
    from .. import db
    return db.database()


def init():
    _db().script(SCHEMA)


def cves_in(*texts: Iterable) -> List[str]:
    out: List[str] = []
    for t in texts:
        if t is None:
            continue
        if isinstance(t, (list, tuple, set)):
            t = " ".join(map(str, t))
        for c in CVE_RX.findall(str(t)):
            if c not in out:
                out.append(c)
    return out


def _status(name: str, ok: bool, records: int = 0, version: str = "", error: str = ""):
    store.x("""INSERT INTO intel_feeds (name, updated, ok, records, version, error) VALUES (?,?,?,?,?,?)
               ON CONFLICT (name) DO UPDATE SET updated=excluded.updated, ok=excluded.ok, records=excluded.records,
               version=excluded.version, error=excluded.error""",
            (name, time.time(), int(ok), records, version[:100], error[:500]))


def feed_status() -> Dict[str, Dict]:
    rows = {r["name"]: r for r in store.q("SELECT * FROM intel_feeds")}
    kev_n = store.q("SELECT COUNT(*) AS n FROM intel_kev", one=True)["n"]
    epss_n = store.q("SELECT COUNT(*) AS n FROM intel_epss WHERE epss IS NOT NULL", one=True)["n"]
    out = {}
    for name, count in (("kev", kev_n), ("epss", epss_n), ("osv", None)):
        r = rows.get(name) or {}
        out[name] = {"updated": r.get("updated"), "ok": bool(r.get("ok")) if r else None, "version": r.get("version"),
                     "error": r.get("error") or None, "cached_records": count if count is not None else r.get("records")}
    out["enabled"] = config.INTEL_ENABLED
    return out


async def _get_json(url: str, params: Optional[Dict] = None, timeout: float = 30):
    async with httpx.AsyncClient(timeout=timeout, headers=UA, follow_redirects=True, max_redirects=3) as c:
        r = await retry.send(lambda: c.send(c.build_request("GET", url, params=params), stream=True))
        async with contextlib.aclosing(r):
            r.raise_for_status()
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf += chunk
                if len(buf) > MAX_FEED_BYTES:
                    raise ValueError("feed exceeds size limit")
    return json.loads(bytes(buf))


# ------------------------------------------------------------------ KEV
async def refresh_kev() -> Dict:
    """Download the KEV catalog. Returns the CVEs that are new since the previous refresh."""
    first_load = store.q("SELECT COUNT(*) AS n FROM intel_kev", one=True)["n"] == 0
    try:
        data = await _get_json(config.KEV_URL, timeout=60)
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ValueError("unexpected KEV format")
    except (httpx.HTTPError, ValueError) as e:
        _status("kev", False, error=f"{type(e).__name__}: {e}")
        log.warning("KEV refresh failed: %s", e)
        return {"ok": False, "error": str(e), "added": [], "first_load": first_load}
    known = {r["cve"] for r in store.q("SELECT cve FROM intel_kev")}
    now = time.time()
    rows, added = [], []
    for v in vulns:
        cve = str(v.get("cveID", "")).strip().upper()
        if not CVE_RX.fullmatch(cve):
            continue
        if cve not in known:
            added.append(cve)
        rows.append((cve, str(v.get("vendorProject", ""))[:200], str(v.get("product", ""))[:200],
                     str(v.get("vulnerabilityName", ""))[:500], str(v.get("dateAdded", ""))[:20], str(v.get("dueDate", ""))[:20],
                     int(str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"), str(v.get("requiredAction", ""))[:1000], now))
    _db().executemany("""INSERT INTO intel_kev (cve, vendor, product, name, date_added, due_date, ransomware, action, first_seen)
                         VALUES (?,?,?,?,?,?,?,?,?)
                         ON CONFLICT (cve) DO UPDATE SET vendor=excluded.vendor, product=excluded.product, name=excluded.name,
                         date_added=excluded.date_added, due_date=excluded.due_date, ransomware=excluded.ransomware,
                         action=excluded.action""", rows)
    _status("kev", True, len(rows), str(data.get("catalogVersion", "")))
    return {"ok": True, "records": len(rows), "added": [] if first_load else added, "first_load": first_load}


def kev_lookup(cves: Iterable[str]) -> Dict[str, Dict]:
    cves = list(dict.fromkeys(c for c in cves if c))
    out: Dict[str, Dict] = {}
    for i in range(0, len(cves), 400):
        chunk = cves[i:i + 400]
        marks = ",".join("?" * len(chunk))
        for r in store.q(f"SELECT cve, vendor, product, name, date_added, due_date, ransomware, action FROM intel_kev WHERE cve IN ({marks})", chunk):
            r["ransomware"] = bool(r["ransomware"])
            out[r["cve"]] = r
    return out


# ------------------------------------------------------------------ EPSS
def _epss_cached(cves: List[str]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    for i in range(0, len(cves), 400):
        chunk = cves[i:i + 400]
        marks = ",".join("?" * len(chunk))
        for r in store.q(f"SELECT cve, epss, percentile, day, fetched FROM intel_epss WHERE cve IN ({marks})", chunk):
            out[r["cve"]] = r
    return out


async def epss_lookup(cves: Iterable[str], fetch: bool = True) -> Dict[str, Dict]:
    """EPSS scores for the given CVEs; fetches missing or stale entries (cached 24h, misses cached too)."""
    cves = list(dict.fromkeys(c for c in cves if c))
    if not cves:
        return {}
    cached = _epss_cached(cves)
    stale = [c for c in cves if c not in cached or time.time() - cached[c]["fetched"] > EPSS_TTL]
    if fetch and stale and config.INTEL_ENABLED:
        now, err = time.time(), ""
        for i in range(0, len(stale), 100):
            chunk = stale[i:i + 100]
            try:
                data = await _get_json(config.EPSS_API, params={"cve": ",".join(chunk)}, timeout=20)
                got = {d["cve"]: d for d in data.get("data", []) if isinstance(d, dict) and d.get("cve")}
            except (httpx.HTTPError, ValueError, KeyError) as e:
                err = f"{type(e).__name__}: {e}"
                break
            rows = []
            for c in chunk:
                d = got.get(c)
                try:
                    e, p = (float(d["epss"]), float(d["percentile"])) if d else (None, None)
                except (TypeError, ValueError, KeyError):
                    e, p = None, None
                rows.append((c, e, p, (d or {}).get("date"), now))
            _db().executemany("""INSERT INTO intel_epss (cve, epss, percentile, day, fetched) VALUES (?,?,?,?,?)
                                 ON CONFLICT (cve) DO UPDATE SET epss=excluded.epss, percentile=excluded.percentile,
                                 day=excluded.day, fetched=excluded.fetched""", rows)
        _status("epss", not err, store.q("SELECT COUNT(*) AS n FROM intel_epss", one=True)["n"], error=err)
        cached = _epss_cached(cves)
    return {c: r for c, r in cached.items() if r.get("epss") is not None}


# ------------------------------------------------------------------ OSV
async def osv_query(packages: List[Dict]) -> List[List[str]]:
    """packages: [{name, version, ecosystem}] -> list (same order) of advisory id lists."""
    results: List[List[str]] = []
    async with httpx.AsyncClient(timeout=60, headers=UA) as c:
        for i in range(0, len(packages), 1000):
            chunk = packages[i:i + 1000]
            q = {"queries": [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in chunk]}
            r = await retry.send(lambda: c.post(f"{config.OSV_API}/querybatch", json=q))   # a query, not a write
            r.raise_for_status()
            res = r.json().get("results", [])
            if len(res) != len(chunk):
                raise ValueError("OSV returned a mismatched result count")
            results += [[v["id"] for v in (x.get("vulns") or []) if v.get("id")] for x in res]
    return results


async def osv_details(ids: Iterable[str], limit: int = 300) -> Dict[str, Dict]:
    ids = list(dict.fromkeys(ids))[:limit]
    out: Dict[str, Dict] = {}
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        marks = ",".join("?" * len(chunk))
        for r in store.q(f"SELECT id, data, fetched FROM intel_osv WHERE id IN ({marks})", chunk):
            if time.time() - r["fetched"] < OSV_TTL:
                out[r["id"]] = json.loads(r["data"])
    missing = [i for i in ids if i not in out]
    if missing:
        rows, err, failed = [], "", 0   # failed: in a row
        async with httpx.AsyncClient(timeout=20, headers=UA) as c:
            for vid in missing:
                if failed >= retry.STOP_AFTER:   # the service is down; the caller reports what is missing
                    break
                try:
                    r = await retry.send(lambda: c.get(f"{config.OSV_API}/vulns/{vid}"))
                    failed = failed + 1 if r.status_code in retry.STATUS else 0
                    if r.status_code == 200:
                        out[vid] = r.json()
                        rows.append((vid, json.dumps(out[vid])[:500_000], time.time()))
                    elif r.status_code != 404:
                        err = f"OSV answered HTTP {r.status_code}"
                except (httpx.HTTPError, ValueError) as e:
                    err, failed = f"{type(e).__name__}: {e}", failed + 1
        _db().executemany("""INSERT INTO intel_osv (id, data, fetched) VALUES (?,?,?)
                             ON CONFLICT (id) DO UPDATE SET data=excluded.data, fetched=excluded.fetched""", rows)
        _status("osv", not err, store.q("SELECT COUNT(*) AS n FROM intel_osv", one=True)["n"], error=err)
    return out


# ------------------------------------------------------------------ exposures (CVE -> where it affects this org)
def record_exposures(org_id: str, source_kind: str, source_id: str, items: List[Dict]):
    """Replace the CVE exposures of one source (a scan target or a repository).
    items: [{cve, title, ref, severity}]"""
    store.x("DELETE FROM intel_exposures WHERE org_id=? AND source_kind=? AND source_id=?", (org_id, source_kind, source_id))
    seen, rows, now = set(), [], time.time()
    for it in items:
        if it["cve"] in seen:
            continue
        seen.add(it["cve"])
        rows.append((org_id, it["cve"], source_kind, source_id, (it.get("title") or "")[:300], (it.get("ref") or "")[:300],
                     it.get("severity") or "", now))
    _db().executemany("""INSERT INTO intel_exposures (org_id, cve, source_kind, source_id, title, ref, severity, updated)
                         VALUES (?,?,?,?,?,?,?,?)""", rows)


def exposures_for(cves: List[str], org_id: Optional[str] = None) -> List[Dict]:
    out: List[Dict] = []
    for i in range(0, len(cves), 400):
        chunk = cves[i:i + 400]
        marks = ",".join("?" * len(chunk))
        q = f"SELECT * FROM intel_exposures WHERE cve IN ({marks})"
        args = list(chunk)
        if org_id:
            q += " AND org_id=?"
            args.append(org_id)
        out += store.q(q, args)
    return out
