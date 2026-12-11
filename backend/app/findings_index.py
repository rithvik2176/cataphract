"""The finding index: one row per distinct finding per organization, whatever produced it.

Before this table, findings had no identity of their own: code findings lived in a blob that each analysis overwrote,
web findings inside each scan's document, dependency findings inside each dependency scan. The CLI (and later
investigation, remediation and verification) needs a stable ID per finding, so every producer now also writes here.

Identity: (org_id, source, key). `key` is the producer's own fingerprint qualified by where it was found, because a
fingerprint alone is not unique across an organization: code (rule|file|code) and dependency fingerprints are prefixed
with the repository ID, web fingerprints (check|path|parameter) with the scanned host.

Sources: code (SAST, taint, Semgrep, secrets, IaC), dep (dependency advisories), web (dynamic scans).

Lifecycle: open -> fixed when a complete analysis of the same thing no longer reports it, -> open again ("reopened")
if it comes back. A partial analysis (changed files only) never marks anything fixed, because absence there proves
nothing. Web findings are not closed by absence (different scans run different modules); verification does that.
"""
from __future__ import annotations

import json
import time
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from . import store

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SOURCES = ("code", "dep", "web")

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, repo_id TEXT, asset TEXT, source TEXT NOT NULL, fingerprint TEXT NOT NULL,
  check_id TEXT, engine TEXT, title TEXT NOT NULL, severity TEXT NOT NULL, sev_rank INTEGER NOT NULL, confidence TEXT,
  status TEXT NOT NULL, tier TEXT, tier_reasons TEXT, location TEXT NOT NULL DEFAULT '{}', detail TEXT NOT NULL DEFAULT '{}',
  first_seen {FLOAT} NOT NULL, last_seen {FLOAT} NOT NULL, last_ref TEXT, last_origin TEXT, fixed_at {FLOAT});
CREATE UNIQUE INDEX IF NOT EXISTS ux_findings_key ON findings(org_id, source, fingerprint);
CREATE INDEX IF NOT EXISTS ix_findings_repo ON findings(org_id, repo_id, status, sev_rank);
CREATE INDEX IF NOT EXISTS ix_findings_org ON findings(org_id, status, sev_rank, last_seen)
"""
UPSERT = """INSERT INTO findings (id, org_id, repo_id, asset, source, fingerprint, check_id, engine, title, severity, sev_rank, confidence,
            status, location, detail, first_seen, last_seen, last_ref, last_origin, tier, tier_reasons, priority_score)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'open',?,?,?,?,?,?,?,?,?)
            ON CONFLICT (org_id, source, fingerprint) DO UPDATE SET check_id=excluded.check_id, engine=excluded.engine,
            title=excluded.title, severity=excluded.severity, sev_rank=excluded.sev_rank, confidence=excluded.confidence,
            tier=excluded.tier, tier_reasons=excluded.tier_reasons, priority_score=excluded.priority_score,
            status=CASE WHEN findings.status='fixed' THEN 'open' ELSE findings.status END, fixed_at=NULL, location=excluded.location, detail=excluded.detail, last_seen=excluded.last_seen,
            last_ref=excluded.last_ref, last_origin=excluded.last_origin"""


def _rank(sev: str) -> int:
    return SEV_RANK.get(sev or "", 4)


def _priority(f: Dict) -> tuple:
    """(tier, tier_reasons JSON, score) for the index: the producer's own prioritization when it made one (web and
    dependency scans attach `intel`), else the v1 scorer without threat feeds. A code finding's assessment replaces it
    with the v2 score (services/assessment_service)."""
    i = f.get("intel") or {}
    if "score" in i:
        return i.get("tier"), json.dumps(i.get("reasons") or []), i.get("score")
    from .intel.priority import prioritize
    p = prioritize(f, {}, {})
    return p["tier"], json.dumps(p["reasons"]), p["score"]


def _existing(org_id: str, source: str, keys: List[str]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    for i in range(0, len(keys), 400):
        part = keys[i:i + 400]
        marks = ",".join("?" * len(part))
        for r in store.q(f"SELECT id, fingerprint, status FROM findings WHERE org_id=? AND source=? AND fingerprint IN ({marks})",
                         (org_id, source, *part)):
            out[r["fingerprint"]] = r
    return out


def _upsert(org_id: str, source: str, rows: List[Dict], repo_id: Optional[str], asset: Optional[str], ref: str,
            origin: str) -> Dict[str, Dict]:
    """rows: {key, check_id, engine, title, severity, confidence, location, detail}. Returns key -> {id, baseline}."""
    now = time.time()
    keys = [r["key"] for r in rows]
    before = _existing(org_id, source, keys)
    out: Dict[str, Dict] = {}
    for r in rows:
        prev = before.get(r["key"])
        store.x(UPSERT, (store.new_id("fnd"), org_id, repo_id, asset, source, r["key"], (r.get("check_id") or "")[:120] or None,
                         r.get("engine"), (r.get("title") or "Finding")[:500], r.get("severity") or "info", _rank(r.get("severity")),
                         r.get("confidence"), json.dumps(r.get("location") or {}), json.dumps(r.get("detail") or {}, default=str),
                         now, now, ref, origin, *_priority(r.get("detail") or {})))
        out[r["key"]] = {"baseline": "new" if not prev else "reopened" if prev["status"] == "fixed" else "existing"}
    ids = _existing(org_id, source, keys)
    for k, v in out.items():
        v["id"] = ids[k]["id"] if k in ids else None
    return out


def _close_missing(org_id: str, source: str, where: str, args: tuple, keep: Iterable[str]) -> int:
    """Mark open findings matching `where` that are not in `keep` as fixed."""
    keep = set(keep)
    rows = store.q(f"SELECT id, fingerprint FROM findings WHERE org_id=? AND source=? AND status='open' AND {where}", (org_id, source, *args))
    now, n = time.time(), 0
    for r in rows:
        if r["fingerprint"] not in keep:
            n += store.x("UPDATE findings SET status='fixed', fixed_at=? WHERE id=? AND status='open'", (now, r["id"]))
    return n


# ------------------------------------------------------------------ producers
def ingest_code(org_id: str, repo_id: str, findings: List[Dict], ref: str, origin: str, complete: bool) -> Dict[str, Dict]:
    """Code findings from one analysis. `complete`: the analysis covered the repository's whole default branch, so
    open findings it did not report are fixed. Returns fingerprint -> {id, baseline}. Annotates each finding with
    `id` and `baseline` in place."""
    rows = []
    for f in findings:
        fp = f.get("fingerprint")
        if not fp:
            continue
        rows.append({"key": f"{repo_id}|{fp}", "check_id": f.get("check_id") or f.get("rule"), "engine": f.get("engine"),
                     "title": f.get("title"), "severity": f.get("severity"), "confidence": f.get("confidence"),
                     "location": {"file": f.get("file"), "line": f.get("line"), "end_line": f.get("end_line")},
                     "detail": f})
    res = _upsert(org_id, "code", rows, repo_id, None, ref, origin)
    if complete:
        _close_missing(org_id, "code", "repo_id=?", (repo_id,), res.keys())
    out = {}
    for f in findings:
        r = res.get(f"{repo_id}|{f.get('fingerprint')}")
        if r:
            f["id"], f["baseline"] = r["id"], r["baseline"]
            out[f["fingerprint"]] = r
    return out


def ingest_deps(org_id: str, repo_id: str, findings: List[Dict], ref: str, origin: str, complete: bool = True) -> None:
    """`complete`: every manifest was read, so open findings that were not reported are fixed."""
    rows = [{"key": f"{repo_id}|{f['fingerprint']}", "check_id": f.get("check_id"), "engine": "sca", "title": f.get("title"),
             "severity": f.get("severity"), "confidence": f.get("confidence"),
             "location": {"file": (f.get("evidence") or {}).get("file"), "line": (f.get("evidence") or {}).get("line"),
                          "package": f.get("parameter")},
             "detail": f} for f in findings if f.get("fingerprint")]
    res = _upsert(org_id, "dep", rows, repo_id, None, ref, origin)
    if complete:
        _close_missing(org_id, "dep", "repo_id=?", (repo_id,), res.keys())


def ingest_web(org_id: str, scan_id: str, target: str, findings: List[Dict]) -> None:
    host = (urlsplit(target or "").hostname or target or "").lower()[:300]
    rows = [{"key": f"{host}|{f['fingerprint']}", "check_id": f.get("check_id"), "engine": "web", "title": f.get("title"),
             "severity": f.get("severity"), "confidence": f.get("confidence"),
             "location": {"url": f.get("url"), "parameter": f.get("parameter")}, "detail": f}
            for f in findings if f.get("fingerprint")]
    _upsert(org_id, "web", rows, None, host, scan_id, "scan")


def ingest_web_safe(org_id: Optional[str], doc: Dict) -> None:
    """Called when a web scan completes; indexing never fails a scan."""
    if not org_id or doc.get("status") != "completed":
        return
    try:
        ingest_web(org_id, doc["id"], doc.get("target") or "", doc.get("findings") or [])
    except Exception:
        import logging
        logging.getLogger("cataphract.findings").exception("indexing web scan %s failed", doc.get("id"))
        return
    from .services import graph_service
    graph_service.refresh_for_web_scan(org_id, doc.get("target") or "")    # correlate with linked repositories (SI-S5)


def backfill(d=None) -> Dict[str, int]:
    """Index what existed before the index: each repository's stored code analysis, each repository's latest
    completed dependency scan, and each target's latest completed web scan. Idempotent."""
    out = {"code": 0, "dep": 0, "web": 0}
    # Migration 7 runs this with today's ingest code, which also writes the column migration 12 adds (idempotent).
    from . import db as _db
    (d or _db.database()).add_column("findings", "priority_score {FLOAT}")
    for r in store.q("SELECT id, org_id, intel, default_branch FROM repositories WHERE intel IS NOT NULL"):
        cf = (store.jload(r["intel"], {}) or {}).get("code_findings") or {}
        fs = cf.get("findings") or []
        if fs:
            ingest_code(r["org_id"], r["id"], fs, cf.get("commit") or "", "console", complete=False)
            out["code"] += len(fs)
    for r in store.q("""SELECT d.id, d.org_id, d.repo_id, d.doc FROM dep_scans d WHERE d.status='completed' AND d.created = (
                        SELECT MAX(e.created) FROM dep_scans e WHERE e.repo_id=d.repo_id AND e.org_id=d.org_id AND e.status='completed')"""):
        fs = (store.jload(r["doc"], {}) or {}).get("findings") or []
        if fs:
            ingest_deps(r["org_id"], r["repo_id"], fs, r["id"], "dep_scan", complete=False)
            out["dep"] += len(fs)
    for r in store.q("""SELECT s.id, s.org_id, s.target, s.doc FROM scans s WHERE s.status='completed' AND s.org_id IS NOT NULL
                        AND s.created = (SELECT MAX(t.created) FROM scans t WHERE t.org_id=s.org_id AND t.target=s.target
                        AND t.status='completed')"""):
        fs = (store.jload(r["doc"], {}) or {}).get("findings") or []
        if fs:
            ingest_web(r["org_id"], r["id"], r["target"], fs)
            out["web"] += len(fs)
    return out
