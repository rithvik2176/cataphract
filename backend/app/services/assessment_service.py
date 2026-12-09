"""Assessments (SI-S3, C11): persistence and reads for the engine's per-finding assessments.

The engine computes assessments (cataphract_engine.assessment) on the worker, inside the code analysis, because that is
the only place the source tree exists: a snapshot is deleted as soon as its analysis ends. This module stores them:

  persist()  idempotent on inputs_hash (the tree, the finding, and every model and table version): an unchanged input
             adds no version. A changed one adds version n+1; history is kept. The latest verdict is mirrored into
             findings.exploitability for sorting and filtering. Never raises: an assessment failure never fails the
             analysis (persist_safe).
  latest(), history(), evidence()   tenancy-scoped reads (findings_service.resolve: another org's IDs are 404), gated
             on intel.reachability.

Evidence follows its finding: it is stored per (org, finding), content-addressed, and deleted with the finding.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Dict, List, Optional

from fastapi import HTTPException

from .. import entitlements, store
from . import findings_service

log = logging.getLogger("cataphract.assessment")
CAPABILITY = "intel.reachability"

EVIDENCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
  org_id TEXT NOT NULL, finding_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, claim TEXT NOT NULL,
  locator TEXT NOT NULL, excerpt TEXT, produced_by TEXT NOT NULL, engine TEXT, engine_version TEXT,
  derived_from TEXT NOT NULL DEFAULT '[]', verified INTEGER NOT NULL, created {FLOAT} NOT NULL,
  PRIMARY KEY (org_id, finding_id, id));
CREATE INDEX IF NOT EXISTS ix_evidence_finding ON evidence(org_id, finding_id)
"""
ASSESSMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_assessments (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, finding_id TEXT NOT NULL, version INTEGER NOT NULL, model_version TEXT NOT NULL,
  inputs_hash TEXT NOT NULL, doc TEXT NOT NULL, exploitability TEXT NOT NULL, reachability TEXT NOT NULL,
  priority_score {FLOAT}, tier TEXT, origin TEXT, computed_at {FLOAT} NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_assess ON finding_assessments(org_id, finding_id, version);
CREATE INDEX IF NOT EXISTS ix_assess_latest ON finding_assessments(org_id, finding_id, computed_at)
"""


# ------------------------------------------------------------------ write (worker)
def _latest_row(org_id: str, finding_id: str) -> Optional[Dict]:
    return store.q("SELECT * FROM finding_assessments WHERE org_id=? AND finding_id=? ORDER BY version DESC LIMIT 1",
                   (org_id, finding_id), one=True)


def priority_for(detail: Dict, doc: Dict, paths: Optional[List[Dict]] = None) -> Dict:
    """Prioritizer v2 (SI-S4) for a code finding with its assessment, against the cached threat feeds (no network),
    plus the path term (SI-S5) of the best attack path the finding is on."""
    from ..intel import _epss_cached, feeds
    from ..intel.priority import finding_cves, path_term, prioritize, tier_of
    cves = finding_cves(detail)
    p = prioritize(detail, feeds.kev_lookup(cves) if cves else {}, _epss_cached(cves) if cves else {}, None, doc)
    paths = sorted(paths or [], key=lambda x: (-path_term(x["severity"], x["status"]), x["path"]))
    score, reasons, tier = p["score"], list(p["reasons"]), p["tier"]
    if paths and tier is not None:
        best = paths[0]
        add = path_term(best["severity"], best["status"])
        if add > 0:
            score = round(min(100.0, score + add), 1)
            reasons.append(f"+{add:g} step in attack path “{best['title']}” ({best['status']}, {best['severity']})")
            tier = tier_of(score, bool(p.get("kev")), True)
    return {"score": score, "tier": tier, "reasons": reasons, "paths": paths[:10], "model": p.get("model")}


def _prev_paths(prev: Optional[Dict]) -> List[Dict]:
    return ((_doc(prev).get("priority") or {}).get("paths") or []) if prev else []


def _apply_priority(org_id: str, fid: str, doc: Dict, paths: Optional[List[Dict]] = None) -> Dict:
    row = store.q("SELECT detail FROM findings WHERE id=? AND org_id=?", (fid, org_id), one=True)
    pr = priority_for(store.jload(row["detail"], {}) if row else {}, doc, paths)
    store.x("UPDATE findings SET exploitability=?, tier=?, tier_reasons=?, priority_score=? WHERE id=? AND org_id=?",
            (doc["exploitability"]["verdict"], pr["tier"], json.dumps(pr["reasons"]), pr["score"], fid, org_id))
    return pr


def persist(org_id: str, assessments: List[Dict], ids_by_fingerprint: Dict[str, str], origin: str = "") -> Dict[str, int]:
    """Store the engine's assessments for indexed findings. Returns counts {stored, unchanged, skipped, errors}.
    Priority is recomputed for every assessed finding, changed or not: threat feeds move independently of the code."""
    out = {"stored": 0, "unchanged": 0, "skipped": 0, "errors": 0}
    now = time.time()
    for a in assessments or []:
        if "error" in a:
            out["errors"] += 1
            continue
        fid = ids_by_fingerprint.get(a.get("fingerprint") or "")
        if not fid:
            out["skipped"] += 1          # not indexed (outside the changed files, or no fingerprint)
            continue
        doc = a["assessment"]
        prev = _latest_row(org_id, fid)
        pdoc = _doc(prev) if prev else {}
        # unchanged: the same inputs, or the same inputs plus a runtime proof the correlator added (SI-S5)
        if prev and doc["inputs_hash"] in (prev["inputs_hash"], pdoc.get("base_inputs_hash")):
            pr = _apply_priority(org_id, fid, pdoc, _prev_paths(prev))
            if pr != pdoc.get("priority"):
                pdoc["priority"] = pr
                store.x("UPDATE finding_assessments SET doc=?, priority_score=?, tier=? WHERE id=?",
                        (json.dumps(pdoc), pr["score"], pr["tier"], prev["id"]))
            out["unchanged"] += 1
            continue
        version = (prev["version"] + 1) if prev else 1
        doc = {**doc, "finding_id": fid, "version": version, "computed_at": now}
        doc["priority"] = _apply_priority(org_id, fid, doc, _prev_paths(prev))
        try:
            _insert(org_id, fid, doc, origin, now)
        except Exception:      # a concurrent analysis stored this version first; its result is as good as ours
            out["unchanged"] += 1
            continue
        _store_evidence(org_id, fid, a.get("evidence") or [], now)
        out["stored"] += 1
    return out


def _insert(org_id: str, fid: str, doc: Dict, origin: str, now: float) -> None:
    store.x("""INSERT INTO finding_assessments (id, org_id, finding_id, version, model_version, inputs_hash, doc, exploitability,
               reachability, priority_score, tier, origin, computed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (store.new_id("asm"), org_id, fid, doc["version"], doc["model_version"], doc["inputs_hash"], json.dumps(doc),
             doc["exploitability"]["verdict"], doc["reachability"]["verdict"], doc["priority"]["score"],
             doc["priority"]["tier"], (origin or "")[:60] or None, now))


def _store_evidence(org_id: str, fid: str, items: List[Dict], now: float) -> None:
    for e in items:
        store.x("""INSERT INTO evidence (org_id, finding_id, id, kind, claim, locator, excerpt, produced_by, engine, engine_version,
                   derived_from, verified, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT (org_id, finding_id, id) DO NOTHING""",
                (org_id, fid, e["id"], e["kind"], e["claim"], json.dumps(e["locator"]), e.get("excerpt"), e["produced_by"],
                 e.get("engine"), e.get("engine_version"), json.dumps(e.get("derived_from") or []), int(bool(e.get("verified"))), now))


def reprioritize(org_id: str, fid: str, paths: List[Dict]) -> bool:
    """New attack-path memberships for an assessed finding (SI-S5): recompute its priority in place (no new version:
    the assessment did not change). True when the finding has an assessment."""
    prev = _latest_row(org_id, fid)
    if not prev:
        return False
    pdoc = _doc(prev)
    pr = _apply_priority(org_id, fid, pdoc, paths)
    if pr != pdoc.get("priority"):
        pdoc["priority"] = pr
        store.x("UPDATE finding_assessments SET doc=?, priority_score=?, tier=? WHERE id=?",
                (json.dumps(pdoc), pr["score"], pr["tier"], prev["id"]))
    return True


def apply_runtime_proof(org_id: str, fid: str, web: Dict) -> bool:
    """A confirmed web finding the correlator linked to this code finding (SI-S5, C7): the runtime-proof factor becomes
    `proven` and the decision table runs again. Stored as a new version whose inputs hash covers the web finding, with
    the analysis's own hash kept as base_inputs_hash, so a re-analysis of the same tree does not drop the proof."""
    import hashlib
    from cataphract_engine.exploit import decide
    prev = _latest_row(org_id, fid)
    if not prev:
        return False
    doc = _doc(prev)
    ex = doc.get("exploitability") or {}
    fx = dict(ex.get("factors") or {})
    if not fx or fx.get("runtime_proof") == "proven":
        return False
    fx["runtime_proof"] = "proven"
    verdict, _row = decide(fx)
    now = time.time()
    base = doc.get("base_inputs_hash") or prev["inputs_hash"]
    why = (f"A confirmed web finding ({web.get('check_id')} on {web.get('url')}"
           + (f", parameter '{web['parameter']}'" if web.get("parameter") else "") + ") exercises this code at runtime.")
    doc.update(version=prev["version"] + 1, computed_at=now, base_inputs_hash=base,
               inputs_hash=hashlib.sha256(f"{base}|runtime:{web.get('id')}".encode()).hexdigest(),
               runtime_proof={"web_finding": web.get("id"), "check_id": web.get("check_id"), "url": web.get("url")})
    doc["exploitability"] = {**ex, "verdict": verdict.verdict, "rule": verdict.rule, "factors": fx,
                             "why": ((ex.get("why") or "") + " " + why).strip()}
    conf = dict(doc.get("confidence") or {})
    if isinstance(conf.get("detection"), (int, float)):
        conf["detection"] = max(conf["detection"], 95)
    doc["confidence"] = conf
    doc["priority"] = _apply_priority(org_id, fid, doc, _prev_paths(prev))
    try:
        _insert(org_id, fid, doc, "correlation", now)
    except Exception:
        return False
    return True


def persist_safe(org_id: str, assessments: Optional[List[Dict]], ids_by_fingerprint: Dict[str, str], origin: str = "") -> Optional[Dict]:
    """Assessment never fails an analysis: errors are logged and the analysis goes on."""
    if not assessments:
        return None
    try:
        return persist(org_id, assessments, ids_by_fingerprint, origin)
    except Exception:
        log.exception("storing assessments failed (org %s, %s)", org_id, origin)
        return None


def delete_for_repo(org_id: str, repo_id: str) -> None:
    sub = "SELECT id FROM findings WHERE org_id=? AND repo_id=?"
    store.x(f"DELETE FROM evidence WHERE org_id=? AND finding_id IN ({sub})", (org_id, org_id, repo_id))
    store.x(f"DELETE FROM finding_assessments WHERE org_id=? AND finding_id IN ({sub})", (org_id, org_id, repo_id))


# ------------------------------------------------------------------ read
def allowed(org_id: str) -> bool:
    return entitlements.has(org_id, CAPABILITY)


def _finding(org_id: str, ident: str) -> Dict:
    findings_service.get(org_id, ident)          # 404 for other tenants, 402 when the finding's source is not in the plan
    row = findings_service.resolve(org_id, ident)
    if not allowed(org_id):
        raise HTTPException(402, "Assessments (reachability and exploitability) are not included in your plan. "
                                 "See Settings → Plan & usage.")
    return row


def _doc(row: Dict) -> Dict:
    return store.jload(row["doc"], {}) or {}


def latest(org_id: str, ident: str) -> Dict:
    f = _finding(org_id, ident)
    row = _latest_row(org_id, f["id"])
    if not row:
        raise HTTPException(404, "This finding has not been assessed yet: assessments are made when its code is analysed")
    return _doc(row)


def summary_for(org_id: str, finding_id: str) -> Optional[Dict]:
    """The short assessment the finding detail carries, or None (not assessed, or not in the plan)."""
    if not allowed(org_id):
        return None
    row = _latest_row(org_id, finding_id)
    if not row:
        return None
    d = _doc(row)
    return {"version": d.get("version"), "computed_at": d.get("computed_at"),
            "exploitability": {k: d["exploitability"].get(k) for k in ("verdict", "rule", "why")},
            "reachability": {k: d["reachability"].get(k) for k in ("verdict", "guards")},
            "confidence": d.get("confidence"), "priority": d.get("priority"),
            "explanation": {k: (d.get("explanation") or {}).get(k) for k in ("text", "citations", "produced_by")},
            "missing": len(d.get("missing") or [])}


def history(org_id: str, ident: str) -> List[Dict]:
    f = _finding(org_id, ident)
    rows = store.q("SELECT * FROM finding_assessments WHERE org_id=? AND finding_id=? ORDER BY version", (org_id, f["id"]))
    out, prev = [], None
    for r in rows:
        d = _doc(r)
        changes = {}
        if prev is not None:
            for key in ("exploitability", "reachability"):
                if prev[key]["verdict"] != d[key]["verdict"]:
                    changes[key] = {"from": prev[key]["verdict"], "to": d[key]["verdict"]}
            for key in ("detection", "assessment"):
                if prev["confidence"][key] != d["confidence"][key]:
                    changes[f"confidence.{key}"] = {"from": prev["confidence"][key], "to": d["confidence"][key]}
        out.append({"version": r["version"], "computed_at": r["computed_at"], "exploitability": r["exploitability"],
                    "reachability": r["reachability"], "inputs_hash": r["inputs_hash"], "changes": changes})
        prev = d
    return out


def evidence(org_id: str, ident: str) -> Dict:
    f = _finding(org_id, ident)
    row = _latest_row(org_id, f["id"])
    if not row:
        raise HTTPException(404, "This finding has not been assessed yet: assessments are made when its code is analysed")
    d = _doc(row)
    ids = list(d.get("evidence") or [])
    items: Dict[str, Dict] = {}
    for i in range(0, len(ids), 400):
        part = ids[i:i + 400]
        marks = ",".join("?" * len(part))
        for r in store.q(f"SELECT * FROM evidence WHERE org_id=? AND finding_id=? AND id IN ({marks})", (org_id, f["id"], *part)):
            items[r["id"]] = {"id": r["id"], "kind": r["kind"], "claim": r["claim"], "locator": store.jload(r["locator"], {}),
                              "excerpt": r["excerpt"], "produced_by": r["produced_by"], "engine": r["engine"],
                              "engine_version": r["engine_version"], "derived_from": store.jload(r["derived_from"], []),
                              "verified": bool(r["verified"])}
    _, _, no_trace = findings_service._hidden(org_id)
    ordered = [items[i] for i in ids if i in items]
    if no_trace:      # web.sast_deep gates step-by-step traces; the entry point, source and sink stay
        keep = {"source", "sink", "entrypoint", "guard", "credential", "pattern_match", "config", "absence"}
        hidden = sum(1 for e in ordered if e["kind"] not in keep)
        ordered = [e for e in ordered if e["kind"] in keep]
    else:
        hidden = 0
    return {"finding_id": f["id"], "version": d.get("version"), "items": ordered, "assumptions": d.get("assumptions") or [],
            "missing": d.get("missing") or [], **({"steps_hidden_by_plan": hidden} if hidden else {})}


__all__ = ["persist", "persist_safe", "delete_for_repo", "latest", "summary_for", "history", "evidence", "allowed"]
