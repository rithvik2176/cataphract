"""Security posture score: one number per organization and per lens (web, API, cloud, AI, identity), 0-100.

Formula (documented on the dashboard and in ARCHITECTURE.md; weights are configurable by a platform admin through
the catalog's optional "posture" section):

  For every OPEN finding in the LATEST completed assessment of each asset:
      r = severity_weight × exploitability × confidence × exposure
        severity_weight  critical 10 · high 6 · medium 3 · low 1 · info 0
        exploitability   priority tier from threat intelligence P1 1.6 · P2 1.3 · P3 1.0 · P4 0.8 (no tier: 1.0);
                         ×1.25 more if it was re-exploited in a proven attack path
        confidence       confirmed 1.0 · potential 0.6
        exposure         publicly reachable cloud resource 1.2, otherwise 1.0
      findings that a retest verified as fixed, or that are risk-accepted in monitoring, do not count
  asset score  = 100 × exp(−Σr / K)      (K = 40: one confirmed critical ≈ 78, five ≈ 29)
  lens score   = average of its assets' scores weighted by business importance (low 0.6 · medium 1 · high 1.3 · critical 1.6)
  overall      = average of the lens scores of divisions that have assets, weighted by their asset counts

Why it cannot be gamed by scanning more: only the latest assessment per asset counts, duplicates collapse by stable
fingerprint, and the per-asset exponential saturates, so neither re-running scans nor splitting findings moves it.
"""
from __future__ import annotations

import json
import math
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import db, store

DEFAULTS = {"severity": {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0},
            "tier": {"P1": 1.6, "P2": 1.3, "P3": 1.0, "P4": 0.8}, "proven_path": 1.25,
            "confidence": {"confirmed": 1.0, "potential": 0.6}, "public_exposure": 1.2, "k": 40,
            "importance": {"low": 0.6, "medium": 1.0, "high": 1.3, "critical": 1.6}}
SCHEMA = """
CREATE TABLE IF NOT EXISTS posture_history (
  org_id TEXT NOT NULL, day TEXT NOT NULL, overall REAL, lenses TEXT NOT NULL, ts {FLOAT} NOT NULL,
  PRIMARY KEY (org_id, day))
"""
LENSES = ("web", "api", "cloud", "ai", "identity")


def init():
    db.database().script(SCHEMA)


def weights() -> Dict:
    from . import catalog
    w = json.loads(json.dumps(DEFAULTS))
    for k, v in ((catalog.current().get("posture") or {})).items():
        if isinstance(v, dict) and isinstance(w.get(k), dict):
            w[k].update({kk: float(vv) for kk, vv in v.items() if kk in w[k]})
        elif k in w and isinstance(v, (int, float)):
            w[k] = float(v)
    return w


def finding_risk(f: Dict, w: Dict, proven_ids: set = frozenset()) -> float:
    if f.get("status") not in ("confirmed", "potential"):
        return 0.0
    tier = ((f.get("intel") or {}).get("tier"))
    r = w["severity"].get(f.get("severity") or "info", 0) * w["tier"].get(tier, 1.0) * w["confidence"].get(f["status"], 0.6)
    if f.get("id") in proven_ids:
        r *= w["proven_path"]
    if f.get("public"):
        r *= w["public_exposure"]
    return r


def asset_score(findings: List[Dict], w: Dict, proven_ids: set = frozenset()) -> float:
    seen, total = set(), 0.0
    for f in findings:
        key = f.get("fingerprint") or f.get("id")
        if key in seen:
            continue
        seen.add(key)
        total += finding_risk(f, w, proven_ids)
    return round(100 * math.exp(-total / w["k"]), 1)


def _closed_fingerprints(org_id: str) -> set:
    fixed = {r["fingerprint"] for r in store.q("""SELECT fingerprint FROM finding_verifications v WHERE org_id=? AND result='fixed'
                 AND created = (SELECT MAX(created) FROM finding_verifications x WHERE x.org_id=v.org_id AND x.fingerprint=v.fingerprint)""",
                                              (org_id,))}
    accepted = {r["fingerprint"] for r in store.q("SELECT fingerprint FROM finding_state WHERE org_id=? AND status='accepted'", (org_id,))}
    return fixed | accepted


def compute(org_id: str) -> Dict:
    from . import assets
    w = weights()
    closed = _closed_fingerprints(org_id)
    by_asset = {a["id"]: a for a in assets.list_assets(org_id)}
    lens: Dict[str, List] = {k: [] for k in LENSES}
    critical_open, latest_ids = 0, []
    seen_assets = set()
    for r in db.database().query("SELECT id, asset_id FROM scans WHERE org_id=? AND status='completed' AND asset_id IS NOT NULL "
                                 "ORDER BY created DESC", (org_id,)):
        if r["asset_id"] in seen_assets or r["asset_id"] not in by_asset:
            continue
        seen_assets.add(r["asset_id"])
        doc = db.get(r["id"], org_id) or {}
        latest_ids.append(r["id"])
        a = by_asset[r["asset_id"]]
        open_f = [f for f in doc.get("findings", []) if f.get("status") in ("confirmed", "potential") and f.get("fingerprint") not in closed]
        proven = set()
        pt = store.q("SELECT doc FROM pentests WHERE org_id=? AND scan_id=? AND status='completed' ORDER BY finished DESC LIMIT 1",
                     (org_id, r["id"]), one=True)
        for p in (store.jload(pt["doc"], {}) if pt else {}).get("paths", []):
            if p.get("status") == "proven":
                proven.add((p.get("entry") or {}).get("finding_id"))
        imp = w["importance"].get(a["business_importance"], 1.0)
        lname = {"api": "api", "llm": "ai"}.get(doc.get("kind"), "web")
        lens[lname].append((asset_score(open_f, w, proven), imp))
        ident = [f for f in open_f if f.get("owasp") in ("A07",) or "AUTH" in (f.get("check_id") or "")]
        if ident:
            lens["identity"].append((asset_score(ident, w, proven), imp))
        critical_open += sum(1 for f in open_f if f.get("severity") == "critical")
    for r in store.q("SELECT asset_id, doc FROM cloud_assessments WHERE org_id=? AND status='completed' ORDER BY finished DESC", (org_id,)):
        if r["asset_id"] in seen_assets or r["asset_id"] not in by_asset:
            continue
        seen_assets.add(r["asset_id"])
        doc = store.jload(r["doc"], {})
        open_f = [f for f in doc.get("findings", []) if f.get("fingerprint") not in closed]
        imp = w["importance"].get(by_asset[r["asset_id"]]["business_importance"], 1.0)
        lens["cloud"].append((asset_score(open_f, w), imp))
        iam = [f for f in open_f if f.get("category") == "iam" or f.get("service") == "iam"]
        if iam:
            lens["identity"].append((asset_score(iam, w), imp))
        critical_open += sum(1 for f in open_f if f.get("severity") == "critical")

    def avg(items):
        tw = sum(i for _, i in items)
        return round(sum(s * i for s, i in items) / tw, 1) if tw else None
    scores = {k: avg(v) for k, v in lens.items()}
    divs = [(scores[k], len(lens[k])) for k in ("web", "api", "cloud", "ai") if scores[k] is not None]
    overall = round(sum(s * n for s, n in divs) / sum(n for _, n in divs), 1) if divs else None
    now = time.time()
    new_7d = store.q("SELECT COUNT(*) AS n FROM finding_state WHERE org_id=? AND first_seen>=? AND status='open'",
                     (org_id, now - 7 * 86400), one=True)["n"]
    fixed_30d = store.q("SELECT COUNT(*) AS n FROM finding_state WHERE org_id=? AND status='fixed' AND fixed_at>=?",
                        (org_id, now - 30 * 86400), one=True)["n"]
    verified_fixed = store.q("SELECT COUNT(DISTINCT fingerprint) AS n FROM finding_verifications WHERE org_id=? AND result='fixed'",
                             (org_id,), one=True)["n"]
    out = {"overall": overall, "lenses": scores, "assets_counted": {k: len(v) for k, v in lens.items()},
           "critical_unresolved": critical_open, "new_last_7d": new_7d, "fixed_last_30d": fixed_30d, "verified_fixed": verified_fixed,
           "weights": w, "computed": now}
    record(org_id, out)
    out["trend"] = trend(org_id)
    return out


def record(org_id: str, s: Dict):
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    store.x("""INSERT INTO posture_history (org_id, day, overall, lenses, ts) VALUES (?,?,?,?,?)
               ON CONFLICT (org_id, day) DO UPDATE SET overall=excluded.overall, lenses=excluded.lenses, ts=excluded.ts""",
            (org_id, day, s["overall"], json.dumps(s["lenses"]), time.time()))


def trend(org_id: str, days: int = 90) -> List[Dict]:
    return [{"day": r["day"], "overall": r["overall"], "lenses": store.jload(r["lenses"], {})}
            for r in store.q("SELECT day, overall, lenses FROM posture_history WHERE org_id=? ORDER BY day DESC LIMIT ?", (org_id, days))][::-1]


def snapshot_all():
    """Daily history even when nobody opens the dashboard (called from the scheduler)."""
    for r in store.q("SELECT id FROM orgs"):
        try:
            compute(r["id"])
        except Exception:
            continue
