"""Security posture score: formula, saturation, resistance to gaming, fixed/accepted exclusion, importance weighting."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import assets, db, posture, store  # noqa: E402

W = posture.DEFAULTS


def f(fid, sev="critical", status="confirmed", **kw):
    return {"id": fid, "fingerprint": "fp_" + fid, "severity": sev, "status": status, **kw}


def test_formula_reference_points():
    assert posture.asset_score([], W) == 100.0
    assert posture.asset_score([f("a")], W) == 77.9                     # one confirmed critical
    assert posture.asset_score([f(str(i)) for i in range(5)], W) == 28.7
    assert posture.asset_score([f("a", status="potential")], W) > posture.asset_score([f("a")], W)
    kev = f("a", intel={"tier": "P1"})
    assert posture.asset_score([kev], W) < posture.asset_score([f("a")], W)
    assert posture.asset_score([f("a")], W, proven_ids={"a"}) < posture.asset_score([f("a")], W)


def test_duplicates_do_not_count_twice():
    one = [f("a")]
    assert posture.asset_score(one * 10, W) == posture.asset_score(one, W)


def _org_with_scans(importances, findings_per_scan, repeat=1):
    store.init()
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "P", time.time(), "{}"))
    for i, imp in enumerate(importances):
        a = assets.register(org, "u", "website", f"site{i}", f"https://s{i}.example.test/", imp)
        for k in range(repeat):
            db.save({"id": store.new_id("scn"), "target": a["target"], "status": "completed", "created": time.time() + k, "org_id": org,
                     "asset_id": a["id"], "kind": "web", "summary": {}, "findings": findings_per_scan[i]})
    return org


def test_more_scans_do_not_change_the_score():
    fs = [[f("x1"), f("x2", "high")]]
    a = posture.compute(_org_with_scans(["medium"], fs, repeat=1))["overall"]
    b = posture.compute(_org_with_scans(["medium"], fs, repeat=5))["overall"]
    assert a == b


def test_importance_weighting_and_fixed_exclusion():
    org = _org_with_scans(["critical", "low"], [[f("c1")], []])
    s = posture.compute(org)
    assert s["lenses"]["web"] < (77.9 + 100) / 2                      # the important, vulnerable asset weighs more
    assert s["critical_unresolved"] == 1
    store.x("""INSERT INTO finding_verifications (id, org_id, scan_id, finding_id, fingerprint, status, result, created)
               VALUES (?,?,?,?,?,?,?,?)""", (store.new_id("ver"), org, "s", "c1", "fp_c1", "completed", "fixed", time.time()))
    s2 = posture.compute(org)
    assert s2["overall"] == 100.0 and s2["critical_unresolved"] == 0 and s2["verified_fixed"] == 1
    assert s2["trend"] and s2["trend"][-1]["overall"] == 100.0           # daily history recorded (same day: upserted)
    assert posture.compute(store.new_id("org"))["overall"] is None       # no assets: no score, not a perfect score
