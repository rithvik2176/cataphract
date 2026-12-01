"""Public trust page and badge: honest status rules, no finding details in public, opt-in and revocable."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import assets, db, security, store, trust  # noqa: E402
from app.main import app  # noqa: E402


def setup_org(role="owner"):
    store.init()
    org, uid = store.new_id("org"), store.new_id("usr")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "Acme Ltd", time.time(), "{}"))
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, time.time()))
    a = assets.register(org, uid, "website", "Shop", "https://shop.trust.test")
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "t"))
    tc.headers[security.CSRF_HEADER] = "1"
    return org, a, tc


_SEQ = 0


def save_scan(org, asset_id, findings, age_days=1, status="completed", profile="advanced"):
    global _SEQ
    _SEQ += 1                      # distinct timestamps: scans saved in the same millisecond would tie on "latest"
    sid = store.new_id("scn")
    t = time.time() - age_days * 86400 + _SEQ * 0.01
    db.save({"id": sid, "target": "https://shop.trust.test/", "status": status, "created": t, "finished": t, "org_id": org,
             "asset_id": asset_id, "division": "web", "profile": profile, "findings": findings, "summary": {}})
    return sid


HIGH = {"id": "f1", "status": "confirmed", "severity": "high", "fingerprint": "fp-sqli", "title": "SQL injection in /search"}


def test_status_rules():
    org, a, _ = setup_org()
    assert trust.status(org, a["id"])["reason"] == "not_tested"
    save_scan(org, a["id"], [], age_days=40)
    assert trust.status(org, a["id"])["reason"] == "stale"
    save_scan(org, a["id"], [{**HIGH, "id": "f2", "status": "potential", "fingerprint": "x"}])
    assert trust.status(org, a["id"])["reason"] == "open_issues"          # unconfirmed high issues also block "verified"
    save_scan(org, a["id"], [{**HIGH, "id": "f3", "severity": "medium", "fingerprint": "m"}])
    assert trust.status(org, a["id"])["verified"] is True                  # medium and below don't
    save_scan(org, a["id"], [HIGH])
    assert trust.status(org, a["id"])["reason"] == "open_issues"
    # a retest that verified the fix closes it, and the retest scan itself is not treated as the latest full scan
    retest = save_scan(org, a["id"], [], age_days=0)
    store.x("""INSERT INTO finding_verifications (id, org_id, scan_id, finding_id, fingerprint, retest_scan_id, status, result,
               created, finished) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (store.new_id("ver"), org, "s", "f1", "fp-sqli", retest, "completed", "fixed", time.time(), time.time()))
    s = trust.status(org, a["id"])
    assert s["verified"] is True and s["profile"] == "advanced"
    save_scan(org, a["id"], [], age_days=0, status="failed")
    assert trust.status(org, a["id"])["reason"] == "incomplete"


def test_publish_page_and_badge_reveal_no_findings_and_can_be_revoked():
    org, a, tc = setup_org()
    save_scan(org, a["id"], [HIGH])
    r = tc.put(f"/api/assets/{a['id']}/trust", json={"enabled": True})
    assert r.status_code == 200 and r.json()["enabled"]
    token = r.json()["page_url"].rsplit("/", 1)[1]
    anon = TestClient(app)
    page = anon.get(f"/trust/{token}")
    assert page.status_code == 200 and "https://shop.trust.test" in page.text and "Not currently verified" in page.text
    assert "SQL injection" not in page.text and "/search" not in page.text and "Acme Ltd" in page.text
    svg = anon.get(f"/trust/{token}/badge.svg")
    assert svg.status_code == 200 and svg.headers["content-type"].startswith("image/svg+xml") and "not verified" in svg.text
    save_scan(org, a["id"], [])
    assert "verified " in anon.get(f"/trust/{token}/badge.svg").text and "not verified" not in anon.get(f"/trust/{token}/badge.svg").text
    assert tc.put(f"/api/assets/{a['id']}/trust", json={"enabled": False}).json()["enabled"] is False
    assert anon.get(f"/trust/{token}").status_code == 404 and anon.get(f"/trust/{token}/badge.svg").status_code == 404
    assert anon.get("/trust/<script>").status_code == 404


def test_only_admins_publish_and_other_orgs_cannot_touch_it():
    org, a, _ = setup_org()
    _, _, member = setup_org(role="member")
    assert member.put(f"/api/assets/{a['id']}/trust", json={"enabled": True}).status_code in (403, 404)
    org2, a2, viewer = setup_org(role="viewer")
    assert viewer.put(f"/api/assets/{a2['id']}/trust", json={"enabled": True}).status_code == 403
