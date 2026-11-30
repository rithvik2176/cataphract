"""Agency mode, white-label branding and executive reports."""
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import agency, config, db, entitlements, report, security, store  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ScanConfig  # noqa: E402


@pytest.fixture()
def agency_org(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    o = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (o, "Pixel Agency", time.time(), "{}"))
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (o, uid, "owner", time.time()))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, o, "127.0.0.1", "pytest"))
    tc.headers[security.CSRF_HEADER] = "1"
    return o, uid, tc


def test_clients_are_separate_orgs_with_inherited_branding(agency_org):
    o, uid, tc = agency_org
    assert tc.post("/api/agency/clients", json={"name": "Client A"}).status_code == 402       # Enterprise only
    entitlements.set_subscription(o, "web:enterprise", "active", provider="manual")
    c = tc.post("/api/agency/clients", json={"name": "Client A"}).json()
    assert store.q("SELECT role FROM memberships WHERE org_id=? AND user_id=?", (c["id"], uid), one=True)["role"] == "owner"
    assert entitlements.subscription(c["id"])["status"] == "free"                              # separate billing
    with pytest.raises(HTTPException):
        agency.create_client(c["id"], uid, "nested")                                            # clients cannot be agencies
    lst = tc.get("/api/agency/clients").json()
    assert [x["name"] for x in lst] == ["Client A"] and lst[0]["your_role"] == "owner"
    assert tc.put("/api/org/branding", json={"name": "Pixel", "color": "red"}).status_code == 400
    assert tc.put("/api/org/branding", json={"name": "Pixel Security", "color": "#7a1f3d", "footer": "Pixel Security · audit@pixel.test"}).status_code == 200
    b = agency.brand_for(c["id"])                                                               # client inherits the agency brand
    assert b["name"] == "Pixel Security"
    doc = {"id": "s", "target": "https://client.test/", "status": "completed", "summary": {"grade": "B"}, "findings": [], "modules": [], "config": ScanConfig().redacted()}
    h = report.to_html(doc, brand=b)
    assert "Pixel Security" in h and "#7a1f3d" in h and "audit@pixel.test" in h
    assert "Pixel" not in report.to_html(doc)                                                     # unbranded otherwise


def test_executive_report(agency_org):
    o, uid, tc = agency_org
    assert tc.get("/api/reports/executive").status_code == 402
    entitlements.set_subscription(o, "web:professional", "active", provider="manual")
    a = store.new_id("ast")
    store.x("""INSERT INTO assets (id, org_id, division, kind, name, target, origin, attested_by, attested_at, created)
               VALUES (?,?,?,?,?,?,?,?,?,?)""", (a, o, "web", "website", "Shop", "https://shop.test/", "https://shop.test", uid, time.time(), time.time()))
    db.save({"id": store.new_id("scn"), "target": "https://shop.test/", "status": "completed", "created": time.time(), "org_id": o, "asset_id": a,
             "kind": "web", "summary": {}, "findings": [{"id": "1", "fingerprint": "f1", "severity": "critical", "status": "confirmed",
                                                         "title": "SQL injection <script>", "impact": "Database read"}]})
    r = tc.get("/api/reports/executive").json()
    assert r["posture"]["critical_unresolved"] == 1 and r["top_risks"][0]["title"].startswith("SQL injection")
    assert any("critical" in x for x in r["recommendations"]) and any("monitoring" in x for x in r["recommendations"])
    h = tc.get("/api/reports/executive?fmt=html")
    assert h.status_code == 200 and "attachment" in h.headers["content-disposition"]
    assert "<script>" not in h.text and "not a certification" in h.text
