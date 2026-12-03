"""Organization API keys and the CI gate: hashing, allow-list, plan gating, revocation, gate verdicts."""
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import api_keys, config, db, entitlements, security, store  # noqa: E402
from app.main import app  # noqa: E402


def owner_client(org):
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "owner", time.time()))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
    tc.headers[security.CSRF_HEADER] = "1"
    return tc


@pytest.fixture()
def org(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    o = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (o, "K", time.time(), "{}"))
    return o


def test_keys_need_enterprise_and_are_hashed(org):
    tc = owner_client(org)
    assert tc.post("/api/org/api-keys", json={"name": "ci"}).status_code == 402
    entitlements.set_subscription(org, "web:enterprise", "active", provider="manual")
    r = tc.post("/api/org/api-keys", json={"name": "ci"})
    assert r.status_code == 201
    key = r.json()["key"]
    row = store.q("SELECT secret_hash FROM api_keys WHERE id=?", (r.json()["id"],), one=True)
    # only the hash is stored. The secret is token_urlsafe and may itself contain "_", so parse the key with the
    # app's own format instead of splitting on "_" (which made this check compare a fragment, sometimes one character).
    import hashlib
    from app.api_keys import KEY_RX
    m = KEY_RX.match(key)
    assert m and m.group(1) == r.json()["id"]
    secret = m.group(2)
    assert secret not in row["secret_hash"] and row["secret_hash"] == hashlib.sha256(secret.encode()).hexdigest()
    assert "key" not in tc.get("/api/org/api-keys").json()[0]


def test_key_allow_list_csrf_exemption_and_revocation(org, monkeypatch):
    entitlements.set_subscription(org, "web:enterprise", "active", provider="manual")
    owner = owner_client(org)
    k = owner.post("/api/org/api-keys", json={"name": "ci"}).json()
    ci = TestClient(app)                                   # no cookies, no CSRF header: bearer only
    h = {"Authorization": f"Bearer {k['key']}"}
    assert ci.get("/api/scans", headers=h).status_code == 200
    assert ci.get("/api/org/members", headers=h).status_code == 403                 # outside the allow-list
    assert ci.post("/api/org/api-keys", json={"name": "x"}, headers=h).status_code == 403
    assert ci.get("/api/scans", headers={"Authorization": f"Bearer {k['key']}x"}).status_code == 401
    entitlements.set_subscription(org, "web:professional", "active", provider="manual")
    assert ci.get("/api/scans", headers=h).status_code == 401                       # plan lost CI/CD: key stops working
    entitlements.set_subscription(org, "web:enterprise", "active", provider="manual")
    assert owner.delete(f"/api/org/api-keys/{k['id']}").status_code == 200
    assert ci.get("/api/scans", headers=h).status_code == 401                       # revoked


def test_gate_verdicts(org):
    sid = store.new_id("scn")
    db.save({"id": sid, "target": "https://x.test/", "status": "completed", "created": time.time(), "org_id": org, "summary": {},
             "findings": [{"id": "1", "severity": "medium", "status": "confirmed", "title": "m"},
                          {"id": "2", "severity": "high", "status": "potential", "title": "h"},
                          {"id": "3", "severity": "critical", "status": "informational", "title": "ignored"}]})
    doc = db.get(sid, org)
    assert api_keys.evaluate(doc, "critical")["passed"] is True
    g = api_keys.evaluate(doc, "high")
    assert g["passed"] is False and [b["id"] for b in g["blocking"]] == ["2"] and g["counts"]["critical"] == 0
    assert api_keys.evaluate({**doc, "status": "running"}, "critical")["passed"] is False       # unfinished never passes
    assert api_keys.evaluate({**doc, "status": "failed"}, "critical")["passed"] is False
    with pytest.raises(HTTPException):
        api_keys.evaluate(doc, "severe")
    tc = owner_client(org)
    assert tc.get(f"/api/ci/scans/{sid}/gate?fail_on=medium").json()["passed"] is False


def test_sarif_report(org):
    import json as _json
    from app import report
    doc = {"id": "s1", "target": "https://x.test/", "findings": [
        {"id": "1", "fingerprint": "fp1", "check_id": "A05-SQLI", "owasp": "A05", "cwe": "CWE-89", "severity": "critical", "status": "confirmed",
         "title": "SQL injection", "url": "https://x.test/p?id=1", "parameter": "id", "cvss_score": 9.8, "references": ["https://owasp.org/x"]},
        {"id": "2", "fingerprint": "fp2", "check_id": "A05-SQLI", "owasp": "A05", "severity": "high", "status": "potential", "title": "SQLi 2"},
        {"id": "3", "check_id": "A02-HDR", "severity": "low", "status": "informational", "title": "not exported"}]}
    s = _json.loads(report.to_sarif(doc))
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and len(run["tool"]["driver"]["rules"]) == 1 and len(run["results"]) == 2
    r0 = run["results"][0]
    assert r0["level"] == "error" and r0["partialFingerprints"]["cataphract/v1"] == "fp1" and "[verified]" in r0["message"]["text"]
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "9.8"
