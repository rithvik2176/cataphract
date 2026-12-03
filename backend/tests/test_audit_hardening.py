"""Post-merge audit fixes: admin-created accounts cannot be carried into other organizations, platform-admin addresses
cannot be claimed, password change, verified-domain scope for active testing, body size limit, report sandbox."""
import secrets
import sys
import time
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import assets, config, report, security, sso, store  # noqa: E402
from app.main import app  # noqa: E402


def pw():
    return "Pw-" + secrets.token_urlsafe(16)


def new_org(name="Org"):
    store.init()
    o = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (o, name, time.time(), "{}"))
    return o


def client_for(org, role="owner", email=None):
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)",
            (uid, email or f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, time.time()))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
    tc.headers[security.CSRF_HEADER] = "1"
    return tc, uid


def login(email, password):
    tc = TestClient(app)
    tc.headers[security.CSRF_HEADER] = "1"
    return tc, tc.post("/api/auth/login", json={"email": email, "password": password})


# ------------------------------------------------------------------ cross-tenant takeover through admin-created accounts
def test_admin_created_account_cannot_be_joined_to_another_org():
    org_a, org_b = new_org("A"), new_org("B")
    admin_a, _ = client_for(org_a)
    admin_b, _ = client_for(org_b)
    victim = f"alice-{secrets.token_hex(3)}@victim.test"
    known = pw()
    assert admin_a.post("/api/org/members", json={"email": victim, "role": "member", "password": known}).status_code == 200
    # Org B later tries to add the same person: refused, because org A's admin knows the account's password.
    r = admin_b.post("/api/org/members", json={"email": victim, "role": "admin"})
    assert r.status_code == 409 and "another organization" in r.json()["detail"]
    uid = store.q("SELECT id FROM users WHERE email=?", (victim,), one=True)["id"]
    assert not store.q("SELECT 1 AS x FROM memberships WHERE org_id=? AND user_id=?", (org_b, uid), one=True)
    # Changing the password does not release the account (the creating admin could do that themselves).
    tc, r = login(victim, known)
    assert r.status_code == 200
    assert tc.post("/api/auth/password", json={"current_password": known, "new_password": pw()}).status_code == 200
    assert admin_b.post("/api/org/members", json={"email": victim, "role": "member"}).status_code == 409
    # Nor can org B pull it in through SSO.
    with pytest.raises(sso.SsoError, match="managed by another organization"):
        sso.provision(org_b, {"email": victim}, "203.0.113.9")
    # The creating org itself can still manage its own account, and self-registered users can join any org.
    self_made = f"bob-{secrets.token_hex(3)}@lab.test"
    uid2 = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid2, self_made, "", "x", time.time()))
    assert admin_b.post("/api/org/members", json={"email": self_made, "role": "member"}).status_code == 200


def test_platform_admin_address_cannot_be_claimed(monkeypatch):
    org = new_org()
    admin, _ = client_for(org)
    reserved = f"ops-{secrets.token_hex(3)}@operator.test"
    monkeypatch.setattr(config, "PLATFORM_ADMINS", {reserved})
    monkeypatch.setattr(config, "OPEN_SIGNUP", True)
    # A customer admin cannot create the operator's account with a password they choose...
    r = admin.post("/api/org/members", json={"email": reserved, "role": "member", "password": pw()})
    assert r.status_code == 403
    assert store.q("SELECT 1 AS x FROM users WHERE email=?", (reserved,), one=True) is None
    # ...and open sign-up cannot register it either.
    tc = TestClient(app)
    tc.headers[security.CSRF_HEADER] = "1"
    assert tc.post("/api/auth/register", json={"email": reserved, "password": pw()}).status_code == 403
    # An existing platform operator can create it.
    op_org = new_org("Ops")
    op, _ = client_for(op_org, email=f"root-{secrets.token_hex(3)}@operator.test")
    monkeypatch.setattr(config, "PLATFORM_ADMINS", {reserved, store.q(
        "SELECT u.email FROM users u JOIN memberships m ON m.user_id=u.id WHERE m.org_id=?", (op_org,), one=True)["email"]})
    assert op.post("/api/org/members", json={"email": reserved, "role": "member", "password": pw()}).status_code == 200


# ------------------------------------------------------------------ password change
def test_password_change_rotates_sessions():
    org = new_org()
    admin, _ = client_for(org)
    email, first = f"carol-{secrets.token_hex(3)}@lab.test", pw()
    assert admin.post("/api/org/members", json={"email": email, "role": "member", "password": first}).status_code == 200
    s1, r = login(email, first)
    s2, r2 = login(email, first)
    assert r.status_code == r2.status_code == 200
    assert s1.post("/api/auth/password", json={"current_password": "wrong-" + first, "new_password": pw()}).status_code == 400
    assert s1.post("/api/auth/password", json={"current_password": first, "new_password": "short"}).status_code == 400
    second = pw()
    assert s1.post("/api/auth/password", json={"current_password": first, "new_password": second}).status_code == 200
    assert s1.get("/api/org/members").status_code == 200          # this session was replaced and keeps working
    assert s2.get("/api/org/members").status_code == 401          # other sessions are signed out
    assert login(email, first)[1].status_code == 401
    assert login(email, second)[1].status_code == 200


# ------------------------------------------------------------------ scope: active testing needs a verified domain
def test_active_testing_requires_a_verified_domain(monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_VERIFIED_TARGETS", True)
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    org = new_org()
    with pytest.raises(HTTPException) as e:
        assets.require_verified_target(org, "https://shop.example.com/", "advanced_web_scan")
    assert e.value.status_code == 403 and "Verify the domain" in e.value.detail
    assets.require_verified_target(org, "https://shop.example.com/", "passive_scan")        # passive needs no proof
    store.x("INSERT INTO asm_domains (id, org_id, domain, token, verified, created) VALUES (?,?,?,?,?,?)",
            (store.new_id("dom"), org, "example.com", "t", 0, time.time()))
    with pytest.raises(HTTPException):                                                       # added but not verified
        assets.require_verified_target(org, "https://shop.example.com/", "advanced_web_scan")
    store.x("UPDATE asm_domains SET verified=1 WHERE org_id=?", (org,))
    assets.require_verified_target(org, "https://shop.example.com/", "advanced_web_scan")   # subdomain of verified
    assets.require_verified_target(org, "https://example.com:8443/x", "api_scan")
    with pytest.raises(HTTPException):
        assets.require_verified_target(org, "https://notexample.com/", "advanced_web_scan")  # suffix is not a subdomain
    other = new_org("Other")
    with pytest.raises(HTTPException):                                                       # verification is per org
        assets.require_verified_target(other, "https://shop.example.com/", "advanced_web_scan")
    with pytest.raises(HTTPException):                                                       # default op is treated as active
        assets.resolve_for_scan(other, "u", "website", "https://shop.example.com/")


def test_scan_api_refuses_unverified_active_scan(monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_VERIFIED_TARGETS", True)
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    import app.main as main
    async def no_dns(url):
        return {}
    monkeypatch.setattr(main, "validate_url", no_dns)
    org = new_org()
    tc, _ = client_for(org)
    r = tc.post("/api/scans", json={"target": "https://unverified.example.org/", "authorized": True, "profile": "advanced"})
    assert r.status_code == 403
    assert store.q("SELECT 1 AS x FROM scans WHERE org_id=?", (org,), one=True) is None


def test_lab_targets_exempt_only_on_development_instances(monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_VERIFIED_TARGETS", True)
    org = new_org()
    monkeypatch.setattr(config, "ALLOW_PRIVATE", True)
    assets.require_verified_target(org, "http://127.0.0.1:8099/", "advanced_web_scan")
    assets.require_verified_target(org, "http://shop.test/", "advanced_web_scan")
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    with pytest.raises(HTTPException):
        assets.require_verified_target(org, "http://127.0.0.1:8099/", "advanced_web_scan")


# ------------------------------------------------------------------ resource limits and report hardening
def test_oversized_bodies_are_refused_before_parsing():
    tc = TestClient(app)
    tc.headers[security.CSRF_HEADER] = "1"
    big = b"x" * (9 * 1024 * 1024)
    assert tc.post("/api/auth/login", content=big, headers={"content-type": "application/json"}).status_code == 413
    assert tc.post("/api/billing/stripe/webhook", content=b"x" * 1_100_000).status_code == 413
    assert tc.post("/api/auth/login", content=b"{}", headers={"content-type": "application/json", "content-length": "abc"}).status_code in (400, 422)


def test_repository_analysis_counts_as_an_expensive_start(monkeypatch):
    from types import SimpleNamespace
    from app import deploy
    p = SimpleNamespace(org_id="org_x_" + secrets.token_hex(3))
    calls = []
    monkeypatch.setattr(deploy._starts, "check", lambda key: calls.append(key) or True)
    req = SimpleNamespace(url=SimpleNamespace(path="/api/repos/rep_1/analyze"), method="POST", headers={}, client=None)
    deploy.rate_limited(req, p)
    assert calls == ["starts:" + p.org_id]


def test_report_is_sandboxed_and_links_only_http_references():
    doc = {"id": "s1", "target": "https://x.test/", "status": "completed", "summary": {}, "config": {"max_depth": 1, "max_pages": 1,
           "max_requests": 1, "submit_forms": False}, "findings": [
        {"id": "1", "check_id": "A06-SCA", "owasp": "A06", "severity": "high", "status": "potential", "title": "t", "description": "d",
         "url": "https://x.test/", "parameter": None, "cvss_score": None, "cvss_vector": "", "confidence": "firm", "cwe": None,
         "references": ["javascript:alert(document.domain)", "https://osv.dev/vulnerability/GHSA-1"]}]}
    out = report.to_html(doc)
    assert "href='javascript:" not in out and "<li>javascript:alert(document.domain)</li>" in out
    assert "href='https://osv.dev/vulnerability/GHSA-1'" in out
    org = new_org()
    tc, _ = client_for(org)
    from app import db
    sid = store.new_id("scn")
    db.save({**doc, "id": sid, "org_id": org, "created": time.time(), "findings": doc["findings"]})
    r = tc.get(f"/api/scans/{sid}/report.html")
    assert r.status_code == 200 and "sandbox allow-scripts allow-modals" in r.headers["content-security-policy"]
    assert "allow-same-origin" not in r.headers["content-security-policy"]


def test_hot_tables_are_indexed():
    store.init()
    d = store.db.database()
    if d.dialect == "postgres":
        names = {r["indexname"] for r in d.query("SELECT indexname FROM pg_indexes WHERE tablename IN ('scans','audit','sessions','memberships')")}
    else:
        names = {r["name"] for r in d.query("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"ix_scans_org", "ix_audit_org", "ix_sessions_expires", "ix_memberships_user"} <= names
