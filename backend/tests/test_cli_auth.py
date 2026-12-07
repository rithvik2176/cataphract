"""Phase 4A: CLI device authorization, personal tokens, scopes, revocation and the /api/v1 boundary."""
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import api_v1, cli_auth, config, entitlements, migrations, security, store  # noqa: E402
from app.main import app  # noqa: E402


def make_org(name="Acme"):
    store.init()
    o = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (o, name, time.time(), "{}"))
    return o


def member(org, role="owner", method="password"):
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, time.time()))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest", method))
    tc.headers[security.CSRF_HEADER] = "1"
    return uid, tc


def cli():
    c = TestClient(app)
    c.headers[security.CSRF_HEADER] = "1"  # the CLI sends it on its unauthenticated POSTs
    return c


def login(console, scopes=("read", "scan")):
    """Run the whole device flow; returns the token response."""
    c = cli()
    start = c.post("/api/v1/auth/device", json={"client": "cataphract-cli", "version": "0.1.0", "hostname": "dev-laptop", "os": "linux"}).json()
    assert console.post(f"/api/v1/auth/device/{start['user_code']}/approve", json={"scopes": list(scopes)}).status_code == 200
    r = c.post("/api/v1/auth/token", json={"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": start["device_code"]})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


def test_migration_4_creates_cli_tables():
    store.init()
    assert 4 in migrations.applied()
    from app import db
    for t in ("cli_device_codes", "cli_devices", "cli_tokens"):
        assert db.database().columns(t)


def test_device_flow_end_to_end_and_codes_are_single_use():
    org = make_org()
    uid, console = member(org, "admin")
    c = cli()
    start = c.post("/api/v1/auth/device", json={"hostname": "dev-laptop"}).json()
    assert set(start) >= {"device_code", "user_code", "verification_uri", "verification_uri_complete", "interval", "expires_in"}
    assert start["verification_uri_complete"].endswith("/#/device?code=" + start["user_code"])
    grant = {"grant_type": "device_code", "device_code": start["device_code"]}
    r = c.post("/api/v1/auth/token", json=grant)
    assert r.status_code == 400 and r.json()["error"] == "authorization_pending"
    assert c.post("/api/v1/auth/token", json=grant).json()["error"] == "slow_down"     # RFC 8628: polled too fast
    info = console.get(f"/api/v1/auth/device/{start['user_code'].replace('-', '').lower()}").json()  # tolerant of typing
    assert info["hostname"] == "dev-laptop" and info["available_scopes"] == ["read", "scan", "remediate", "approve"]
    assert console.post(f"/api/v1/auth/device/{start['user_code']}/approve", json={"scopes": ["scan"]}).json()["scopes"] == ["read", "scan"]
    assert console.post(f"/api/v1/auth/device/{start['user_code']}/approve", json={"scopes": ["scan"]}).status_code == 404  # used
    tok = c.post("/api/v1/auth/token", json=grant).json()
    assert tok["access_token"].startswith("ctpa_") and tok["refresh_token"].startswith("ctpr_")
    assert tok["org"]["id"] == org and tok["scopes"] == ["read", "scan"]
    assert c.post("/api/v1/auth/token", json=grant).json()["error"] == "invalid_grant"   # exchanged once only
    me = cli().get("/api/v1/auth/whoami", headers=bearer(tok["access_token"])).json()
    assert me["user"]["id"] == uid and me["auth_method"] == "cli" and me["scopes"] == ["read", "scan"]
    row = store.q("SELECT secret_hash FROM cli_tokens WHERE kind='access'", one=True)
    assert tok["access_token"].split("_", 2)[2] not in json.dumps(row)                # only hashes at rest
    audit = [a["action"] for a in store.audit_list(org)]
    assert "cli.device_approved" in audit


def test_denied_and_expired_codes():
    org = make_org()
    _, console = member(org, "admin")
    c = cli()
    s = c.post("/api/v1/auth/device", json={}).json()
    assert console.post(f"/api/v1/auth/device/{s['user_code']}/deny").json()["status"] == "denied"
    assert c.post("/api/v1/auth/token", json={"grant_type": "device_code", "device_code": s["device_code"]}).json()["error"] == "access_denied"
    s2 = c.post("/api/v1/auth/device", json={}).json()
    store.x("UPDATE cli_device_codes SET expires=? WHERE user_code=?", (time.time() - 1, s2["user_code"]))
    assert console.post(f"/api/v1/auth/device/{s2['user_code']}/approve", json={}).status_code == 404
    assert c.post("/api/v1/auth/token", json={"grant_type": "device_code", "device_code": s2["device_code"]}).json()["error"] == "expired_token"


def test_scopes_never_exceed_the_role():
    org = make_org()
    _, viewer = member(org, "viewer")
    s = cli().post("/api/v1/auth/device", json={}).json()
    r = viewer.post(f"/api/v1/auth/device/{s['user_code']}/approve", json={"scopes": ["scan"]})
    assert r.status_code == 400 and "viewer" in r.json()["detail"]
    assert viewer.post(f"/api/v1/auth/device/{s['user_code']}/approve", json={"scopes": ["bogus"]}).status_code == 400
    assert viewer.post(f"/api/v1/auth/device/{s['user_code']}/approve", json={"scopes": ["read"]}).status_code == 200


def test_cli_tokens_only_reach_the_v1_api_and_cannot_approve_devices():
    org = make_org()
    _, console = member(org, "owner")
    tok = login(console, ("read", "scan", "remediate", "approve"))["access_token"]
    c = cli()
    assert c.get("/api/scans", headers=bearer(tok)).status_code == 403          # console API refuses CLI tokens
    assert c.get("/api/org/members", headers=bearer(tok)).status_code == 403
    assert c.get("/api/me/cli-devices", headers=bearer(tok)).status_code == 403
    s = cli().post("/api/v1/auth/device", json={}).json()
    # a CLI token can never approve another device (no device can mint devices)
    assert c.post(f"/api/v1/auth/device/{s['user_code']}/approve", json={}, headers=bearer(tok)).status_code == 403
    assert c.get("/api/v1/auth/whoami", headers=bearer(tok + "x")).status_code == 401
    assert c.get("/api/v1/auth/whoami", headers=bearer("ctpa_" + "0" * 16 + "_" + "a" * 40)).status_code == 401


def test_refresh_rotates_and_reuse_revokes_the_device():
    org = make_org()
    uid, console = member(org, "member")
    first = login(console)
    c = cli()
    second = c.post("/api/v1/auth/token", json={"grant_type": "refresh_token", "refresh_token": first["refresh_token"]}).json()
    assert second["refresh_token"] != first["refresh_token"] and second["access_token"] != first["access_token"]
    assert c.get("/api/v1/auth/whoami", headers=bearer(second["access_token"])).status_code == 200
    # the old refresh token presented again: someone holds a copy, so the device is signed out for everyone
    r = c.post("/api/v1/auth/token", json={"grant_type": "refresh_token", "refresh_token": first["refresh_token"]})
    assert r.status_code == 400 and "reuse" in r.json()["error_description"]
    assert c.get("/api/v1/auth/whoami", headers=bearer(second["access_token"])).status_code == 401
    assert c.post("/api/v1/auth/token", json={"grant_type": "refresh_token", "refresh_token": second["refresh_token"]}).json()["error"] == "invalid_grant"
    assert "cli.token_reuse_detected" in [a["action"] for a in store.audit_list(org)]


def test_membership_role_and_password_changes_apply_immediately():
    org = make_org()
    _, owner = member(org, "owner")
    uid, console = member(org, "admin")
    tok = login(console, ("read", "scan", "approve"))["access_token"]
    c = cli()
    assert c.get("/api/v1/auth/whoami", headers=bearer(tok)).json()["scopes"] == ["approve", "read", "scan"]
    owner.put(f"/api/org/members/{uid}", json={"role": "member"})
    assert c.get("/api/v1/auth/whoami", headers=bearer(tok)).json()["scopes"] == ["read", "scan"]   # approve dropped live
    owner.put(f"/api/org/members/{uid}", json={"role": "viewer"})
    assert c.get("/api/v1/auth/whoami", headers=bearer(tok)).json()["scopes"] == ["read"]
    owner.delete(f"/api/org/members/{uid}")
    assert c.get("/api/v1/auth/whoami", headers=bearer(tok)).status_code == 401
    assert store.q("SELECT revoked FROM cli_devices WHERE user_id=?", (uid,), one=True)["revoked"]

    uid2, console2 = member(org, "member")
    tok2 = login(console2)["access_token"]
    store.x("UPDATE users SET disabled=1 WHERE id=?", (uid2,))
    assert c.get("/api/v1/auth/whoami", headers=bearer(tok2)).status_code == 401


def test_password_reset_signs_out_cli_devices():
    org = make_org()
    uid, console = member(org, "member")
    tok = login(console)["access_token"]
    assert cli_auth.revoke_user(uid, "password reset") == 1
    assert cli().get("/api/v1/auth/whoami", headers=bearer(tok)).status_code == 401


def test_sso_enforcement_rejects_password_approved_devices():
    org = make_org()
    _, console = member(org, "admin", method="password")
    tok = login(console)["access_token"]
    assert cli().get("/api/v1/auth/whoami", headers=bearer(tok)).status_code == 200
    store.x("UPDATE orgs SET settings=? WHERE id=?", (json.dumps({"sso": {"enabled": True, "enforce": True}}), org))
    assert cli().get("/api/v1/auth/whoami", headers=bearer(tok)).status_code == 401


def test_logout_revokes_and_tenants_are_isolated():
    a, b = make_org("A"), make_org("B")
    _, console_a = member(a, "owner")
    _, admin_b = member(b, "admin")
    tok = login(console_a)
    dev = tok["device_id"]
    assert admin_b.get("/api/org/cli-devices").json() == []                       # B never sees A's devices
    assert admin_b.delete(f"/api/org/cli-devices/{dev}").status_code == 404
    assert len(console_a.get("/api/org/cli-devices").json()) == 1
    assert cli().post("/api/v1/auth/revoke", json={}, headers=bearer(tok["access_token"])).json()["revoked"] == 1
    assert cli().get("/api/v1/auth/whoami", headers=bearer(tok["access_token"])).status_code == 401
    assert console_a.get("/api/me/cli-devices").json()[0]["revoked"]


def test_scoped_helper_rules():
    def req(p):
        return SimpleNamespace(state=SimpleNamespace(principal=p))
    base = dict(user_id="u", email="e", name="", org_id="o", org_name="O", token="")
    console_admin = security.Principal(role="admin", **base)
    dev = security.Principal(role="admin", auth_method="cli", scopes=frozenset({"read", "scan"}), device_id="d", **base)
    key = security.Principal(role="member", auth_method="api_key", **base)
    assert api_v1.scoped(req(console_admin), "approve")
    assert api_v1.scoped(req(dev), "scan")
    for p, scope in ((dev, "approve"), (dev, "remediate"), (key, "remediate"), (key, "approve")):
        with pytest.raises(HTTPException) as e:
            api_v1.scoped(req(p), scope)
        assert e.value.status_code == 403
    assert api_v1.scoped(req(key), "read")
    assert api_v1.scoped(req(key), "scan")  # CI can upload and analyse (phase B); it can never remediate or approve


def test_org_api_keys_can_ask_whoami_but_are_not_people(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    org = make_org()
    entitlements.set_subscription(org, "web:enterprise", "active", provider="manual")
    _, owner = member(org, "owner")
    key = owner.post("/api/org/api-keys", json={"name": "ci"}).json()["key"]
    me = TestClient(app).get("/api/v1/auth/whoami", headers=bearer(key)).json()
    assert me["auth_method"] == "api_key" and me["scopes"] == ["read"] and me["user"]["id"] is None


def test_meta_is_public_and_versioned():
    m = TestClient(app).get("/api/v1/meta").json()
    assert m["api_version"] == 1 and m["auth"]["device_flow"] and "approve" in m["auth"]["scopes"]


def test_remediation_approve_refuses_org_keys():
    from app.services import remediation_service
    key = security.Principal("u", "e", "", "o", "O", "admin", "", "api_key")
    with pytest.raises(HTTPException) as e:
        remediation_service.approve(key, "job_x")
    assert e.value.status_code == 403


def test_leaked_cataphract_tokens_are_detected(tmp_path):
    from app.codeintel import secrets_scan
    tok = "ctpr_" + "0123456789abcdef" + "_" + "Zq8" * 14
    (tmp_path / "deploy.sh").write_text(f'export CATAPHRACT_TOKEN="{tok}"\n')
    hits = secrets_scan.scan_tree(tmp_path)
    assert any(h.get("check_id") and "Cataphract token" in (h.get("title") or "") for h in hits), hits
    assert all(tok not in str(h) for h in hits)                                       # values are never echoed
