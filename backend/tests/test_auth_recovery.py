"""Account recovery and two-step sign-in: e-mailed and admin-issued password-reset links, TOTP MFA."""
import secrets
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import mfa, security, store  # noqa: E402
from app.main import app  # noqa: E402
from app.monitoring import mailer  # noqa: E402


def pw():
    return "Pw-" + secrets.token_urlsafe(16)


def new_org(name="Org"):
    store.init()
    o = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (o, name, time.time(), "{}"))
    return o


def user(org, role="member", password=None, created_by_org=None):
    uid = store.new_id("usr")
    email = f"{uid}@lab.test"
    store.x("INSERT INTO users (id, email, name, pw_hash, created, created_by_org) VALUES (?,?,?,?,?,?)",
            (uid, email, "", security.hash_password(password or pw()), time.time(), created_by_org))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, time.time()))
    return uid, email


def session(uid, org):
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
    tc.headers[security.CSRF_HEADER] = "1"
    return tc


def anon():
    tc = TestClient(app)
    tc.headers[security.CSRF_HEADER] = "1"
    return tc


# ---------------------------------------------------------------------------------------------------------- TOTP
def test_totp_matches_rfc6238_reference_vector():
    # RFC 6238 appendix B, SHA-1 seed "12345678901234567890", T = 59 s -> 94287082 (8 digits); 6 digits -> 287082
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert mfa._code(secret, 59 // 30) == "287082"
    assert mfa.matching_step(secret, "287 082", now=59) == 1
    assert mfa.matching_step(secret, "287082", now=59 + 120) is None  # outside the skew window
    assert mfa.matching_step(secret, "12345", now=59) is None


def test_mfa_enrolment_login_and_replay(monkeypatch):
    frozen = (time.time() // 30) * 30 + 10  # mid-step, so the test never straddles a 30-second boundary
    monkeypatch.setattr(mfa, "time", type("T", (), {"time": staticmethod(lambda: frozen)}))
    org = new_org()
    password = pw()
    uid, email = user(org, password=password)
    tc = session(uid, org)
    assert tc.post("/api/auth/mfa/setup", json={"password": "wrong-password-123"}).status_code == 400
    r = tc.post("/api/auth/mfa/setup", json={"password": password})
    assert r.status_code == 200 and r.json()["otpauth_uri"].startswith("otpauth://totp/")
    secret = r.json()["secret"]
    assert not mfa.enabled(uid)  # nothing changes until a code confirms the app has the secret
    now_step = int(frozen // 30)
    bad = next(c for c in ("000000", "111111", "222222") if mfa.matching_step(secret, c, now=frozen) is None)
    assert tc.post("/api/auth/mfa/enable", json={"code": bad}).status_code == 400
    # Enrol with the previous step's code, so the current one is still unused for the login below.
    assert tc.post("/api/auth/mfa/enable", json={"code": mfa._code(secret, now_step - 1)}).status_code == 200
    assert mfa.enabled(uid) and tc.get("/api/auth/state").json()["user"]["mfa_enabled"] is True

    r = anon().post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 401 and r.json()["detail"]["mfa_required"] is True
    r = anon().post("/api/auth/login", json={"email": email, "password": password, "otp": mfa._code(secret, now_step - 1)})
    assert r.status_code == 401  # the step used to enrol cannot be replayed
    code = mfa._code(secret, now_step)
    assert anon().post("/api/auth/login", json={"email": email, "password": password, "otp": code}).status_code == 200
    assert anon().post("/api/auth/login", json={"email": email, "password": password, "otp": code}).status_code == 401  # used once

    # Turning it off needs the password and a fresh code.
    assert tc.post("/api/auth/mfa/disable", json={"password": password, "code": code}).status_code == 400
    assert tc.post("/api/auth/mfa/disable", json={"password": password, "code": mfa._code(secret, now_step + 1)}).status_code == 200
    assert not mfa.enabled(uid)


# ---------------------------------------------------------------------------------------------- password reset
def test_reset_by_email_is_single_use_and_does_not_reveal_accounts(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "configured", lambda: True)
    monkeypatch.setattr(mailer, "send", lambda to, subject, text: sent.append((to, text)))
    org = new_org()
    uid, email = user(org)
    old = session(uid, org)
    known = anon().post("/api/auth/password-reset/request", json={"email": email})
    unknown = anon().post("/api/auth/password-reset/request", json={"email": "nobody-" + secrets.token_hex(4) + "@lab.test"})
    assert known.status_code == unknown.status_code == 200 and known.json() == unknown.json()
    assert len(sent) == 1 and sent[0][0] == [email]
    token = sent[0][1].split("?reset=")[1].split()[0]

    assert anon().post("/api/auth/password-reset/confirm", json={"token": token, "new_password": "short"}).status_code == 400
    new = pw()
    assert anon().post("/api/auth/password-reset/confirm", json={"token": token, "new_password": new}).status_code == 200
    assert anon().post("/api/auth/password-reset/confirm", json={"token": token, "new_password": pw()}).status_code == 400
    assert old.get("/api/auth/state").json()["authenticated"] is False  # every session was signed out
    assert anon().post("/api/auth/login", json={"email": email, "password": new}).status_code == 200


def test_reset_request_without_smtp_points_to_an_admin(monkeypatch):
    monkeypatch.setattr(mailer, "configured", lambda: False)
    r = anon().post("/api/auth/password-reset/request", json={"email": "a@lab.test"})
    assert r.status_code == 503 and "administrator" in r.json()["detail"]
    assert anon().get("/api/auth/state").json()["password_reset_email"] is False


def test_expired_reset_token_is_refused():
    org = new_org()
    uid, _ = user(org)
    token = mfa.issue_reset(uid)
    store.x("UPDATE password_resets SET expires=? WHERE user_id=?", (time.time() - 1, uid))
    assert anon().post("/api/auth/password-reset/confirm", json={"token": token, "new_password": pw()}).status_code == 400


def test_admin_reset_link_only_for_accounts_the_org_created():
    org, other = new_org("A"), new_org("B")
    admin_id, _ = user(org, "admin")
    admin = session(admin_id, org)
    managed, managed_email = user(org, created_by_org=org)
    self_registered, _ = user(org)
    owner_managed, _ = user(org, "owner", created_by_org=org)
    outsider, _ = user(other, created_by_org=other)

    members = {m["id"]: m for m in admin.get("/api/org/members").json()}
    assert members[managed]["managed"] is True and members[self_registered]["managed"] is False
    assert "created_by_org" not in members[managed]

    r = admin.post(f"/api/org/members/{managed}/reset-link")
    assert r.status_code == 200 and "?reset=" in r.json()["url"]
    assert admin.post(f"/api/org/members/{self_registered}/reset-link").status_code == 403  # may belong to other orgs
    assert admin.post(f"/api/org/members/{owner_managed}/reset-link").status_code == 403    # admins cannot take over owners
    assert admin.post(f"/api/org/members/{outsider}/reset-link").status_code == 404
    member = session(managed, org)
    assert member.post(f"/api/org/members/{self_registered}/reset-link").status_code == 403  # admins only

    token = r.json()["url"].split("?reset=")[1]
    new = pw()
    assert anon().post("/api/auth/password-reset/confirm", json={"token": token, "new_password": new}).status_code == 200
    assert anon().post("/api/auth/login", json={"email": managed_email, "password": new}).status_code == 200


def test_new_reset_link_revokes_the_previous_one():
    org = new_org()
    uid, _ = user(org)
    first = mfa.issue_reset(uid)
    mfa.issue_reset(uid)
    assert mfa.redeem_reset(first) is None
