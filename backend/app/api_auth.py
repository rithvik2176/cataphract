"""Auth, org membership and settings endpoints."""
from __future__ import annotations

import time

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import cli_auth, config, mfa, security, store
from .remediation import llm
from .security import ROLES, SESSION_COOKIE, require

router = APIRouter(prefix="/api")


class Register(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)
    name: str = Field("", max_length=120)
    org_name: str = Field("", max_length=120)


class Login(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)
    otp: str = Field("", max_length=12)  # authenticator code, when the account has MFA on


def _set_cookie(resp: Response, request: Request, token: str):
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict",
                    secure=config.PRODUCTION or request.url.scheme == "https", max_age=config.SESSION_HOURS * 3600, path="/")


@router.get("/auth/state")
def auth_state(request: Request):
    p = getattr(request.state, "principal", None)
    has_users = store.q("SELECT 1 AS x FROM users LIMIT 1", one=True) is not None
    if not p:
        from .monitoring import mailer
        return {"authenticated": False, "signup_open": (not has_users) or config.OPEN_SIGNUP,
                "password_reset_email": mailer.configured(), "email_verification": bool(config.EMAIL_VERIFICATION and has_users)}
    orgs = store.q("""SELECT o.id, o.name, m.role FROM memberships m JOIN orgs o ON o.id=m.org_id
                      WHERE m.user_id=? ORDER BY o.created""", (p.user_id,))
    return {"authenticated": True, "user": {"id": p.user_id, "email": p.email, "name": p.name, "mfa_enabled": mfa.enabled(p.user_id)},
            "org": {"id": p.org_id, "name": p.org_name, "role": p.role}, "orgs": orgs,
            "settings": store.org_settings(p.org_id)}


@router.post("/auth/register")
def register(body: Register, request: Request, response: Response, background: BackgroundTasks):
    ip = security.client_ip(request)
    if not security.ip_throttle.check("reg:" + ip):
        raise HTTPException(429, "Too many attempts, try again later")
    has_users = store.q("SELECT 1 AS x FROM users LIMIT 1", one=True) is not None
    if has_users and not config.OPEN_SIGNUP:
        raise HTTPException(403, "Self-service sign-up is disabled. Ask an organization admin to add you.")
    email = body.email.strip().lower()
    if not security.EMAIL_RX.match(email):
        raise HTTPException(400, "Invalid email address")
    if has_users and email in config.PLATFORM_ADMINS:
        # Sign-up does not prove control of the address, so it must never yield platform-admin rights.
        raise HTTPException(403, "This address is reserved. Platform operator accounts are created by an existing operator.")
    problem = security.password_problems(body.password)
    if problem:
        raise HTTPException(400, problem)
    # The first account is the operator bootstrapping the server, before anyone else can sign up.
    verify = config.EMAIL_VERIFICATION and has_users
    if verify:
        from .monitoring import mailer
        if not mailer.configured():
            raise HTTPException(503, "Sign-up needs e-mail verification, but this server cannot send e-mail yet.")
    if store.q("SELECT 1 AS x FROM users WHERE email=?", (email,), one=True):
        if verify:
            # Same answer as a new sign-up, so the form does not reveal which addresses have accounts. The owner of the
            # address gets a note instead of a second account.
            background.add_task(_send_already_registered, email)
            store.audit(None, None, "user.register_existing", email, ip=ip)
            return {"ok": True, "verification_required": True, "message": VERIFY_SENT}
        raise HTTPException(409, "An account with this email already exists")
    now = time.time()
    uid, oid = store.new_id("usr"), store.new_id("org")
    store.x("INSERT INTO users (id, email, name, pw_hash, created, email_verified) VALUES (?,?,?,?,?,?)",
            (uid, email, body.name.strip()[:120], security.hash_password(body.password), now, 0 if verify else 1))
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)",
            (oid, (body.org_name.strip() or email.split("@")[1])[:120], now, '{"llm_enabled": false}'))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (oid, uid, "owner", now))
    if not has_users:  # first account adopts scans created before multi-tenancy existed
        store.x("UPDATE scans SET org_id=? WHERE org_id IS NULL", (oid,))
        _adopt_legacy_docs(oid)
    store.audit(oid, uid, "user.register", email, ip=ip)
    if verify:
        background.add_task(_send_verification, email, mfa.issue_verification(uid, email))
        return {"ok": True, "verification_required": True, "message": VERIFY_SENT}
    _set_cookie(response, request, security.create_session(uid, oid, ip, request.headers.get("user-agent", "")))
    return {"ok": True}


VERIFY_SENT = "Check your inbox: we sent a link to confirm your e-mail address. It works once, for 24 hours."


def _verify_link(token: str) -> str:
    return f"{config.PUBLIC_URL.rstrip('/')}/?verify={token}"


def _send_verification(email: str, token: str):
    from .monitoring import mailer
    try:
        mailer.send([email], "Confirm your e-mail address for Cataphract",
                    "Confirm this address to finish creating your Cataphract account:\n"
                    f"{_verify_link(token)}\n\nThe link works once, for 24 hours. If you did not sign up, ignore this "
                    "message and no account will be usable with this address.\n")
    except mailer.MailError as e:
        store.audit(None, None, "auth.verification_mail_failed", email, {"error": str(e)[:200]})


def _send_already_registered(email: str):
    from .monitoring import mailer
    try:
        mailer.send([email], "Your Cataphract account",
                    "Someone tried to sign up for Cataphract with this address, which already has an account.\n\n"
                    f"To sign in, go to {config.PUBLIC_URL.rstrip('/')}/ . If you forgot your password, use "
                    "\"Forgot password?\" there. If this was not you, ignore this message.\n")
    except mailer.MailError as e:
        store.audit(None, None, "auth.verification_mail_failed", email, {"error": str(e)[:200]})


class VerifyConfirm(BaseModel):
    token: str = Field(max_length=200)


class VerifyResend(BaseModel):
    email: str = Field(max_length=254)


@router.post("/auth/verify-email/confirm")
def verify_email_confirm(body: VerifyConfirm, request: Request):
    ip = security.client_ip(request)
    if not security.ip_throttle.check("verify:" + ip):
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    uid = mfa.redeem_verification(body.token)
    if not uid:
        raise HTTPException(400, "This confirmation link is invalid, already used or expired. Sign in to get a new one.")
    store.audit(None, uid, "auth.email_verified", ip=ip)
    return {"ok": True}


@router.post("/auth/verify-email/resend")
def verify_email_resend(body: VerifyResend, request: Request, background: BackgroundTasks):
    """Same answer whether or not the address has an unverified account."""
    from .monitoring import mailer
    if not mailer.configured():
        raise HTTPException(503, "This server cannot send e-mail.")
    ip = security.client_ip(request)
    email = body.email.strip().lower()
    if not security.login_throttle.check(f"verify:{email}") or not security.ip_throttle.check("verify-resend:" + ip):
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    u = store.q("SELECT id, disabled, email_verified FROM users WHERE email=?", (email,), one=True)
    if u and not u["disabled"] and not u["email_verified"]:
        background.add_task(_send_verification, email, mfa.issue_verification(u["id"], email))
    return {"ok": True, "message": VERIFY_SENT}


def _adopt_legacy_docs(oid):
    from . import db
    import json
    for r in store.q("SELECT id, doc FROM scans WHERE org_id=?", (oid,)):
        d = json.loads(r["doc"])
        d["org_id"] = oid
        db.save(d)


@router.post("/auth/login")
def login(body: Login, request: Request, response: Response):
    ip = security.client_ip(request)
    email = body.email.strip().lower()
    if not security.login_throttle.check(f"{email}") or not security.ip_throttle.check("login:" + ip):
        store.audit(None, None, "auth.throttled", email, ip=ip)
        raise HTTPException(429, "Too many login attempts. Try again in 15 minutes.")
    u = store.q("SELECT id, pw_hash, disabled, email_verified FROM users WHERE email=?", (email,), one=True)
    ok = security.verify_password(body.password, u["pw_hash"] if u else security._DUMMY)
    if not u or not ok or u["disabled"]:
        store.audit(None, u["id"] if u else None, "auth.login_failed", email, ip=ip)
        raise HTTPException(401, "Invalid email or password")
    if not u["email_verified"]:
        # Only after the password matched, so this reveals nothing to someone who does not know it.
        store.audit(None, u["id"], "auth.login_unverified", email, ip=ip)
        raise HTTPException(403, {"email_unverified": True,
                                  "message": "Confirm your e-mail address first: open the link we sent you."})
    from .sso import enforced
    mems = store.q("SELECT org_id, role FROM memberships WHERE user_id=? ORDER BY created", (u["id"],))
    if not mems:
        raise HTTPException(403, "Your account is not a member of any organization")
    m = next((x for x in mems if x["role"] == "owner" or not enforced(x["org_id"])), None)
    if not m:
        store.audit(mems[0]["org_id"], u["id"], "auth.password_blocked_sso", email, ip=ip)
        raise HTTPException(403, "Your organization requires single sign-on. Use “Sign in with SSO”.")
    if mfa.enabled(u["id"]):
        if not body.otp.strip():
            raise HTTPException(401, {"mfa_required": True, "message": "Enter the 6-digit code from your authenticator app."})
        if not mfa.verify_user_code(u["id"], body.otp):
            store.audit(m["org_id"], u["id"], "auth.mfa_failed", email, ip=ip)
            raise HTTPException(401, {"mfa_required": True, "message": "That code is not valid. Codes change every 30 seconds and work once."})
    store.audit(m["org_id"], u["id"], "auth.login", email, ip=ip)
    _set_cookie(response, request, security.create_session(u["id"], m["org_id"], ip, request.headers.get("user-agent", "")))
    return {"ok": True}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    p = getattr(request.state, "principal", None)
    if p:
        security.destroy_session(p.token)
        store.audit(p.org_id, p.user_id, "auth.logout", ip=security.client_ip(request))
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


class ChangePassword(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/auth/password")
def change_password(body: ChangePassword, request: Request, response: Response):
    """Change the signed-in user's password. Every other session of the user is signed out; this one is replaced."""
    p = require(request)
    if p.auth_method.startswith("api_key"):
        raise HTTPException(403, "API keys cannot change passwords")
    ip = security.client_ip(request)
    if not security.login_throttle.check(f"pw:{p.user_id}") or not security.ip_throttle.check("pw:" + ip):
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    u = store.q("SELECT pw_hash FROM users WHERE id=?", (p.user_id,), one=True)
    if not u or not security.verify_password(body.current_password, u["pw_hash"]):
        store.audit(p.org_id, p.user_id, "auth.password_change_failed", p.email, ip=ip)
        raise HTTPException(400, "Current password is incorrect")
    problem = security.password_problems(body.new_password)
    if problem:
        raise HTTPException(400, problem)
    if body.new_password == body.current_password:
        raise HTTPException(400, "Choose a password different from the current one")
    store.x("UPDATE users SET pw_hash=? WHERE id=?", (security.hash_password(body.new_password), p.user_id))
    store.x("DELETE FROM sessions WHERE user_id=?", (p.user_id,))
    cli_auth.revoke_user(p.user_id, "password changed")
    _set_cookie(response, request, security.create_session(p.user_id, p.org_id, ip, request.headers.get("user-agent", ""), p.auth_method))
    store.audit(p.org_id, p.user_id, "auth.password_changed", p.email, ip=ip)
    return {"ok": True}


# --- password reset --------------------------------------------------------------
class ResetRequest(BaseModel):
    email: str = Field(max_length=254)


class ResetConfirm(BaseModel):
    token: str = Field(max_length=200)
    new_password: str = Field(max_length=256)


RESET_SENT = "If an account exists for that address, a reset link is on its way. It works once, for one hour."


def _reset_link(token: str) -> str:
    return f"{config.PUBLIC_URL.rstrip('/')}/?reset={token}"


def _send_reset(email: str, token: str):
    from .monitoring import mailer
    try:
        mailer.send([email], "Reset your Cataphract password",
                    "Someone asked to reset the password of your Cataphract account.\n\n"
                    f"Choose a new password here (the link works once, for one hour):\n{_reset_link(token)}\n\n"
                    "If this was not you, ignore this message: your password has not changed.\n")
    except mailer.MailError as e:
        store.audit(None, None, "auth.password_reset_mail_failed", email, {"error": str(e)[:200]})


@router.post("/auth/password-reset/request")
def password_reset_request(body: ResetRequest, request: Request, background: BackgroundTasks):
    """E-mail a single-use reset link. The answer is the same whether or not the account exists."""
    from .monitoring import mailer
    if not mailer.configured():
        raise HTTPException(503, "Password reset by e-mail is not set up on this server. Ask an administrator of your "
                                 "organization for a reset link.")
    ip = security.client_ip(request)
    email = body.email.strip().lower()
    if not security.login_throttle.check(f"reset:{email}") or not security.ip_throttle.check("reset:" + ip):
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    u = store.q("SELECT id, disabled FROM users WHERE email=?", (email,), one=True)
    if u and not u["disabled"]:
        token = mfa.issue_reset(u["id"])
        store.audit(None, u["id"], "auth.password_reset_requested", email, ip=ip)
        background.add_task(_send_reset, email, token)  # sent after the response, so timing does not reveal accounts
    return {"ok": True, "message": RESET_SENT}


@router.post("/auth/password-reset/confirm")
def password_reset_confirm(body: ResetConfirm, request: Request):
    ip = security.client_ip(request)
    if not security.ip_throttle.check("reset-confirm:" + ip):
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    problem = security.password_problems(body.new_password)
    if problem:
        raise HTTPException(400, problem)
    uid = mfa.redeem_reset(body.token)
    if not uid:
        raise HTTPException(400, "This reset link is invalid, already used or expired. Ask for a new one.")
    store.x("UPDATE users SET pw_hash=? WHERE id=?", (security.hash_password(body.new_password), uid))
    store.x("DELETE FROM sessions WHERE user_id=?", (uid,))  # signed out everywhere; MFA, if on, stays on
    cli_auth.revoke_user(uid, "password reset")
    store.audit(None, uid, "auth.password_reset", ip=ip)
    return {"ok": True}


@router.post("/org/members/{user_id}/reset-link")
def member_reset_link(user_id: str, request: Request):
    """Admin fallback when the server cannot send e-mail: a single-use link to hand to the member.

    Only for accounts this organization created (an admin here already chose their first password). Self-registered
    and SSO accounts may belong to other organizations too, so another org's admin must never take them over."""
    p = require(request, "admin")
    u = store.q("""SELECT u.id, u.email, u.created_by_org, m.role FROM users u JOIN memberships m ON m.user_id=u.id
                   WHERE u.id=? AND m.org_id=?""", (user_id, p.org_id), one=True)
    if not u:
        raise HTTPException(404, "Member not found")
    if u["created_by_org"] != p.org_id:
        raise HTTPException(403, "This member manages their own account. They can reset their password from the "
                                 "sign-in page, or change it in Settings.")
    if u["role"] == "owner" and p.role != "owner":
        raise HTTPException(403, "Only owners can reset an owner's password")
    token = mfa.issue_reset(u["id"], issued_by=p.user_id)
    store.audit(p.org_id, p.user_id, "org.member_reset_link", u["email"], ip=security.client_ip(request))
    return {"url": _reset_link(token), "expires_in": mfa.RESET_TTL}


# --- MFA (authenticator app) -----------------------------------------------------
class MfaPassword(BaseModel):
    password: str = Field(max_length=256)


class MfaCode(BaseModel):
    code: str = Field(max_length=12)


class MfaDisable(BaseModel):
    password: str = Field(max_length=256)
    code: str = Field(max_length=12)


def _mfa_user(request: Request, password: str = ""):
    p = require(request)
    if p.auth_method.startswith("api_key"):
        raise HTTPException(403, "API keys cannot change sign-in settings")
    ip = security.client_ip(request)
    if not security.login_throttle.check(f"mfa:{p.user_id}") or not security.ip_throttle.check("mfa:" + ip):
        raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
    if password is not None and password != "":
        u = store.q("SELECT pw_hash FROM users WHERE id=?", (p.user_id,), one=True)
        if not u or not security.verify_password(password, u["pw_hash"]):
            raise HTTPException(400, "Password is incorrect")
    return p, ip


@router.post("/auth/mfa/setup")
def mfa_setup(body: MfaPassword, request: Request):
    """Start enrolment: returns a new secret to add to an authenticator app. Nothing changes until /enable."""
    if not body.password:
        raise HTTPException(400, "Password is incorrect")
    p, _ = _mfa_user(request, body.password)
    if mfa.enabled(p.user_id):
        raise HTTPException(409, "Two-step sign-in is already on")
    secret = mfa.new_secret()
    store.x("UPDATE users SET mfa_pending=? WHERE id=?", (mfa.seal(secret), p.user_id))
    return {"secret": secret, "otpauth_uri": mfa.otpauth_uri(secret, p.email)}


@router.post("/auth/mfa/enable")
def mfa_enable(body: MfaCode, request: Request):
    p, ip = _mfa_user(request)
    u = store.q("SELECT mfa_pending FROM users WHERE id=?", (p.user_id,), one=True)
    if not u or not u["mfa_pending"]:
        raise HTTPException(400, "Start set-up first")
    step = mfa.matching_step(mfa.unseal(u["mfa_pending"]), body.code)
    if step is None:
        raise HTTPException(400, "That code is not valid. Check the app's clock and try the current code.")
    store.x("UPDATE users SET mfa_secret=mfa_pending, mfa_pending=NULL, mfa_last_step=? WHERE id=?", (step, p.user_id))
    store.x("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (p.user_id, security._th(p.token)))
    store.audit(p.org_id, p.user_id, "auth.mfa_enabled", p.email, ip=ip)
    return {"ok": True}


@router.post("/auth/mfa/disable")
def mfa_disable(body: MfaDisable, request: Request):
    if not body.password:
        raise HTTPException(400, "Password is incorrect")
    p, ip = _mfa_user(request, body.password)
    if not mfa.enabled(p.user_id):
        raise HTTPException(400, "Two-step sign-in is not on")
    if not mfa.verify_user_code(p.user_id, body.code):
        raise HTTPException(400, "That code is not valid")
    store.x("UPDATE users SET mfa_secret=NULL, mfa_pending=NULL, mfa_last_step=NULL WHERE id=?", (p.user_id,))
    store.audit(p.org_id, p.user_id, "auth.mfa_disabled", p.email, ip=ip)
    return {"ok": True}


class SwitchOrg(BaseModel):
    org_id: str


@router.post("/auth/switch-org")
def switch_org(body: SwitchOrg, request: Request, response: Response):
    p = require(request)
    target = store.q("SELECT role FROM memberships WHERE user_id=? AND org_id=?", (p.user_id, body.org_id), one=True)
    if not target:
        raise HTTPException(404, "Organization not found")
    from .sso import enforced
    if enforced(body.org_id) and target["role"] != "owner":  # needs a fresh login through *that* org's IdP
        raise HTTPException(403, "That organization requires single sign-on. Sign out and use “Sign in with SSO”.")
    security.destroy_session(p.token)
    _set_cookie(response, request, security.create_session(p.user_id, body.org_id, security.client_ip(request),
                                                           request.headers.get("user-agent", ""), p.auth_method))
    return {"ok": True}


# --- members -----------------------------------------------------------------
@router.get("/org/members")
def members(request: Request):
    p = require(request)
    rows = store.q("""SELECT u.id, u.email, u.name, m.role, m.created, u.created_by_org FROM memberships m
                      JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY m.created""", (p.org_id,))
    for r in rows:  # "managed": this organization created the account, so its admins may issue reset links
        r["managed"] = r.pop("created_by_org") == p.org_id
    return rows


class AddMember(BaseModel):
    email: str = Field(max_length=254)
    role: str = "member"
    password: str = Field("", max_length=256)  # initial password for brand-new users


@router.post("/org/members")
def add_member(body: AddMember, request: Request):
    p = require(request, "admin")
    if body.role not in ROLES or (body.role == "owner" and p.role != "owner"):
        raise HTTPException(400, "Invalid role")
    email = body.email.strip().lower()
    if not security.EMAIL_RX.match(email):
        raise HTTPException(400, "Invalid email address")
    u = store.q("SELECT id, created_by_org FROM users WHERE email=?", (email,), one=True)
    if not u:
        if email in config.PLATFORM_ADMINS and p.email not in config.PLATFORM_ADMINS:
            raise HTTPException(403, "This address is reserved for a platform operator account.")
        problem = security.password_problems(body.password)
        if problem:
            raise HTTPException(400, "New user needs an initial password: " + problem)
        uid = store.new_id("usr")
        # The admin chose this password, so the account is tied to this organization until its owner changes it.
        store.x("INSERT INTO users (id, email, name, pw_hash, created, created_by_org) VALUES (?,?,?,?,?,?)",
                (uid, email, "", security.hash_password(body.password), time.time(), p.org_id))
    else:
        uid = u["id"]
        if u["created_by_org"] and u["created_by_org"] != p.org_id:
            # Another organization's admin set this account's password and could sign in as this person here.
            # (Changing the password does not lift this: the creating admin knows the password and could change it too.)
            raise HTTPException(409, "This e-mail belongs to an account that another organization's administrator created, so "
                                     "it cannot be added to other organizations. Use single sign-on or a different address, or "
                                     "contact support.")
    if store.q("SELECT 1 AS x FROM memberships WHERE org_id=? AND user_id=?", (p.org_id, uid), one=True):
        raise HTTPException(409, "Already a member")
    from . import entitlements
    seats = entitlements.entitlements(p.org_id)["seats"]
    used = store.q("SELECT COUNT(*) AS n FROM memberships WHERE org_id=?", (p.org_id,), one=True)["n"]
    if seats is not None and used + 1 > seats:
        raise HTTPException(402, f"Plan limit reached: team seats ({used}/{seats}). Upgrade in Settings → Plan & usage.")
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (p.org_id, uid, body.role, time.time()))
    store.audit(p.org_id, p.user_id, "org.member_add", email, {"role": body.role}, security.client_ip(request))
    return {"ok": True}


class SetRole(BaseModel):
    role: str


@router.put("/org/members/{user_id}")
def set_role(user_id: str, body: SetRole, request: Request):
    p = require(request, "admin")
    if body.role not in ROLES or (body.role == "owner" and p.role != "owner"):
        raise HTTPException(400, "Invalid role")
    target = store.q("SELECT role FROM memberships WHERE org_id=? AND user_id=?", (p.org_id, user_id), one=True)
    if not target:
        raise HTTPException(404, "Member not found")
    if target["role"] == "owner" and p.role != "owner":
        raise HTTPException(403, "Only owners can change an owner's role")
    if target["role"] == "owner" and body.role != "owner" and _owner_count(p.org_id) <= 1:
        raise HTTPException(400, "An organization needs at least one owner")
    store.x("UPDATE memberships SET role=? WHERE org_id=? AND user_id=?", (body.role, p.org_id, user_id))
    store.audit(p.org_id, p.user_id, "org.member_role", user_id, {"role": body.role}, security.client_ip(request))
    return {"ok": True}


@router.delete("/org/members/{user_id}")
def remove_member(user_id: str, request: Request):
    p = require(request, "admin")
    target = store.q("SELECT role FROM memberships WHERE org_id=? AND user_id=?", (p.org_id, user_id), one=True)
    if not target:
        raise HTTPException(404, "Member not found")
    if target["role"] == "owner" and (p.role != "owner" or _owner_count(p.org_id) <= 1):
        raise HTTPException(400, "Cannot remove this owner")
    store.x("DELETE FROM memberships WHERE org_id=? AND user_id=?", (p.org_id, user_id))
    cli_auth.revoke_user(user_id, "removed from the organization", p.org_id)
    store.x("DELETE FROM sessions WHERE org_id=? AND user_id=?", (p.org_id, user_id))
    store.audit(p.org_id, p.user_id, "org.member_remove", user_id, ip=security.client_ip(request))
    return {"ok": True}


def _owner_count(org_id):
    return store.q("SELECT COUNT(*) AS n FROM memberships WHERE org_id=? AND role='owner'", (org_id,), one=True)["n"]


class Settings(BaseModel):
    llm_enabled: bool = False


@router.put("/org/settings")
def put_settings(body: Settings, request: Request):
    p = require(request, "admin")
    s = store.org_settings(p.org_id)
    s["llm_enabled"] = bool(body.llm_enabled)
    s["llm_recipient"] = llm.recipient()       # the opt-in names who receives the code (llm.org_allows)
    store.set_org_settings(p.org_id, s)
    store.audit(p.org_id, p.user_id, "org.settings", "", s, security.client_ip(request))
    return s


@router.get("/org/audit")
def audit_log(request: Request):
    p = require(request, "admin")
    return store.audit_list(p.org_id)
