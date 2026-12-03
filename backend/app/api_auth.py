"""Auth, org membership and settings endpoints."""
from __future__ import annotations

import time

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import config, security, store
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


def _set_cookie(resp: Response, request: Request, token: str):
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict",
                    secure=config.PRODUCTION or request.url.scheme == "https", max_age=config.SESSION_HOURS * 3600, path="/")


@router.get("/auth/state")
def auth_state(request: Request):
    p = getattr(request.state, "principal", None)
    has_users = store.q("SELECT 1 AS x FROM users LIMIT 1", one=True) is not None
    if not p:
        return {"authenticated": False, "signup_open": (not has_users) or config.OPEN_SIGNUP}
    orgs = store.q("""SELECT o.id, o.name, m.role FROM memberships m JOIN orgs o ON o.id=m.org_id
                      WHERE m.user_id=? ORDER BY o.created""", (p.user_id,))
    return {"authenticated": True, "user": {"id": p.user_id, "email": p.email, "name": p.name},
            "org": {"id": p.org_id, "name": p.org_name, "role": p.role}, "orgs": orgs,
            "settings": store.org_settings(p.org_id)}


@router.post("/auth/register")
def register(body: Register, request: Request, response: Response):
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
    if store.q("SELECT 1 AS x FROM users WHERE email=?", (email,), one=True):
        raise HTTPException(409, "An account with this email already exists")
    now = time.time()
    uid, oid = store.new_id("usr"), store.new_id("org")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)",
            (uid, email, body.name.strip()[:120], security.hash_password(body.password), now))
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)",
            (oid, (body.org_name.strip() or email.split("@")[1])[:120], now, '{"llm_enabled": false}'))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (oid, uid, "owner", now))
    if not has_users:  # first account adopts scans created before multi-tenancy existed
        store.x("UPDATE scans SET org_id=? WHERE org_id IS NULL", (oid,))
        _adopt_legacy_docs(oid)
    store.audit(oid, uid, "user.register", email, ip=ip)
    _set_cookie(response, request, security.create_session(uid, oid, ip, request.headers.get("user-agent", "")))
    return {"ok": True}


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
    u = store.q("SELECT id, pw_hash, disabled FROM users WHERE email=?", (email,), one=True)
    ok = security.verify_password(body.password, u["pw_hash"] if u else security._DUMMY)
    if not u or not ok or u["disabled"]:
        store.audit(None, u["id"] if u else None, "auth.login_failed", email, ip=ip)
        raise HTTPException(401, "Invalid email or password")
    from .sso import enforced
    mems = store.q("SELECT org_id, role FROM memberships WHERE user_id=? ORDER BY created", (u["id"],))
    if not mems:
        raise HTTPException(403, "Your account is not a member of any organization")
    m = next((x for x in mems if x["role"] == "owner" or not enforced(x["org_id"])), None)
    if not m:
        store.audit(mems[0]["org_id"], u["id"], "auth.password_blocked_sso", email, ip=ip)
        raise HTTPException(403, "Your organization requires single sign-on. Use “Sign in with SSO”.")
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
    _set_cookie(response, request, security.create_session(p.user_id, p.org_id, ip, request.headers.get("user-agent", ""), p.auth_method))
    store.audit(p.org_id, p.user_id, "auth.password_changed", p.email, ip=ip)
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
    return store.q("""SELECT u.id, u.email, u.name, m.role, m.created FROM memberships m JOIN users u ON u.id=m.user_id
                      WHERE m.org_id=? ORDER BY m.created""", (p.org_id,))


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
    store.set_org_settings(p.org_id, s)
    store.audit(p.org_id, p.user_id, "org.settings", "", s, security.client_ip(request))
    return s


@router.get("/org/audit")
def audit_log(request: Request):
    p = require(request, "admin")
    return store.audit_list(p.org_id)
