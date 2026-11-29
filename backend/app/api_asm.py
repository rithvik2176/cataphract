"""Attack surface management endpoints."""
from __future__ import annotations

import json
import time
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from . import config, entitlements, security, store
from .asm import discovery as disc
from .asm.service import DEV_DOMAINS, AsmError, get_runner, instructions, load_domain, new_token, normalize_domain, verify

router = APIRouter(prefix="/api/asm")


def _pub(d):
    out = {k: v for k, v in d.items() if k != "org_id"}
    out["instructions"] = instructions(d)
    out["running"] = get_runner().is_running(d["id"])
    return out


@router.get("/domains")
def domains(request: Request):
    p = security.require(request)
    rows = store.q("SELECT * FROM asm_domains WHERE org_id=? ORDER BY created", (p.org_id,))
    out = []
    for d in rows:
        d["settings"] = store.jload(d["settings"], {})
        o = _pub(d)
        o["counts"] = store.q("""SELECT SUM(CASE WHEN kind='host' AND status='active' THEN 1 ELSE 0 END) AS hosts, SUM(CASE WHEN kind='service' AND status='active' THEN 1 ELSE 0 END) AS services
                                 FROM asm_assets WHERE domain_id=?""", (d["id"],), one=True)
        risks = [r for a in store.q("SELECT risks FROM asm_assets WHERE domain_id=? AND status='active'", (d["id"],)) for r in store.jload(a["risks"], [])]
        o["risk_counts"] = {s: sum(1 for r in risks if r["severity"] == s) for s in ("critical", "high", "medium", "low", "info")}
        out.append(o)
    return out


class DomainIn(BaseModel):
    domain: str = Field(max_length=253)


@router.post("/domains", status_code=201)
def add_domain(body: DomainIn, request: Request):
    p = security.require(request, "admin")
    try:
        dom = normalize_domain(body.domain)
    except AsmError as e:
        raise HTTPException(400, str(e))
    if store.q("SELECT 1 AS x FROM asm_domains WHERE org_id=? AND domain=?", (p.org_id, dom), one=True):
        raise HTTPException(409, "Domain already added")
    entitlements.require(p.org_id, "web.asm_discovery")
    entitlements.check_limit(p.org_id, "web", "assets",
                             store.q("SELECT COUNT(*) AS n FROM asm_domains WHERE org_id=?", (p.org_id,), one=True)["n"])
    did = store.new_id("dom")
    settings = {"interval_hours": 24, "use_ct": True, "use_wordlist": True, "ports": disc.DEFAULT_PORTS, "seeds": [],
                "channel_ids": [], "alert_min_severity": "high", "alert_new_hosts": True, "max_hosts": 300}
    store.x("INSERT INTO asm_domains (id, org_id, domain, token, settings, created) VALUES (?,?,?,?,?,?)",
            (did, p.org_id, dom, new_token(), json.dumps(settings), time.time()))
    store.audit(p.org_id, p.user_id, "asm.domain_add", dom, ip=security.client_ip(request))
    return _pub(load_domain(p.org_id, did))


def _dom(p, did):
    d = load_domain(p.org_id, did)
    if not d:
        raise HTTPException(404, "Domain not found")
    return d


class VerifyIn(BaseModel):
    dev_attestation: bool = False


@router.post("/domains/{did}/verify")
async def verify_domain(did: str, body: VerifyIn, request: Request):
    p = security.require(request, "admin")
    d = _dom(p, did)
    if d["verified"]:
        return _pub(d)
    method = None
    if body.dev_attestation:
        if not (config.ALLOW_PRIVATE and DEV_DOMAINS.search(d["domain"])):
            raise HTTPException(403, "Self-attestation is only available for .localhost/.test domains on development instances.")
        method = "dev-attestation"
    else:
        method = await verify(d)
    if not method:
        raise HTTPException(400, "Verification record not found yet. DNS changes can take a few minutes to propagate.")
    store.x("UPDATE asm_domains SET verified=1, verified_at=?, verified_by=?, method=? WHERE id=?", (time.time(), p.email, method, did))
    store.audit(p.org_id, p.user_id, "asm.domain_verified", d["domain"], {"method": method}, security.client_ip(request))
    return _pub(load_domain(p.org_id, did))


class SettingsIn(BaseModel):
    interval_hours: Optional[int] = Field(None, ge=0, le=720)
    use_ct: Optional[bool] = None
    use_wordlist: Optional[bool] = None
    ports: Optional[List[int]] = Field(None, max_length=60)
    seeds: Optional[List[str]] = Field(None, max_length=100)
    channel_ids: Optional[List[str]] = Field(None, max_length=20)
    alert_min_severity: Optional[str] = None
    alert_new_hosts: Optional[bool] = None
    max_hosts: Optional[int] = Field(None, ge=1, le=2000)

    @field_validator("ports")
    @classmethod
    def _ports(cls, v):
        if v is not None and any(not 1 <= p <= 65535 for p in v):
            raise ValueError("ports must be 1-65535")
        return v


@router.put("/domains/{did}")
def update_settings(did: str, body: SettingsIn, request: Request):
    p = security.require(request, "admin")
    d = _dom(p, did)
    s = d["settings"]
    upd = body.model_dump(exclude_none=True)
    if "seeds" in upd:
        bad = [x for x in upd["seeds"] if not disc.in_scope(x.strip().lower(), d["domain"])]
        if bad:
            raise HTTPException(400, f"Seeds must be within {d['domain']}: {', '.join(bad[:5])}")
        upd["seeds"] = [x.strip().lower() for x in upd["seeds"]]
    if "channel_ids" in upd:
        for cid in upd["channel_ids"]:
            if not store.q("SELECT 1 AS x FROM alert_channels WHERE id=? AND org_id=?", (cid, p.org_id), one=True):
                raise HTTPException(400, "Unknown alert channel")
    if upd.get("alert_min_severity") and upd["alert_min_severity"] not in ("critical", "high", "medium", "low"):
        raise HTTPException(400, "Invalid severity")
    s.update(upd)
    store.x("UPDATE asm_domains SET settings=? WHERE id=?", (json.dumps(s), did))
    store.audit(p.org_id, p.user_id, "asm.settings", d["domain"], upd, security.client_ip(request))
    return _pub(load_domain(p.org_id, did))


@router.delete("/domains/{did}")
def delete_domain(did: str, request: Request):
    p = security.require(request, "admin")
    d = _dom(p, did)
    for t in ("asm_assets", "asm_runs"):
        store.x(f"DELETE FROM {t} WHERE domain_id=? AND org_id=?", (did, p.org_id))
    store.x("DELETE FROM asm_domains WHERE id=? AND org_id=?", (did, p.org_id))
    store.audit(p.org_id, p.user_id, "asm.domain_delete", d["domain"], ip=security.client_ip(request))
    return {"ok": True}


@router.post("/domains/{did}/discover")
async def discover(did: str, request: Request):
    p = security.require(request, "member")
    d = _dom(p, did)
    if not d["verified"]:
        raise HTTPException(403, "Verify ownership of this domain before running discovery.")
    rid = get_runner().start(p.org_id, did, "manual")
    if not rid:
        raise HTTPException(409, "Discovery already running")
    store.audit(p.org_id, p.user_id, "asm.discover", d["domain"], {"run": rid}, security.client_ip(request))
    return {"run_id": rid}


@router.get("/domains/{did}")
def domain_detail(did: str, request: Request, include_gone: int = 0):
    p = security.require(request)
    d = _pub(_dom(p, did))
    assets = store.q("SELECT * FROM asm_assets WHERE domain_id=? AND org_id=?" + ("" if include_gone else " AND status='active'"), (did, p.org_id))
    for a in assets:
        a["data"], a["risks"], a["sources"] = store.jload(a["data"], {}), store.jload(a["risks"], []), store.jload(a["sources"], [])
        a.pop("org_id", None)
    d["assets"] = assets
    runs = store.q("SELECT id, status, started, finished, summary, changes, log FROM asm_runs WHERE domain_id=? ORDER BY started DESC LIMIT 30", (did,))
    for r in runs:
        r["summary"], r["changes"], r["log"] = store.jload(r["summary"], {}), store.jload(r["changes"], {}), store.jload(r["log"], [])
    d["runs"] = runs
    return d
