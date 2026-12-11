"""Continuous monitoring endpoints."""
from __future__ import annotations

import json
import time
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from . import entitlements, security, store
from .models import ScanConfig
from .monitoring import alerts
from .monitoring.diff import SEV_RANK
from .monitoring.scheduler import get_scheduler, load_monitor, next_run_after, seal_config
from .net import TargetError, normalize_target, validate_url

router = APIRouter(prefix="/api/monitoring")
SEVERITIES = ["critical", "high", "medium", "low"]


def _check_sev(v):
    if v not in SEVERITIES:
        raise ValueError("severity must be one of " + ", ".join(SEVERITIES))
    return v


class MonitorIn(BaseModel):
    name: str = Field(max_length=120)
    target: str = Field(max_length=2048)
    interval_minutes: int = Field(1440, ge=15, le=10080)
    alert_min_severity: str = "high"
    channel_ids: List[str] = Field(default_factory=list, max_length=20)
    config: ScanConfig = Field(default_factory=ScanConfig)
    authorized: bool = False
    run_now: bool = True

    @field_validator("alert_min_severity")
    @classmethod
    def _valid_sev(cls, v):
        return _check_sev(v)


class MonitorPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    enabled: Optional[bool] = None
    interval_minutes: Optional[int] = Field(None, ge=15, le=10080)
    alert_min_severity: Optional[str] = None
    channel_ids: Optional[List[str]] = Field(None, max_length=20)


def monitor_gate(org_id: str, cfg, interval_minutes: int):
    """Scheduling is a plan capability; the shortest interval is a plan limit; the monitor's scan depth must be in the
    plan. Each scheduled run is gated and metered again when it runs (monitoring/scheduler.py)."""
    from .scan_gate import plan_scan
    entitlements.require(org_id, "web.scheduled_scans")
    plan_scan(org_id, cfg.model_copy(deep=True), None, quota=False)
    lim = entitlements.limit(org_id, "web", "monitor_min_interval_minutes")
    if lim is not None and interval_minutes < lim:
        hint = " Continuous monitoring at shorter intervals is part of Professional." if not entitlements.has(org_id, "web.continuous_monitoring") else ""
        raise HTTPException(402, f"Your plan's shortest scan interval is {int(lim)} minutes.{hint}")


def _channels_ok(org_id, ids):
    for cid in ids:
        if not store.q("SELECT 1 AS x FROM alert_channels WHERE id=? AND org_id=?", (cid, org_id), one=True):
            raise HTTPException(400, f"Unknown alert channel {cid}")


def _public(m):
    out = {k: v for k, v in m.items() if k not in ("org_id",)}
    try:
        out["config"] = ScanConfig.model_validate(m.get("config") or {}).redacted()
    except ValueError:
        out["config"] = {}
    out["kind"] = "api" if out["config"].get("api") else "web"
    return out


@router.get("/overview")
def overview(request: Request):
    p = security.require(request)
    now = time.time()
    mons = [_public(load_monitor(p.org_id, r["id"])) for r in store.q("SELECT id FROM monitors WHERE org_id=? ORDER BY created", (p.org_id,))]
    for m in mons:
        m["running"] = get_scheduler().is_running(m["id"])
        m["open"] = {r["severity"]: r["n"] for r in store.q(
            "SELECT severity, COUNT(*) AS n FROM finding_state WHERE monitor_id=? AND status='open' GROUP BY severity", (m["id"],))}
        m["trend"] = [json.loads(r["summary"]).get("risk_score") for r in store.q(
            "SELECT summary FROM monitor_runs WHERE monitor_id=? AND status='completed' ORDER BY started DESC LIMIT 20", (m["id"],))][::-1]
    open_sev = {r["severity"]: r["n"] for r in store.q(
        "SELECT severity, COUNT(*) AS n FROM finding_state WHERE org_id=? AND status='open' GROUP BY severity", (p.org_id,))}
    week = now - 7 * 86400
    new7 = store.q("SELECT COUNT(*) AS n FROM finding_state WHERE org_id=? AND first_seen>=?", (p.org_id, week), one=True)["n"]
    fixed7 = store.q("SELECT COUNT(*) AS n FROM finding_state WHERE org_id=? AND status='fixed' AND fixed_at>=?", (p.org_id, week), one=True)["n"]
    mttr = store.q("""SELECT AVG(fixed_at-first_seen) AS s, COUNT(*) AS n FROM finding_state
                      WHERE org_id=? AND status='fixed' AND fixed_at>=?""", (p.org_id, now - 90 * 86400), one=True)
    accepted = store.q("SELECT COUNT(*) AS n FROM finding_state WHERE org_id=? AND status='accepted'", (p.org_id,), one=True)["n"]
    return {"monitors": mons, "open_by_severity": open_sev, "new_7d": new7, "fixed_7d": fixed7, "accepted": accepted,
            "mttr_s": mttr["s"], "mttr_n": mttr["n"], "channels": alerts.list_channels(p.org_id)}


@router.post("/monitors", status_code=201)
async def create_monitor(body: MonitorIn, request: Request):
    p = security.require(request, "admin")
    if not body.authorized:
        raise HTTPException(400, "Confirm you own or are authorized to continuously test this target.")
    monitor_gate(p.org_id, body.config, body.interval_minutes)
    try:
        url = normalize_target(body.target)
        await validate_url(url)
    except TargetError as e:
        raise HTTPException(400, str(e))
    _channels_ok(p.org_id, body.channel_ids)
    now = time.time()
    mid = store.new_id("mon")
    store.x("""INSERT INTO monitors (id, org_id, name, target, config, interval_minutes, enabled, alert_min_severity, channel_ids,
               next_run, attested_by, attested_at, created) VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?)""",
            (mid, p.org_id, body.name.strip() or url, url, seal_config(body.config.model_dump_json()), body.interval_minutes, body.alert_min_severity,
             json.dumps(body.channel_ids), next_run_after(now, body.interval_minutes), p.user_id, now, now))
    store.audit(p.org_id, p.user_id, "monitor.create", url, {"monitor": mid, "interval_minutes": body.interval_minutes,
                                                             "authorized_attestation": True}, security.client_ip(request))
    if body.run_now:
        get_scheduler().trigger(p.org_id, mid, "created")
    return _public(load_monitor(p.org_id, mid))


def _mon(p, mid):
    m = load_monitor(p.org_id, mid)
    if not m:
        raise HTTPException(404, "Monitor not found")
    return m


@router.get("/monitors/{mid}")
def get_monitor(mid: str, request: Request):
    p = security.require(request)
    m = _public(_mon(p, mid))
    m["running"] = get_scheduler().is_running(mid)
    runs = store.q("SELECT id, scan_id, status, started, finished, summary, trigger FROM monitor_runs WHERE monitor_id=? ORDER BY started DESC LIMIT 60", (mid,))
    for r in runs:
        r["summary"] = store.jload(r["summary"], {})
    m["runs"] = runs
    states = store.q("SELECT * FROM finding_state WHERE monitor_id=?", (mid,))
    states.sort(key=lambda s: ({"open": 0, "accepted": 1, "fixed": 2}.get(s["status"], 3), -SEV_RANK.get(s["severity"] or "info", 0), -s["last_seen"]))
    m["findings"] = [{k: v for k, v in s.items() if k not in ("org_id", "monitor_id")} for s in states]
    return m


@router.put("/monitors/{mid}")
def update_monitor(mid: str, body: MonitorPatch, request: Request):
    p = security.require(request, "admin")
    m = _mon(p, mid)
    if body.interval_minutes is not None or (body.enabled and not m["enabled"]):
        from .models import ScanConfig
        monitor_gate(p.org_id, ScanConfig.model_validate(m["config"]), body.interval_minutes or m["interval_minutes"])
    sets, args = [], []
    if body.name is not None:
        sets.append("name=?"); args.append(body.name.strip() or m["name"])
    if body.enabled is not None:
        sets.append("enabled=?"); args.append(int(body.enabled))
        if body.enabled and not m["enabled"]:
            sets.append("next_run=?"); args.append(next_run_after(time.time(), body.interval_minutes or m["interval_minutes"]))
    if body.interval_minutes is not None:
        sets.append("interval_minutes=?"); args.append(body.interval_minutes)
        sets.append("next_run=?"); args.append(next_run_after(m["last_run"] or time.time(), body.interval_minutes))
    if body.alert_min_severity is not None:
        _check_sev(body.alert_min_severity)
        sets.append("alert_min_severity=?"); args.append(body.alert_min_severity)
    if body.channel_ids is not None:
        _channels_ok(p.org_id, body.channel_ids)
        sets.append("channel_ids=?"); args.append(json.dumps(body.channel_ids))
    if sets:
        store.x(f"UPDATE monitors SET {', '.join(sets)} WHERE id=? AND org_id=?", (*args, mid, p.org_id))
        store.audit(p.org_id, p.user_id, "monitor.update", m["target"], body.model_dump(exclude_none=True), security.client_ip(request))
    return get_monitor(mid, request)


@router.delete("/monitors/{mid}")
def delete_monitor(mid: str, request: Request):
    p = security.require(request, "admin")
    m = _mon(p, mid)
    for t in ("finding_state", "monitor_runs"):
        store.x(f"DELETE FROM {t} WHERE monitor_id=? AND org_id=?", (mid, p.org_id))
    store.x("DELETE FROM monitors WHERE id=? AND org_id=?", (mid, p.org_id))
    store.audit(p.org_id, p.user_id, "monitor.delete", m["target"], ip=security.client_ip(request))
    return {"ok": True}


@router.post("/monitors/{mid}/run")
async def run_now(mid: str, request: Request):
    p = security.require(request, "member")
    _mon(p, mid)
    run_id = get_scheduler().trigger(p.org_id, mid, "manual")
    if not run_id:
        raise HTTPException(409, "A run is already in progress")
    store.audit(p.org_id, p.user_id, "monitor.run", mid, ip=security.client_ip(request))
    return {"run_id": run_id}


@router.get("/monitors/{mid}/runs/{run_id}")
def get_run(mid: str, run_id: str, request: Request):
    p = security.require(request)
    r = store.q("SELECT * FROM monitor_runs WHERE id=? AND monitor_id=? AND org_id=?", (run_id, mid, p.org_id), one=True)
    if not r:
        raise HTTPException(404, "Run not found")
    r["summary"], r["diff"] = store.jload(r["summary"], {}), store.jload(r["diff"], {})
    r.pop("org_id", None)
    return r


class Accept(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    days: int = Field(90, ge=1, le=365)


@router.post("/monitors/{mid}/findings/{fp}/accept")
def accept(mid: str, fp: str, body: Accept, request: Request):
    p = security.require(request, "admin")
    if not store.x("""UPDATE finding_state SET status='accepted', accepted_by=?, accepted_reason=?, accepted_until=?
                      WHERE monitor_id=? AND fingerprint=? AND org_id=? AND status='open'""",
                   (p.email, body.reason, time.time() + body.days * 86400, mid, fp, p.org_id)):
        raise HTTPException(404, "Open finding not found")
    store.audit(p.org_id, p.user_id, "finding.accept_risk", fp, {"monitor": mid, "reason": body.reason, "days": body.days}, security.client_ip(request))
    return {"ok": True}


@router.post("/monitors/{mid}/findings/{fp}/reopen")
def reopen(mid: str, fp: str, request: Request):
    p = security.require(request, "admin")
    if not store.x("""UPDATE finding_state SET status='open', accepted_by=NULL, accepted_reason=NULL, accepted_until=NULL
                      WHERE monitor_id=? AND fingerprint=? AND org_id=? AND status='accepted'""", (mid, fp, p.org_id)):
        raise HTTPException(404, "Accepted finding not found")
    store.audit(p.org_id, p.user_id, "finding.reopen", fp, {"monitor": mid}, security.client_ip(request))
    return {"ok": True}


# --- alert channels ------------------------------------------------------------
class ChannelIn(BaseModel):
    kind: str
    name: str = Field(max_length=80)
    url: str = Field(max_length=2048)
    min_severity: str = "high"
    events: List[str] = Field(default_factory=lambda: ["new", "regressed", "failed"])

    @field_validator("min_severity")
    @classmethod
    def _valid_sev(cls, v):
        return _check_sev(v)

    @field_validator("events")
    @classmethod
    def _ev(cls, v):
        bad = set(v) - {"new", "regressed", "fixed", "failed", "exploited"}
        if bad or not v:
            raise ValueError("events must be a non-empty subset of new, regressed, fixed, failed, exploited")
        return v


@router.get("/channels")
def channels(request: Request):
    p = security.require(request)
    return alerts.list_channels(p.org_id)


@router.post("/channels", status_code=201)
async def create_channel(body: ChannelIn, request: Request):
    p = security.require(request, "admin")
    if body.kind not in alerts.KINDS:
        raise HTTPException(400, "kind must be webhook, slack, email, discord or teams")
    if body.kind == "email":
        from .monitoring import mailer
        if not mailer.configured():
            raise HTTPException(400, "E-mail alerts need an SMTP server (set CATAPHRACT_SMTP_HOST and related settings)")
        try:
            url = ",".join(mailer.parse_recipients(body.url))
        except mailer.MailError as e:
            raise HTTPException(400, str(e))
    else:
        try:
            url = await alerts.validate_channel_url(body.kind, body.url)
        except alerts.ChannelError as e:
            raise HTTPException(400, str(e))
    res = alerts.create(p.org_id, body.kind, body.name.strip() or body.kind, url, body.min_severity, body.events)
    store.audit(p.org_id, p.user_id, "alert_channel.create", body.name, {"kind": body.kind}, security.client_ip(request))
    return res  # signing secret is returned exactly once


@router.delete("/channels/{cid}")
def delete_channel(cid: str, request: Request):
    p = security.require(request, "admin")
    if not alerts.delete(p.org_id, cid):
        raise HTTPException(404, "Channel not found")
    for m in store.q("SELECT id, channel_ids FROM monitors WHERE org_id=?", (p.org_id,)):
        ids = [c for c in store.jload(m["channel_ids"], []) if c != cid]
        store.x("UPDATE monitors SET channel_ids=? WHERE id=?", (json.dumps(ids), m["id"]))
    store.audit(p.org_id, p.user_id, "alert_channel.delete", cid, ip=security.client_ip(request))
    return {"ok": True}


@router.post("/channels/{cid}/test")
async def test_channel(cid: str, request: Request):
    p = security.require(request, "admin")
    if not store.q("SELECT 1 AS x FROM alert_channels WHERE id=? AND org_id=?", (cid, p.org_id), one=True):
        raise HTTPException(404, "Channel not found")
    payload = {"event": "monitor.test", "sent_at": int(time.time()), "monitor": {"id": None, "name": "test", "target": None},
               "run": {"id": None, "status": "test", "summary": {}}, "findings": {}, "dashboard_url": None}
    return await alerts.deliver(p.org_id, cid, payload)


@router.get("/deliveries")
def deliveries(request: Request):
    p = security.require(request)
    return store.q("""SELECT d.*, c.name AS channel FROM alert_deliveries d LEFT JOIN alert_channels c ON c.id=d.channel_id
                      WHERE d.org_id=? ORDER BY d.id DESC LIMIT 100""", (p.org_id,))
