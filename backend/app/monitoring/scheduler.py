"""Continuous monitoring scheduler: runs monitor scans on their interval, diffs findings
against the stored lifecycle state, records run history and dispatches alerts."""
from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from typing import Dict, Optional, Set

from .. import background, config, coverage, store
from ..models import ScanConfig
from ..orchestrator import get_manager
from . import alerts, diff

log = logging.getLogger("cataphract.monitoring")
TICK_S = 20
SWEEP_S = 300   # how often jobs without a task are looked for
KEEP_RUNS = 200
STATE_COLS = ("status", "check_id", "owasp", "title", "severity", "url", "parameter", "first_seen", "last_seen", "fixed_at",
              "reopened", "last_scan_id", "finding_id", "accepted_by", "accepted_reason", "accepted_until")


def seal_config(cfg_json: str) -> str:
    """Monitor configs may carry auth headers / API identities: encrypt at rest."""
    from .. import security
    return "enc:" + security.fernet().encrypt(cfg_json.encode()).decode()


def open_config(raw: str) -> Dict:
    from .. import security
    if raw and raw.startswith("enc:"):
        return json.loads(security.fernet().decrypt(raw[4:].encode()).decode())
    return store.jload(raw, {})


def load_monitor(org_id: str, mid: str) -> Optional[Dict]:
    m = store.q("SELECT * FROM monitors WHERE id=? AND org_id=?", (mid, org_id), one=True)
    if m:
        m["config"] = open_config(m["config"])
        m["channel_ids"] = store.jload(m["channel_ids"], [])
        m["last_summary"] = store.jload(m["last_summary"], None)
    return m


def next_run_after(now: float, interval_minutes: int) -> float:
    jitter = min(60.0, interval_minutes * 60 * 0.05) * random.random()
    return now + interval_minutes * 60 + jitter


class Scheduler:
    def __init__(self):
        self.running: Set[str] = set()
        self.task: Optional[asyncio.Task] = None
        self._swept = 0.0

    def start(self):
        for r in store.q("SELECT id, config FROM monitors"):  # migrate legacy plaintext configs
            if r["config"] and not r["config"].startswith("enc:"):
                store.x("UPDATE monitors SET config=? WHERE id=?", (seal_config(r["config"]), r["id"]))
        if config.ROLE == "all":  # single process: anything "running" died with the previous process
            for r in store.q("SELECT id FROM monitor_runs WHERE status IN ('running','queued')"):
                store.x("UPDATE monitor_runs SET status='failed', finished=?, summary=? WHERE id=?",
                        (time.time(), json.dumps({"error": "Interrupted by server restart"}), r["id"]))
        if config.ROLE == "api":
            return  # web nodes never schedule; a worker holds the scheduler lease
        self.task = asyncio.get_running_loop().create_task(self._loop())

    def stop(self):
        """Stop scheduling and let another worker take over (a worker that is shutting down)."""
        from .. import taskqueue
        if self.task:
            self.task.cancel()
        if taskqueue.distributed():
            taskqueue.release_lease("scheduler")

    async def _loop(self):
        from .. import jobs, taskqueue
        while True:
            leader = (not taskqueue.distributed()) or taskqueue.acquire_lease("scheduler")
            if leader:
                try:
                    await self.tick()
                except Exception:  # never let the scheduler die
                    log.exception("monitor tick failed")
                try:
                    from ..asm.service import get_runner
                    await get_runner().tick()
                except Exception:
                    log.exception("asm tick failed")
                try:
                    from ..intel import service as intel_service
                    await intel_service.tick()
                except Exception:
                    log.exception("intel refresh failed")
                try:
                    from datetime import datetime, timezone
                    from .. import posture
                    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
                    if getattr(self, "_posture_day", None) != today:
                        self._posture_day = today
                        await asyncio.to_thread(posture.snapshot_all)
                except Exception:
                    log.exception("posture snapshot failed")
                try:
                    from datetime import datetime, timezone
                    from .. import retention
                    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
                    if getattr(self, "_retention_day", None) != today:
                        self._retention_day = today
                        await asyncio.to_thread(retention.sweep)
                except Exception:
                    log.exception("retention sweep failed")
                try:
                    from .. import ticketing
                    await ticketing.sync_due()
                except Exception:
                    log.exception("ticket status sync failed")
                try:
                    from ..cloud import service as cloud_service
                    await cloud_service.tick()
                except Exception:
                    log.exception("cloud schedule tick failed")
                try:
                    from .. import entitlements
                    if entitlements.expire_trials():
                        log.info("downgraded expired trials / lapsed subscriptions to Free")
                except Exception:
                    log.exception("subscription expiry sweep failed")
                if taskqueue.distributed():
                    try:
                        n = taskqueue.reap()
                        if n:
                            log.warning("recovered %d task(s) from lost workers", n)
                    except Exception:
                        log.exception("reaper failed")
                    try:
                        if time.time() - self._swept >= SWEEP_S:
                            self._swept = time.time()
                            jobs.sweep()
                    except Exception:
                        log.exception("orphaned job sweep failed")
            await asyncio.sleep(TICK_S)

    def is_running(self, mid: str) -> bool:
        from .. import taskqueue
        if taskqueue.distributed():
            return store.q("SELECT 1 AS x FROM monitor_runs WHERE monitor_id=? AND status IN ('queued','running')", (mid,), one=True) is not None
        return mid in self.running

    async def tick(self):
        now = time.time()
        for m in store.q("SELECT id, org_id, interval_minutes FROM monitors WHERE enabled=1 AND next_run IS NOT NULL AND next_run<=?", (now,)):
            if self.is_running(m["id"]):
                continue
            # claim the slot first so a slow run is never started twice
            store.x("UPDATE monitors SET next_run=? WHERE id=?", (next_run_after(now, m["interval_minutes"]), m["id"]))
            self.trigger(m["org_id"], m["id"], "schedule")

    def trigger(self, org_id: str, mid: str, trigger: str) -> Optional[str]:
        from .. import taskqueue
        if self.is_running(mid):
            return None
        mon = load_monitor(org_id, mid)
        if not mon:
            return None
        if taskqueue.distributed():
            run_id = store.new_id("run")
            store.x("INSERT INTO monitor_runs (id, org_id, monitor_id, status, started, trigger) VALUES (?,?,?,?,?,?)",
                    (run_id, org_id, mid, "queued", time.time(), trigger))
            taskqueue.enqueue("monitor_run", org_id, run_id, {"monitor_id": mid})
            return run_id
        self.running.add(mid)
        run_id = store.new_id("run")
        store.x("INSERT INTO monitor_runs (id, org_id, monitor_id, status, started, trigger) VALUES (?,?,?,?,?,?)",
                (run_id, org_id, mid, "running", time.time(), trigger))
        background.spawn(self._run(mon, run_id))
        return run_id

    async def run_task(self, org_id: str, mid: str, run_id: str):
        """Worker entry point for a queued monitor run."""
        mon = load_monitor(org_id, mid)
        if not mon:
            store.x("UPDATE monitor_runs SET status='failed', finished=? WHERE id=?", (time.time(), run_id))
            return
        store.x("UPDATE monitor_runs SET status='running', started=? WHERE id=?", (time.time(), run_id))
        self.running.add(mid)
        await self._run(mon, run_id)

    async def _run(self, mon: Dict, run_id: str):
        try:
            await self._execute(mon, run_id)
        except Exception as e:
            log.exception("monitor run failed")
            store.x("UPDATE monitor_runs SET status='failed', finished=?, summary=? WHERE id=?",
                    (time.time(), json.dumps({"error": f"{type(e).__name__}: {e}"}), run_id))
            store.x("UPDATE monitors SET last_status='failed', last_run=? WHERE id=?", (time.time(), mon["id"]))
        finally:
            self.running.discard(mon["id"])

    async def _execute(self, mon: Dict, run_id: str):
        cfg = ScanConfig.model_validate(mon["config"])
        # Every scheduled run is gated and metered like a manual scan: a plan change, an exhausted quota or no credits
        # skips the run (recorded and alerted) instead of scanning outside what the plan pays for.
        from fastapi import HTTPException
        from .. import assets, entitlements
        from ..scan_gate import plan_scan
        try:
            entitlements.require(mon["org_id"], "web.scheduled_scans")
            plan = plan_scan(mon["org_id"], cfg, None)
            asset = assets.resolve_for_scan(mon["org_id"], mon["attested_by"], plan["asset_kind"], mon["target"], plan["op"])
            charged = entitlements.spend(mon["org_id"], plan["op"], ref=f"monitor:{mon['id']}")
        except HTTPException as e:
            now = time.time()
            summary = {"error": f"Run skipped: {e.detail}", "skipped": True}
            store.x("UPDATE monitor_runs SET status='skipped', finished=?, summary=? WHERE id=?", (now, json.dumps(summary), run_id))
            store.x("UPDATE monitors SET last_status='skipped', last_run=? WHERE id=?", (now, mon["id"]))
            await self._alert(mon, {"id": run_id, "status": "skipped", "summary": summary}, "monitor.scan_failed", None)
            return
        scan = get_manager().start(mon["target"], cfg, mon["org_id"], mon["attested_by"], monitor_id=mon["id"],
                                   meta={"asset_id": asset["id"], "division": plan["division"], "profile": plan["profile"],
                                         "credits": charged, "tools": plan.get("tools", []), "features": plan.get("features")})
        entitlements.count_scan(mon["org_id"], plan["division"])
        store.x("UPDATE monitor_runs SET scan_id=? WHERE id=?", (scan.id, run_id))
        store.audit(mon["org_id"], None, "monitor.scan", mon["target"], {"monitor": mon["id"], "scan_id": scan.id})
        await scan.done.wait()
        if scan.abandoned:
            return  # this worker lost the run; whoever recovered it records the outcome
        snap = scan.snapshot(full=True)
        now = time.time()
        run = {"id": run_id, "scan_id": scan.id, "status": snap["status"]}
        if snap["status"] != "completed":
            summary = {"error": snap.get("error") or f"scan {snap['status']}", "scan_status": snap["status"]}
            run["summary"] = summary
            store.x("UPDATE monitor_runs SET status='failed', finished=?, summary=? WHERE id=?", (now, json.dumps(summary), run_id))
            store.x("UPDATE monitors SET last_status='failed', last_run=?, last_scan_id=? WHERE id=?", (now, scan.id, mon["id"]))
            await self._alert(mon, run, "monitor.scan_failed", None)
            return
        prev = {r["fingerprint"]: r for r in store.q("SELECT * FROM finding_state WHERE monitor_id=?", (mon["id"],))}
        ran = {m["id"] for m in snap["modules"] if m["status"] == "completed"}
        res = diff.compute(prev, snap["findings"], True, ran, now, scan.id, coverage.tools_completed(snap))
        for u in res["updates"]:
            store.x(f"""INSERT INTO finding_state (org_id, monitor_id, fingerprint, {", ".join(STATE_COLS)})
                        VALUES (?,?,?,{",".join("?" * len(STATE_COLS))})
                        ON CONFLICT (monitor_id, fingerprint) DO UPDATE SET {", ".join(f"{c}=excluded.{c}" for c in STATE_COLS)}""",
                    (mon["org_id"], mon["id"], u["fingerprint"], *[u.get(c) for c in STATE_COLS]))
        open_rows = store.q("SELECT severity, COUNT(*) AS n FROM finding_state WHERE monitor_id=? AND status='open' GROUP BY severity", (mon["id"],))
        s = snap["summary"]
        summary = {"grade": s["grade"], "risk_score": s["risk_score"], "severity_counts": s["severity_counts"],
                   "open_by_severity": {r["severity"]: r["n"] for r in open_rows}, "open_total": sum(r["n"] for r in open_rows),
                   "incomplete": snap["incomplete"], "changes": res["counts"], "requests": snap.get("requests"),
                   "duration_s": round((snap.get("finished") or now) - (snap.get("started") or now), 1)}
        run["summary"] = summary
        store.x("UPDATE monitor_runs SET status='completed', finished=?, summary=?, diff=? WHERE id=?",
                (now, json.dumps(summary), json.dumps(res["diff"], default=str), run_id))
        store.x("UPDATE monitors SET last_status='completed', last_run=?, last_scan_id=?, last_summary=? WHERE id=?",
                (now, scan.id, json.dumps(summary), mon["id"]))
        old = store.q("SELECT id FROM monitor_runs WHERE monitor_id=? ORDER BY started DESC LIMIT 100000 OFFSET ?", (mon["id"], KEEP_RUNS))
        for r in old:
            store.x("DELETE FROM monitor_runs WHERE id=?", (r["id"],))
        await self._alert(mon, run, "monitor.findings_changed", res["diff"])

    async def _alert(self, mon: Dict, run: Dict, event: str, d: Optional[Dict]):
        for cid in mon["channel_ids"]:
            ch = store.q("SELECT id, min_severity, events, enabled FROM alert_channels WHERE id=? AND org_id=?", (cid, mon["org_id"]), one=True)
            if not ch or not ch["enabled"]:
                continue
            events = store.jload(ch["events"], [])
            if event == "monitor.scan_failed":
                if "failed" in events:
                    await alerts.deliver(mon["org_id"], cid, alerts.build_payload(event, mon, run, {}), mon["id"], run["id"])
                continue
            floor = max(ch["min_severity"], mon["alert_min_severity"], key=lambda s: diff.SEV_RANK.get(s, 0))
            sel = diff.alertable(d or {}, floor, events)
            if sel:
                await alerts.deliver(mon["org_id"], cid, alerts.build_payload(event, mon, run, sel), mon["id"], run["id"])


def alert_lost(org_id: str, mid: str, run: Dict):
    """A monitor run was given up on: tell its channels, like any other failed run."""
    mon = load_monitor(org_id, mid)
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return  # no event loop (a maintenance command)
    if mon:
        background.spawn(get_scheduler()._alert(mon, run, "monitor.scan_failed", None))


_sched: Optional[Scheduler] = None


def get_scheduler() -> Scheduler:
    global _sched
    if _sched is None:
        _sched = Scheduler()
    return _sched
