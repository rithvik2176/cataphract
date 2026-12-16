"""Cataphract worker process (CATAPHRACT_ROLE=worker):  python -m app.worker

Claims tasks from the shared database queue and executes them: scans, remediation jobs,
monitor runs and attack-surface discoveries. Every worker competes for the scheduler lease;
exactly one schedules periodic work and reaps tasks from dead workers at any time.
Workers must share the data volume with web nodes (repository clones / worktrees).
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import time
import traceback

os.environ.setdefault("CATAPHRACT_ROLE", "worker")

from . import config, db, security, store, taskqueue  # noqa: E402
from .deploy import enforce_production_safety  # noqa: E402

log = logging.getLogger("cataphract.worker")


async def execute(t: dict):
    kind, org, ref, p = t["kind"], t["org_id"], t["ref_id"], t["payload"]
    if kind == "scan":
        from .models import ScanConfig
        from .orchestrator import Scan, get_manager
        scan = Scan(p["target"], ScanConfig.model_validate(p["config"]), org, p.get("user_id", ""), p.get("monitor_id"),
                    scan_id=ref, created=p.get("created"), meta=p.get("meta"))
        get_manager().run_local(scan)
        await scan.done.wait()
        return "cancelled" if scan.status == "cancelled" else "done" if scan.status == "completed" else "failed"
    if kind == "remediation":
        from .remediation.orchestrator import get_jobs
        await get_jobs().run_task(org, ref)
        return "done"
    if kind == "monitor_run":
        from .monitoring.scheduler import get_scheduler
        await get_scheduler().run_task(org, p["monitor_id"], ref)
        return "done"
    if kind == "asm_run":
        from .asm.service import get_runner
        await get_runner().run_task(org, p["domain_id"], ref)
        return "done"
    if kind == "agent_run":
        from .agents import workflow
        await workflow.execute(org, ref)
        return "done"
    if kind == "cloud_assessment":
        from .cloud import service as cloud_service
        await cloud_service.run(org, ref)
        return "done"
    if kind == "image_scan":
        from .intel import service as intel_service
        await intel_service.run_image_scan(org, ref)
        return "done"
    if kind == "dep_scan":
        from .intel import service as intel_service
        await intel_service.run_dep_scan(org, ref, p["repo_id"])
        return "done"
    if kind == "code_verification":
        from .services import verification_service
        return await verification_service.run(org, ref)
    if kind == "code_analysis":
        from .services import analysis_service
        return await analysis_service.run(org, ref)
    if kind == "si_reasoning":
        from .services import reasoning_service
        return await reasoning_service.run(org, ref)
    if kind == "pentest":
        from . import pentest
        await pentest.run(org, ref, p)
        r = store.q("SELECT status FROM pentests WHERE id=?", (ref,), one=True)
        return {"completed": "done", "cancelled": "cancelled"}.get((r or {}).get("status"), "failed")
    raise ValueError(f"unknown task kind {kind}")


def abandon(t: dict):
    """The task now belongs to another worker: stop the work that sends requests to the customer's systems. Read-only
    jobs run to their end; whatever they report is refused (taskqueue.finish)."""
    from .orchestrator import get_manager
    kind, ref = t["kind"], t["ref_id"]
    if kind == "scan":
        get_manager().abandon(ref)
    elif kind == "monitor_run":
        for s in list(get_manager().active.values()):
            if s.monitor_id == t["payload"]["monitor_id"]:
                get_manager().abandon(s.id)
    elif kind == "agent_run":
        from .agents import workflow
        workflow.abandon(ref)
    elif kind == "pentest":
        from . import pentest
        pentest.cancel_local(ref)


async def handle(t: dict):
    stop = asyncio.Event()

    async def beat():
        while not stop.is_set():
            try:
                state = await asyncio.to_thread(taskqueue.heartbeat, t)
                if state == "lost" and not stop.is_set():
                    log.error("task %s %s %s now belongs to another worker; stopping it here", t["id"], t["kind"], t["ref_id"])
                    abandon(t)
                    return
                if state == "cancel" and t["kind"] == "scan":
                    from .orchestrator import get_manager
                    get_manager().cancel(t["ref_id"])
            except Exception:
                log.exception("heartbeat failed")
            try:
                await asyncio.wait_for(stop.wait(), taskqueue.HEARTBEAT_S)
            except asyncio.TimeoutError:
                pass
    hb = asyncio.create_task(beat())
    try:
        log.info("task %s %s %s started", t["id"], t["kind"], t["ref_id"])
        status, error = await execute(t), None
    except Exception as e:
        log.error("task %s failed: %s", t["id"], traceback.format_exc()[-800:])
        status, error = "failed", f"{type(e).__name__}: {e}"
    finally:
        stop.set()
        await hb
    if taskqueue.finish(t, status, error):
        log.info("task %s finished: %s", t["id"], status)
    else:
        log.warning("task %s ended here as %s, but this worker no longer owned it; result ignored", t["id"], status)


async def drain(running: dict, seconds: float) -> int:
    """Let running tasks finish, then hand back the rest. Returns how many were handed back."""
    if running:
        log.info("stopping: waiting up to %ds for %d running task(s)", seconds, len(running))
        await asyncio.wait(list(running), timeout=seconds)
    n = 0
    for task, t in list(running.items()):
        if task.done():
            continue
        try:
            abandon(t)   # first, so the scan's last save cannot overwrite the state release() leaves
            if taskqueue.release(t):
                n += 1
                log.warning("task %s %s %s handed back", t["id"], t["kind"], t["ref_id"])
        except Exception:   # the reaper recovers it after a minute instead
            log.exception("could not hand back task %s", t["id"])
    return n


async def main():
    enforce_production_safety()
    from . import migrations, observability
    observability.setup()
    migrations.startup()
    security.fernet()
    from .monitoring.scheduler import get_scheduler
    get_scheduler().start()  # runs only while this worker holds the scheduler lease
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stopping.set)
        except (NotImplementedError, RuntimeError):  # Windows
            pass
    log.info("worker %s ready (concurrency %d, database %s)", taskqueue.WORKER_ID, config.WORKER_CONCURRENCY, db.database().dialect)
    # The event loop keeps only weak references to tasks: hold every running task here so a scan
    # can't be garbage-collected mid-run.
    running: dict = {}
    announced = 0.0
    while not stopping.is_set():
        if time.monotonic() - announced > taskqueue.HEARTBEAT_S:
            try:
                await asyncio.to_thread(taskqueue.worker_alive)
                announced = time.monotonic()
            except Exception:
                log.exception("worker heartbeat failed")
        if len(running) >= config.WORKER_CONCURRENCY:
            await asyncio.wait(list(running), timeout=1.0, return_when=asyncio.FIRST_COMPLETED)
            continue
        t = await asyncio.to_thread(taskqueue.claim)
        if not t:
            try:
                await asyncio.wait_for(stopping.wait(), 1.0)
            except asyncio.TimeoutError:
                pass
            continue
        task = asyncio.create_task(handle(t))
        running[task] = t
        task.add_done_callback(lambda done: running.pop(done, None))
    get_scheduler().stop()
    try:
        await asyncio.to_thread(taskqueue.worker_gone)
    except Exception:
        log.exception("could not sign the worker off")
    if await drain(running, config.DRAIN_SECONDS):
        # What is left is blocked in threads that cannot be interrupted. Its tasks already belong to other workers.
        logging.shutdown()
        os._exit(0)
    log.info("worker stopped")


if __name__ == "__main__":
    asyncio.run(main())
