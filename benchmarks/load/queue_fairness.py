"""Queue load and fairness test (roadmap 4.5): one organization floods the queue, others each submit one task, and
simulated workers drain it through the real claim/finish code. Measures throughput, claim latency and how long the
other organizations wait.

    cd backend
    CATAPHRACT_DATABASE_URL=postgresql://... python ../benchmarks/load/queue_fairness.py --workers 8 --burst 200

Use a database of its own: it adds tasks of kind "load_test" and removes them at the end, and a real worker on the same
database would claim them. Exit code 1 when an organization outside the burst waits longer than --max-wait seconds, or
when the flooding organization ever has more tasks running than CATAPHRACT_MAX_TASKS_PER_ORG.

What it doesn't measure: real scans. A scan's cost is Chromium, the target and the scanners, not the queue; measure
simultaneous scans per worker size on staging (docs/OPERATIONS.md, "Load and fairness").
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
from app import config, db, store, taskqueue  # noqa: E402

KIND = "load_test"


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, round(p / 100 * (len(xs) - 1)))] if xs else 0.0


def run(workers: int, burst: int, others: int, task_s: float, late_s: float) -> dict:
    store.init()
    store.x("DELETE FROM tasks WHERE kind=?", (KIND,))
    started: dict = {}
    claims: list = []
    lock = threading.Lock()
    stop = threading.Event()

    def worker():
        while not stop.is_set():
            t0 = time.perf_counter()
            t = taskqueue.claim()
            dt = time.perf_counter() - t0
            if not t:
                time.sleep(0.01)
                continue
            with lock:
                claims.append(dt)
                started[t["id"]] = time.time()
            if t["kind"] == KIND:
                time.sleep(task_s)      # the work itself
            taskqueue.finish(t, "done")

    t_begin = time.time()
    for i in range(burst):
        taskqueue.enqueue(KIND, "org_burst", f"b{i}", {"i": i})
    pool = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for th in pool:
        th.start()
    time.sleep(late_s)                  # the others arrive once the burst is already queued and running
    other_ids = {taskqueue.enqueue(KIND, f"org_{j}", f"o{j}", {"j": j}): f"org_{j}" for j in range(others)}
    deadline = time.time() + 600
    while time.time() < deadline:
        left = store.q("SELECT COUNT(*) AS n FROM tasks WHERE kind=? AND status IN ('queued','running')", (KIND,), one=True)["n"]
        if not left:
            break
        time.sleep(0.05)
    stop.set()
    for th in pool:
        th.join(timeout=5)
    total_s = time.time() - t_begin
    rows = store.q("SELECT id, org_id, created, started, finished FROM tasks WHERE kind=?", (KIND,))
    store.x("DELETE FROM tasks WHERE kind=?", (KIND,))
    waits = {r["id"]: started.get(r["id"], r["started"] or r["finished"]) - r["created"] for r in rows}
    other_waits = [waits[i] for i in other_ids]
    # The most tasks of the flooding organization that ran at once (the cap is MAX_TASKS_PER_ORG).
    edges = sorted([(started.get(r["id"], r["started"]), 1) for r in rows if r["org_id"] == "org_burst" and r["finished"]]
                   + [(r["finished"], -1) for r in rows if r["org_id"] == "org_burst" and r["finished"]])
    running = peak = 0
    for _, step in edges:
        running += step
        peak = max(peak, running)
    burst_waits = [w for i, w in waits.items() if i not in other_ids]
    return {
        "database": db.database().dialect, "workers": workers, "burst": burst, "others": others, "task_s": task_s,
        "max_tasks_per_org": config.MAX_TASKS_PER_ORG, "burst_running_peak": peak, "finished": len(rows), "seconds": round(total_s, 2),
        "tasks_per_s": round(len(rows) / total_s, 1),
        "claim_ms_p50": round(pct(claims, 50) * 1000, 1), "claim_ms_p95": round(pct(claims, 95) * 1000, 1),
        "burst_wait_s_p50": round(pct(burst_waits, 50), 2), "burst_wait_s_max": round(max(burst_waits or [0]), 2),
        "other_wait_s_max": round(max(other_waits or [0]), 2),
        "other_wait_s_mean": round(statistics.mean(other_waits), 2) if other_waits else 0,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--burst", type=int, default=200, help="tasks the flooding organization submits")
    ap.add_argument("--others", type=int, default=5, help="other organizations, one task each")
    ap.add_argument("--task-ms", type=int, default=200, help="how long each task takes")
    ap.add_argument("--late-ms", type=int, default=500, help="when the other organizations submit, after the burst")
    ap.add_argument("--max-wait", type=float, default=None,
                    help="fail if another organization waits longer (default: three task durations plus 1 s)")
    a = ap.parse_args(argv)
    r = run(a.workers, a.burst, a.others, a.task_ms / 1000, a.late_ms / 1000)
    limit = a.max_wait if a.max_wait is not None else 3 * a.task_ms / 1000 + 1
    r["max_wait_allowed_s"] = limit
    r["fair"] = (r["other_wait_s_max"] <= limit and r["finished"] == a.burst + a.others
                 and r["burst_running_peak"] <= r["max_tasks_per_org"])
    print(json.dumps(r, indent=2))
    return 0 if r["fair"] else 1


if __name__ == "__main__":
    sys.exit(main())
