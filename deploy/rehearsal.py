"""Failure rehearsal for a compose deployment (roadmap 4.1). Run it on the host, next to docker-compose.yml.

    CATAPHRACT_SMOKE_KEY=... python deploy/rehearsal.py --url https://staging.example.com --target https://your-site/

  1. Worker lost mid-scan: starts a scan, kills the worker container (SIGKILL, like a crash or an out-of-memory kill)
     while the scan runs, starts a new worker, and requires the scan to be picked up again and finish as completed.
  2. Database outage: stops PostgreSQL for --outage seconds. The API must keep answering (with an error, not a hang),
     recover on its own once the database is back, and a new scan must complete.

It prints how long each recovery took; record those times in docs/OPERATIONS.md. The target must be a site you own
and may scan: the passive "basic" profile is used, and the scan must still be running when the worker is killed, so
use a site with enough pages that a scan takes over a minute. This disrupts the deployment it runs against: use
staging, never production. The organization API key is read from CATAPHRACT_SMOKE_KEY only.

Exit code 0 means every step passed.
"""
from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import time
import urllib.error
from pathlib import Path
from typing import Callable, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import smoke

check = smoke.check


def compose(cmd: list, *args: str) -> None:
    print("     $", " ".join([*cmd, *args]), flush=True)
    subprocess.run([*cmd, *args], check=True)


def gate(base: str, key: str, scan_id: str) -> Dict:
    try:
        status, _, body = smoke.fetch(f"{base}/api/ci/scans/{scan_id}/gate?fail_on=critical", key)
    except (urllib.error.URLError, OSError):
        return {}
    return smoke.as_json(body) if status == 200 else {}


def wait_for(pred: Callable[[], bool], timeout: float, every: float = 2.0) -> Optional[float]:
    """Seconds until pred() held, or None after timeout. Errors count as not yet."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if pred():
                return time.time() - t0
        except (urllib.error.URLError, OSError, ValueError):
            pass
        time.sleep(every)
    return None


def start_scan(base: str, key: str, target: str, profile: str) -> str:
    status, _, body = smoke.fetch(base + "/api/scans", key, "POST", {"target": target, "authorized": True, "profile": profile})
    if status != 201:
        sys.exit(f"could not start a scan: {status} {body[:300].decode('utf-8', 'replace')}")
    return smoke.as_json(body)["id"]


def worker_loss(a: argparse.Namespace, base: str, key: str, dc: list) -> None:
    print("\n--- 1. worker lost mid-scan", flush=True)
    sid = start_scan(base, key, a.target, a.profile)
    print(f"     scan {sid}", flush=True)
    if not check("scan running", wait_for(lambda: gate(base, key, sid).get("status") == "running", 180) is not None):
        return
    time.sleep(a.kill_after)
    if gate(base, key, sid).get("done"):
        check("scan still running when the worker is killed", False, "it finished first: use a target with more pages")
        return
    compose(dc, "kill", a.worker_service)
    killed = time.time()
    compose(dc, "up", "-d", "--no-deps", a.worker_service)
    took = wait_for(lambda: gate(base, key, sid).get("done", False), a.wait, 3)
    g = gate(base, key, sid)
    if check("scan finished after the worker was lost", took is not None, "" if took is not None else f"still {g.get('status')} after {a.wait}s"):
        ok = g.get("status") == "completed"
        check("scan completed on the replacement worker", ok,
              "" if ok else f"{g.get('status')}: {smoke.fetch(f'{base}/api/scans/{sid}', key)[2][:300].decode('utf-8', 'replace')}")
        print(f"     recovered and finished {time.time() - killed:.0f}s after the kill", flush=True)


def db_outage(a: argparse.Namespace, base: str, key: str, dc: list) -> None:
    print("\n--- 2. database outage", flush=True)
    compose(dc, "stop", a.db_service)
    stopped = time.time()
    t0 = time.time()
    try:
        status, _, _ = smoke.fetch(base + "/api/auth/state")
        check("API answers during the outage", status >= 500, f"{status} after {time.time() - t0:.1f}s")
    except (urllib.error.URLError, OSError) as e:
        check("API answers during the outage", False, f"{type(e).__name__} after {time.time() - t0:.1f}s")
    time.sleep(max(0.0, a.outage - (time.time() - stopped)))
    compose(dc, "start", a.db_service)
    back = time.time()
    took = wait_for(lambda: smoke.fetch(base + "/api/auth/state")[0] == 200, 180)
    if check("API recovered without a restart", took is not None, "" if took is not None else "not back after 180s"):
        print(f"     API answering {took:.0f}s after the database came back", flush=True)
    sid = start_scan(base, key, a.target, a.profile)
    took = wait_for(lambda: gate(base, key, sid).get("done", False), a.wait, 3)
    g = gate(base, key, sid)
    ok = took is not None and g.get("status") == "completed"
    check("a new scan completes after the outage", ok, "" if ok else f"{g.get('status')}")
    print(f"     scan {sid} finished {time.time() - back:.0f}s after the database came back", flush=True)


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", required=True, help="deployment URL, e.g. https://staging.example.com")
    ap.add_argument("--target", required=True, help="a site you own and may scan")
    ap.add_argument("--profile", default="basic")
    ap.add_argument("--compose", default="docker compose", help='compose command, e.g. "docker compose -p staging"')
    ap.add_argument("--worker-service", default="worker")
    ap.add_argument("--db-service", default="db")
    ap.add_argument("--kill-after", type=float, default=5, help="seconds the scan runs before the worker is killed")
    ap.add_argument("--outage", type=float, default=20, help="seconds the database stays down")
    ap.add_argument("--wait", type=int, default=600, help="seconds to wait for each scan")
    ap.add_argument("--ca-file", default="", help="CA bundle for a private CA (default: system store)")
    ap.add_argument("--skip", choices=("worker", "database"), action="append", default=[])
    a = ap.parse_args(argv)
    key = os.environ.get("CATAPHRACT_SMOKE_KEY", "").strip()
    if not key:
        ap.error("set CATAPHRACT_SMOKE_KEY to an organization API key")
    if a.ca_file:
        smoke.trust(a.ca_file)
    base, dc = a.url.rstrip("/"), shlex.split(a.compose)
    if "worker" not in a.skip:
        worker_loss(a, base, key, dc)
    if "database" not in a.skip:
        db_outage(a, base, key, dc)
    print(f"\n{'PASS' if not smoke.failures else 'FAIL'}: {len(smoke.failures)} failed"
          f"{': ' + ', '.join(smoke.failures) if smoke.failures else ''}")
    return 1 if smoke.failures else 0


if __name__ == "__main__":
    sys.exit(main())
