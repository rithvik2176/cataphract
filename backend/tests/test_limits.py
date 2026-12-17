"""Scan time limit and container limits."""
import asyncio
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, db, orchestrator, report, store  # noqa: E402
from app.models import ScanConfig  # noqa: E402
from app.orchestrator import Scan  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    store.init()
    monkeypatch.setattr(config, "MAX_SCAN_MINUTES", 0.2 / 60)
    monkeypatch.setattr(orchestrator, "STOP_GRACE_S", 0.3)


def make(run):
    scan = Scan("https://shop.test/", ScanConfig(modules=["A01", "A02", "A05"]))
    scan._run = lambda: run(scan)
    return scan


def test_a_scan_over_its_limit_is_failed_and_marked_incomplete():
    async def run(scan):
        scan.modules["A01"]["status"] = "completed"
        scan.modules["A02"]["status"] = "running"
        await asyncio.sleep(30)
    scan, t0 = make(run), time.time()
    asyncio.run(scan.run())
    assert time.time() - t0 < 5
    d = db.get(scan.id, None) or scan.snapshot()
    assert d["status"] == "failed" and d["error"].startswith("Timed out") and d["finished"]
    mods = {m["id"]: m for m in d["modules"]}
    assert [mods[i]["status"] for i in ("A01", "A02", "A05", "A03")] == ["completed", "partial", "cancelled", "skipped"]
    assert "time limit" in mods["A02"]["error"] and "time limit" in mods["A05"]["error"]
    assert "Incomplete:" in report.to_html(d)


def test_work_that_will_not_stop_does_not_extend_the_limit():
    async def run(scan):
        for _ in range(100):
            try:
                await asyncio.sleep(0.1)
            except asyncio.CancelledError:
                pass

    async def main():
        scan = make(run)
        t0 = time.time()
        await scan.run()
        took = time.time() - t0
        for t in asyncio.all_tasks() - {asyncio.current_task()}:
            while not t.done():
                await asyncio.sleep(0.5)
        return scan, took
    scan, took = asyncio.run(main())
    assert scan.status == "failed" and took < 5


def test_a_timeout_inside_the_scan_is_not_the_limit():
    async def run(scan):
        raise asyncio.TimeoutError("inner")
    scan = make(run)
    asyncio.run(scan.run())
    assert scan.status == "failed" and "Timed out: the scan" not in scan.error


def test_a_quick_scan_completes():
    async def run(scan):
        return None
    scan = make(run)
    asyncio.run(scan.run())
    assert scan.status == "completed" and scan.error is None


def test_every_compose_service_has_limits():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    services = re.split(r"\n  (?=\w[\w-]*:\n)", text.split("\nservices:")[1].split("\nvolumes:")[0])[1:]
    assert len(services) == 8   # migrate, pre-migrate-backup, cataphract, worker, db, backup, offsite, caddy
    for s in services:
        for key in ("mem_limit", "cpus", "pids_limit"):
            assert re.search(rf"^    {key}: ", s, re.M), f"{s.split(':')[0]} has no {key}"


def test_compose_networks_keep_workers_and_the_database_apart():
    """Roadmap 2.2: only Caddy has an unfiltered way out; workers can't reach the API; the database can't reach out."""
    import yaml
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    nets = {name: set(s.get("networks", [])) for name, s in c["services"].items()}
    assert nets["db"] == {"data"} and nets["backup"] == {"data"} and nets["migrate"] == {"data"}
    assert nets["worker"] == {"data", "egress"} and nets["cataphract"] == {"edge", "data", "egress"}
    assert nets["caddy"] == {"public", "edge"}
    assert nets["offsite"] == {"egress"} and c["services"]["offsite"]["profiles"] == ["offsite"]   # never the database
    assert [n for n, s in nets.items() if "public" in s] == ["caddy"]
    n = c["networks"]
    assert n["data"]["internal"] and n["edge"]["internal"] and not (n["egress"] or {}).get("internal")
    opts = n["egress"]["driver_opts"]
    assert opts["com.docker.network.bridge.enable_icc"] == "false"
    script = (ROOT / "deploy" / "egress-firewall.sh").read_text()
    assert f'IF=${{CATAPHRACT_EGRESS_IF:-{opts["com.docker.network.bridge.name"]}}}' in script
    for blocked in ("10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8"):
        assert blocked in script
