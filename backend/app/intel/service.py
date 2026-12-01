"""Intel jobs: dependency-scan dispatch, periodic feed refresh, and 'now exploited' alerts.

When a KEV refresh adds CVEs, every organization with a recorded exposure to one of them
(a scanned target or a repository dependency) gets an `intel.kev_added` alert on channels
subscribed to the `exploited` event. The first-ever load of the catalog never alerts.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Dict, List, Optional

from .. import config, store
from . import feeds

log = logging.getLogger("cataphract.intel")
_running: set = set()
_last_refresh_check = 0.0


# ------------------------------------------------------------------ dependency scans
def dep_scan_running(repo_id: str) -> bool:
    from .. import taskqueue
    if taskqueue.distributed():
        return store.q("SELECT 1 AS x FROM dep_scans WHERE repo_id=? AND status IN ('queued','running')", (repo_id,), one=True) is not None
    return repo_id in _running


def start_dep_scan(org_id: str, repo_id: str) -> Optional[str]:
    from .. import taskqueue
    if dep_scan_running(repo_id):
        return None
    sid = store.new_id("deps")
    store.x("INSERT INTO dep_scans (id, org_id, repo_id, status, created) VALUES (?,?,?,?,?)", (sid, org_id, repo_id, "queued", time.time()))
    if taskqueue.distributed():
        taskqueue.enqueue("dep_scan", org_id, sid, {"repo_id": repo_id})
    else:
        _running.add(repo_id)  # claim before the task starts so a second request is refused
        asyncio.get_running_loop().create_task(run_dep_scan(org_id, sid, repo_id))
    return sid


async def run_dep_scan(org_id: str, sid: str, repo_id: str):
    from . import sca
    _running.add(repo_id)
    try:
        await sca.run(org_id, sid)
    finally:
        _running.discard(repo_id)


def load_dep_scan(org_id: str, sid: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM dep_scans WHERE id=? AND org_id=?", (sid, org_id), one=True)
    if not r:
        return None
    r["summary"] = store.jload(r["summary"], {})
    r["doc"] = store.jload(r["doc"], {})
    if r["doc"].get("findings"):
        from . import rescore
        r["summary"]["priority"] = rescore(r["doc"]["findings"])
        r["doc"]["findings"].sort(key=lambda f: -(f["intel"].get("score") or 0))
    repo = store.q("SELECT full_name FROM repositories WHERE id=? AND org_id=?", (r["repo_id"], org_id), one=True)
    r["repo_name"] = repo["full_name"] if repo else r["repo_id"]
    return r


# ------------------------------------------------------------------ container image scans
def start_image_scan(org_id: str, image: str) -> Optional[str]:
    """Queue a scan of a public container image. None when this org already has one running for the same image."""
    from .. import taskqueue
    if store.q("SELECT 1 AS x FROM image_scans WHERE org_id=? AND image=? AND status IN ('queued','running')",
               (org_id, image), one=True):
        return None
    sid = store.new_id("img")
    store.x("INSERT INTO image_scans (id, org_id, image, status, created) VALUES (?,?,?,?,?)", (sid, org_id, image, "queued", time.time()))
    if taskqueue.distributed():
        taskqueue.enqueue("image_scan", org_id, sid, {})
    else:
        asyncio.get_running_loop().create_task(run_image_scan(org_id, sid))
    return sid


async def run_image_scan(org_id: str, sid: str):
    from . import images
    await images.run(org_id, sid)


def load_image_scan(org_id: str, sid: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM image_scans WHERE id=? AND org_id=?", (sid, org_id), one=True)
    if not r:
        return None
    r["summary"] = store.jload(r["summary"], {})
    r["doc"] = store.jload(r["doc"], {})
    if r["doc"].get("findings"):
        from . import rescore
        r["summary"]["priority"] = rescore(r["doc"]["findings"])
        r["doc"]["findings"].sort(key=lambda f: -(f["intel"].get("score") or 0))
    return r


def recover():
    """Single-process mode: dependency and image scans interrupted by a restart are marked failed."""
    from .. import taskqueue
    if not taskqueue.distributed():
        for table in ("dep_scans", "image_scans"):
            store.x(f"UPDATE {table} SET status='failed', error='interrupted by a restart', finished=? WHERE status IN ('queued','running')",
                    (time.time(),))


# ------------------------------------------------------------------ feed refresh + alerts
def _due() -> bool:
    r = store.q("SELECT updated, ok FROM intel_feeds WHERE name='kev'", one=True)
    if not r or not r["updated"]:
        return True
    wait = config.INTEL_REFRESH_HOURS * 3600 if r["ok"] else 1800  # retry failures after 30 minutes
    return time.time() - r["updated"] >= wait


async def refresh(force: bool = False) -> Dict:
    if not config.INTEL_ENABLED:
        return {"ok": False, "error": "threat intelligence is disabled (CATAPHRACT_INTEL=0)"}
    if not force and not _due():
        return {"ok": True, "skipped": True}
    res = await feeds.refresh_kev()
    if res.get("added"):
        try:
            res["alerts"] = await alert_new_kev(res["added"])
        except Exception:
            log.exception("KEV alerting failed")
    # Refresh EPSS for CVEs that currently affect someone.
    cves = [r["cve"] for r in store.q("SELECT DISTINCT cve FROM intel_exposures LIMIT 5000")]
    if cves:
        try:
            await feeds.epss_lookup(cves)
        except Exception:
            log.exception("EPSS refresh failed")
    return res


async def tick():
    """Called from the scheduler loop (leader only)."""
    global _last_refresh_check
    if not config.INTEL_ENABLED or time.time() - _last_refresh_check < 300:
        return
    _last_refresh_check = time.time()
    if _due():
        await refresh()


def build_kev_payload(org_id: str, items: List[Dict]) -> Dict:
    return {"event": "intel.kev_added", "sent_at": int(time.time()), "org_id": org_id, "cves": items,
            "dashboard_url": f"{config.PUBLIC_URL.rstrip('/')}/#/intel"}


async def alert_new_kev(added: List[str]) -> int:
    from ..monitoring import alerts
    exp = feeds.exposures_for(added)
    if not exp:
        return 0
    kev = feeds.kev_lookup(added)
    by_org: Dict[str, Dict[str, Dict]] = {}
    for e in exp:
        k = kev.get(e["cve"]) or {}
        item = by_org.setdefault(e["org_id"], {}).setdefault(e["cve"], {
            "cve": e["cve"], "name": k.get("name"), "date_added": k.get("date_added"), "due_date": k.get("due_date"),
            "ransomware": k.get("ransomware"), "affected": []})
        item["affected"].append({"kind": e["source_kind"], "id": e["source_id"], "title": e["title"], "ref": e["ref"]})
    sent = 0
    for org_id, items in by_org.items():
        payload = build_kev_payload(org_id, list(items.values()))
        store.audit(org_id, None, "intel.kev_added", ", ".join(sorted(items))[:300])
        for ch in alerts.list_channels(org_id):
            if ch["enabled"] and "exploited" in (ch["events"] or []):
                r = await alerts.deliver(org_id, ch["id"], payload)
                sent += int(bool(r.get("ok")))
    return sent
