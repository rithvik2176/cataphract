"""ASM: domain ownership verification, discovery runs, asset inventory, change tracking, alerts."""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import time
import traceback
from typing import Dict, List, Optional, Set

import httpx

from .. import background, config, store
from ..models import ScanConfig
from ..net import SafeClient, TargetError, host_allowed
from . import discovery as disc

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
DOMAIN_RX = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
DEV_DOMAINS = re.compile(r"(?:^|\.)(?:localhost|test)$")


class AsmError(Exception):
    pass


def normalize_domain(raw: str) -> str:
    d = (raw or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0].rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise AsmError("Invalid domain")
    if d == "localhost" and config.ALLOW_PRIVATE:
        return d
    if not DOMAIN_RX.match(d) or re.fullmatch(r"[\d.]+", d):
        raise AsmError("Enter a domain name such as example.com (not an IP or URL path)")
    if not host_allowed(d) and not config.ALLOW_PRIVATE:
        raise AsmError("Internal/reserved domain names are not allowed")
    return d


def new_token() -> str:
    return "cataphract-verification=" + secrets.token_urlsafe(24)


def instructions(dom: Dict) -> Dict:
    return {"dns": {"type": "TXT", "name": f"_cataphract-challenge.{dom['domain']}", "value": dom["token"]},
            "http": {"url": f"https://{dom['domain']}/.well-known/cataphract-verification.txt", "content": dom["token"]},
            "dev_attestation": bool(config.ALLOW_PRIVATE and DEV_DOMAINS.search(dom["domain"]))}


async def verify(dom: Dict, resolver=None, http_fetch=None) -> Optional[str]:
    """Return the verification method that succeeded, or None."""
    loop = asyncio.get_running_loop()
    resolver = resolver or disc.Resolver()
    # _sentinel-challenge / sentinel-verification.txt: record names published before the product was renamed.
    for name in (f"_cataphract-challenge.{dom['domain']}", f"_sentinel-challenge.{dom['domain']}", dom["domain"]):
        txts = await loop.run_in_executor(None, resolver.txt, name)
        if any(dom["token"] == t.strip() for t in txts):
            return "dns-txt"
    schemes = ("https", "http") if config.ALLOW_PRIVATE else ("https",)
    for scheme in schemes:
        for fname in ("cataphract-verification.txt", "sentinel-verification.txt"):
            body = await (http_fetch or _fetch)(f"{scheme}://{dom['domain']}/.well-known/{fname}")
            if body is not None and body.strip() == dom["token"]:
                return f"http-{scheme}"
    return None


async def _fetch(url: str) -> Optional[str]:
    client = SafeClient(url, ScanConfig(max_requests=50, concurrency=1, delay_ms=0, timeout_s=8), asyncio.Event())
    try:
        r = await client.request("GET", url, follow_redirects=False, send_cookies=False, max_body=4096)
        return r.text if r.status == 200 else None
    except (httpx.HTTPError, TargetError, OSError):
        return None
    finally:
        await client.close()


def load_domain(org_id: str, did: str) -> Optional[Dict]:
    d = store.q("SELECT * FROM asm_domains WHERE id=? AND org_id=?", (did, org_id), one=True)
    if d:
        d["settings"] = store.jload(d["settings"], {})
    return d


def _risks_with_target(risks: List[Dict], target: str) -> List[Dict]:
    return [{**r, "target": target} for r in risks]


class AsmRunner:
    def __init__(self):
        self.running: Set[str] = set()

    def is_running(self, did: str) -> bool:
        from .. import taskqueue
        if taskqueue.distributed():
            return store.q("SELECT 1 AS x FROM asm_runs WHERE domain_id=? AND status IN ('queued','running')", (did,), one=True) is not None
        return did in self.running

    def start(self, org_id: str, did: str, trigger: str, **overrides) -> Optional[str]:
        from .. import taskqueue
        dom = load_domain(org_id, did)
        if not dom or not dom["verified"] or self.is_running(did):
            return None
        rid = store.new_id("asmrun")
        if taskqueue.distributed():
            store.x("INSERT INTO asm_runs (id, org_id, domain_id, status, started, log) VALUES (?,?,?,?,?,?)",
                    (rid, org_id, did, "queued", time.time(), json.dumps([f"trigger: {trigger}"])))
            taskqueue.enqueue("asm_run", org_id, rid, {"domain_id": did})
            return rid
        self.running.add(did)
        store.x("INSERT INTO asm_runs (id, org_id, domain_id, status, started, log) VALUES (?,?,?,?,?,?)",
                (rid, org_id, did, "running", time.time(), json.dumps([f"trigger: {trigger}"])))
        background.spawn(self._run(dom, rid, overrides))
        return rid

    async def run_task(self, org_id: str, did: str, rid: str):
        """Worker entry point for a queued discovery run."""
        dom = load_domain(org_id, did)
        if not dom:
            store.x("UPDATE asm_runs SET status='failed', finished=? WHERE id=?", (time.time(), rid))
            return
        store.x("UPDATE asm_runs SET status='running', started=? WHERE id=?", (time.time(), rid))
        self.running.add(did)
        await self._run(dom, rid, {})

    async def _run(self, dom: Dict, rid: str, overrides: Dict):
        logs: List[str] = []

        def log(m):
            logs.append(m)
            store.x("UPDATE asm_runs SET log=? WHERE id=?", (json.dumps(logs[-200:]), rid))
        try:
            d = disc.Discovery(dom["domain"], {**dom["settings"], **overrides.get("settings", {})}, log, **overrides.get("sources", {}))
            res = await d.run()
            summary, changes = self._persist(dom, res, log)
            store.x("UPDATE asm_runs SET status='completed', finished=?, summary=?, changes=? WHERE id=?",
                    (time.time(), json.dumps(summary), json.dumps(changes), rid))
            store.x("UPDATE asm_domains SET last_run=? WHERE id=?", (time.time(), dom["id"]))
            store.audit(dom["org_id"], None, "asm.discovery", dom["domain"], summary)
            await self._alert(dom, rid, changes)
        except Exception as e:
            log("Run failed: " + traceback.format_exc()[-800:])
            store.x("UPDATE asm_runs SET status='failed', finished=?, summary=? WHERE id=?",
                    (time.time(), json.dumps({"error": f"{type(e).__name__}: {e}"}), rid))
        finally:
            self.running.discard(dom["id"])

    def _persist(self, dom: Dict, res: Dict, log) -> tuple:
        now = time.time()
        prev = {(a["kind"], a["value"]): a for a in store.q("SELECT * FROM asm_assets WHERE domain_id=?", (dom["id"],))}
        seen, new_assets, new_risks = set(), [], []
        svc_by_host: Dict[str, List[Dict]] = {}
        for key, s in res["services"].items():
            svc_by_host.setdefault(s["host"], []).append(s)
        rows = []
        for name, h in res["hosts"].items():
            services = svc_by_host.get(name, [])
            body = " ".join(s.get("snippet", "") for s in services)
            data = {"ips": h.ips, "cname": h.cname, "nxdomain": h.nxdomain, "blocked": h.blocked, "ports": sorted(s["port"] for s in services),
                    "web": [{k: s.get(k) for k in ("port", "scheme", "status", "title", "server", "tech", "url")} for s in services if s.get("status")],
                    "cdn": any(s.get("cdn") for s in services)}
            rows.append(("host", name, data, _risks_with_target(disc.risks_for_host(h, services, body), name), sorted(h.sources)))
            for s in services:
                sdata = {k: v for k, v in s.items() if k != "snippet"}
                rows.append(("service", f"{name}:{s['port']}", sdata, _risks_with_target(disc.risks_for_service(s), f"{name}:{s['port']}"), sorted(h.sources)))
        for kind, value, data, risks, sources in rows:
            seen.add((kind, value))
            p = prev.get((kind, value))
            if p is None:
                new_assets.append({"kind": kind, "value": value})
                store.x("""INSERT INTO asm_assets (id, org_id, domain_id, kind, value, status, first_seen, last_seen, data, risks, sources)
                           VALUES (?,?,?,?,?,'active',?,?,?,?,?)""",
                        (store.new_id("ast"), dom["org_id"], dom["id"], kind, value, now, now, json.dumps(data), json.dumps(risks), json.dumps(sources)))
                new_risks += risks
            else:
                old_ids = {r["id"] for r in store.jload(p["risks"], [])}
                new_risks += [r for r in risks if r["id"] not in old_ids]
                if p["status"] == "gone":
                    new_assets.append({"kind": kind, "value": value, "returned": True})
                store.x("UPDATE asm_assets SET status='active', last_seen=?, data=?, risks=?, sources=? WHERE id=?",
                        (now, json.dumps(data), json.dumps(risks), json.dumps(sources), p["id"]))
        gone, incomplete = [], res.get("incomplete") or []
        for (kind, value), p in prev.items():
            if (kind, value) not in seen and p["status"] == "active" and not incomplete:
                gone.append({"kind": kind, "value": value})
                store.x("UPDATE asm_assets SET status='gone' WHERE id=?", (p["id"],))
        hosts = [r for r in rows if r[0] == "host"]
        all_risks = [x for r in rows for x in r[3]]
        summary = {"hosts": len(hosts), "live_hosts": sum(1 for r in hosts if r[2]["ips"]), "services": sum(1 for r in rows if r[0] == "service"),
                   "risks": {s: sum(1 for x in all_risks if x["severity"] == s) for s in SEV_RANK}, "new_assets": len(new_assets),
                   "gone_assets": len(gone), "new_risks": len(new_risks), "incomplete": incomplete}
        if incomplete:   # an asset that was not looked for is not gone: it keeps its last known state and risks
            log("Incomplete run: no asset is marked gone. " + "; ".join(f"{i['part']}: {i['reason']}" for i in incomplete))
        log(f"Inventory: {summary['hosts']} hosts ({summary['live_hosts']} live), {summary['services']} services; "
            f"{len(new_assets)} new, {len(gone)} gone, {len(new_risks)} new risk(s)")
        return summary, {"new_assets": new_assets[:500], "gone_assets": gone[:500], "new_risks": new_risks[:500]}

    async def _alert(self, dom: Dict, rid: str, changes: Dict):
        from ..monitoring import alerts
        chans = dom["settings"].get("channel_ids") or []
        floor = SEV_RANK.get(dom["settings"].get("alert_min_severity", "high"), 3)
        risky = [r for r in changes["new_risks"] if SEV_RANK.get(r["severity"], 0) >= floor]
        new_hosts = [a for a in changes["new_assets"] if a["kind"] == "host" and not a.get("returned")]
        if not chans or not (risky or new_hosts):
            return
        items = {}
        if risky:
            items["new"] = [{"title": r["title"], "severity": r["severity"], "url": r["target"]} for r in risky]
        if new_hosts and dom["settings"].get("alert_new_hosts", True):
            items["new_assets"] = [{"title": f"New host discovered: {a['value']}", "severity": "info", "url": a["value"]} for a in new_hosts]
        payload = {"event": "asm.changes", "sent_at": int(time.time()), "monitor": {"id": dom["id"], "name": f"Attack surface: {dom['domain']}", "target": dom["domain"]},
                   "run": {"id": rid, "status": "completed", "summary": {}}, "findings": items,
                   "dashboard_url": f"{config.PUBLIC_URL.rstrip('/')}/#/asm/{dom['id']}"}
        for cid in chans:
            await alerts.deliver(dom["org_id"], cid, payload, None, rid)

    async def tick(self):
        """Scheduled re-discovery (called from the monitoring scheduler loop)."""
        now = time.time()
        for d in store.q("SELECT id, org_id, settings, last_run FROM asm_domains WHERE verified=1"):
            hours = int(store.jload(d["settings"], {}).get("interval_hours") or 0)
            if hours and (not d["last_run"] or now - d["last_run"] >= hours * 3600) and not self.is_running(d["id"]):
                store.x("UPDATE asm_domains SET last_run=? WHERE id=?", (now, d["id"]))  # claim
                self.start(d["org_id"], d["id"], "schedule")


_runner: Optional[AsmRunner] = None


def get_runner() -> AsmRunner:
    global _runner
    if _runner is None:
        _runner = AsmRunner()
    return _runner
