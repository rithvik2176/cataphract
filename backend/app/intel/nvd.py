"""NVD: CVEs that *may* affect a target based only on its version banners ("suspected exposures").

A version banner (Server: Apache/2.2.15, X-Powered-By: PHP/5.6.40) is mapped to a CPE and looked up in the NVD CVE
API 2.0 (virtualMatchString). The results are deliberately NOT findings: a banner can be stale, faked or patched by a
distribution backport, so each item is labelled "suspected" and is never counted in risk scores or the posture
score. A verified finding requires one of Cataphract's checks to prove the issue.

Opt-in: CATAPHRACT_NVD=1 (the request sends only the CPE string). CATAPHRACT_NVD_API_KEY raises NVD's rate limit.
Results are cached per CPE for 24 hours.
"""
from __future__ import annotations

import json
import re
import time
from typing import Dict, List, Optional

import httpx

from .. import config, retry, store

SCHEMA = """
CREATE TABLE IF NOT EXISTS nvd_cache (cpe TEXT PRIMARY KEY, fetched {FLOAT} NOT NULL, doc TEXT NOT NULL)
"""
PRODUCTS = [  # banner regex -> CPE vendor:product
    (re.compile(r"\bApache/(\d+\.\d+(?:\.\d+)?)", re.I), "apache:http_server"),
    (re.compile(r"\bnginx/(\d+\.\d+(?:\.\d+)?)", re.I), "f5:nginx"),
    (re.compile(r"\bPHP/(\d+\.\d+(?:\.\d+)?)", re.I), "php:php"),
    (re.compile(r"\bOpenSSL/(\d+\.\d+\.\d+[a-z]?)", re.I), "openssl:openssl"),
    (re.compile(r"\bMicrosoft-IIS/(\d+\.\d+)", re.I), "microsoft:internet_information_services"),
    (re.compile(r"\bApache-Coyote/(\d+\.\d+)|\bTomcat/(\d+\.\d+(?:\.\d+)?)", re.I), "apache:tomcat"),
    (re.compile(r"\bJetty\((\d+\.\d+(?:\.\d+)?)", re.I), "eclipse:jetty"),
]
CACHE_S = 86400
MAX_CVES = 25


def init():
    from .. import db
    db.database().script(SCHEMA)


def enabled() -> bool:
    return config.NVD_ENABLED


def cpes(banners: List[str]) -> List[Dict]:
    out, seen = [], set()
    for b in banners:
        for rx, prod in PRODUCTS:
            m = rx.search(b or "")
            if not m:
                continue
            ver = next(g for g in m.groups() if g)
            cpe = f"cpe:2.3:a:{prod}:{ver}:*:*:*:*:*:*:*"
            if cpe not in seen:
                seen.add(cpe)
                out.append({"product": prod.split(":")[1].replace("_", " "), "version": ver, "cpe": cpe, "banner": b[:120]})
    return out


def _cvss(m: Dict) -> Optional[float]:
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for x in (m.get(k) or []):
            s = (x.get("cvssData") or {}).get("baseScore")
            if s is not None:
                return float(s)
    return None


def parse(doc: Dict) -> List[Dict]:
    out = []
    for v in doc.get("vulnerabilities") or []:
        c = v.get("cve") or {}
        desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        out.append({"cve": c.get("id"), "published": c.get("published"), "cvss": _cvss(c.get("metrics") or {}),
                    "summary": desc[:300], "kev": bool(c.get("cisaExploitAdd"))})
    out.sort(key=lambda x: -(x["cvss"] or 0))
    return out[:MAX_CVES]


async def lookup(cpe: str, client: Optional[httpx.AsyncClient] = None) -> List[Dict]:
    r = store.q("SELECT fetched, doc FROM nvd_cache WHERE cpe=?", (cpe,), one=True)
    if r and time.time() - r["fetched"] < CACHE_S:
        return json.loads(r["doc"])
    headers = {"User-Agent": "Cataphract/3.0"}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY
    own = client is None
    client = client or httpx.AsyncClient(timeout=20)
    try:
        resp = await retry.send(lambda: client.get(f"{config.NVD_API}/cves/2.0", params={"virtualMatchString": cpe, "resultsPerPage": 200}, headers=headers))
        resp.raise_for_status()
        items = parse(resp.json())
    finally:
        if own:
            await client.aclose()
    store.x("INSERT INTO nvd_cache (cpe, fetched, doc) VALUES (?,?,?) ON CONFLICT (cpe) DO UPDATE SET fetched=excluded.fetched, doc=excluded.doc",
            (cpe, time.time(), json.dumps(items)))
    return items


async def suspected_for(target_info: Dict, client: Optional[httpx.AsyncClient] = None, failed: Optional[List[str]] = None) -> List[Dict]:
    """`failed` collects the products NVD gave no answer for."""
    banners = [target_info.get("server") or "", target_info.get("powered_by") or ""]
    out = []
    for c in cpes([b for b in banners if b]):
        try:
            cves = await lookup(c["cpe"], client)
        except (httpx.HTTPError, ValueError):
            if failed is not None:
                failed.append(f"{c['product']} {c['version']}")
            continue
        if cves:
            out.append({**c, "cves": cves, "status": "suspected",
                        "note": "Based only on the version banner; distributions often backport fixes without changing it. "
                                "Not counted as a finding or in any score."})
    return out
