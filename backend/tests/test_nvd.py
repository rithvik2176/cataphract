"""NVD suspected exposures: banner→CPE mapping, parsing, caching, and that they never become findings."""
import asyncio
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import store  # noqa: E402
from app.intel import nvd  # noqa: E402

DOC = {"vulnerabilities": [
    {"cve": {"id": "CVE-2017-9798", "published": "2017-09-18", "descriptions": [{"lang": "en", "value": "Optionsbleed"}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}},
    {"cve": {"id": "CVE-2021-41773", "published": "2021-10-05", "cisaExploitAdd": "2021-11-03",
             "descriptions": [{"lang": "en", "value": "Path traversal"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}},
    {"cve": {"id": "CVE-2010-0001", "descriptions": [], "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 4.3}}]}}}]}


def test_banner_to_cpe():
    c = nvd.cpes(["Apache/2.2.15 (CentOS) PHP/5.6.40", "PHP/5.6.40", "nginx", "Microsoft-IIS/10.0"])
    assert [x["cpe"] for x in c] == ["cpe:2.3:a:apache:http_server:2.2.15:*:*:*:*:*:*:*", "cpe:2.3:a:php:php:5.6.40:*:*:*:*:*:*:*",
                                     "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"]


def test_lookup_parses_caches_and_labels_suspected():
    store.init()
    calls = []

    def handler(req):
        calls.append(str(req.url))
        return httpx.Response(200, json=DOC)
    store.x("DELETE FROM nvd_cache")
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    out = asyncio.run(nvd.suspected_for({"server": "Apache/2.4.49 (Unix)", "powered_by": ""}, client))
    assert len(out) == 1 and out[0]["status"] == "suspected" and "backport" in out[0]["note"]
    cves = out[0]["cves"]
    assert cves[0]["cvss"] == 7.5 and cves[-1]["cve"] == "CVE-2010-0001" and any(c["kev"] for c in cves)
    assert "virtualMatchString=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.49" in calls[0]
    asyncio.run(nvd.suspected_for({"server": "Apache/2.4.49 (Unix)"}, client))
    assert len(calls) == 1                                                   # cached for 24 h


def test_suspected_never_affects_posture():
    from app import posture
    assert posture.finding_risk({"status": "suspected", "severity": "critical"}, posture.DEFAULTS) == 0.0
