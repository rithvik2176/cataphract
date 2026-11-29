"""Local threat-intel feed lab (port 8092): a KEV catalog, an EPSS API and an OSV API backed by
small fixtures, so Cataphract's intelligence pipeline can be tested offline and deterministically.

  CATAPHRACT_KEV_URL=http://127.0.0.1:8092/kev.json
  CATAPHRACT_EPSS_API=http://127.0.0.1:8092/epss
  CATAPHRACT_OSV_API=http://127.0.0.1:8092/osv

POST /admin/kev/add {"cve": "..."} simulates CISA adding a CVE to the catalog.
"""
from __future__ import annotations

from fastapi import FastAPI, Request

app = FastAPI()

KEV = [
    {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Apache Log4j2 Remote Code Execution",
     "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known", "requiredAction": "Apply updates."},
    {"cveID": "CVE-2020-8203", "vendorProject": "Lodash", "product": "Lodash", "vulnerabilityName": "Lodash prototype pollution (lab entry)",
     "dateAdded": "2024-01-15", "dueDate": "2024-02-05", "knownRansomwareCampaignUse": "Unknown", "requiredAction": "Upgrade lodash."},
]
EXTRA_KEV = {
    "CVE-2019-10906": {"vendorProject": "Pallets", "product": "Jinja2", "vulnerabilityName": "Jinja2 sandbox escape (lab entry)",
                       "dateAdded": "2026-11-29", "dueDate": "2026-12-20", "knownRansomwareCampaignUse": "Unknown",
                       "requiredAction": "Upgrade Jinja2."},
}
EPSS = {"CVE-2021-44228": (0.944, 0.9999), "CVE-2020-8203": (0.0213, 0.84), "CVE-2019-10906": (0.0093, 0.75),
        "CVE-2018-18074": (0.0042, 0.62), "CVE-2021-44906": (0.0061, 0.70)}

ADV = {
    "GHSA-462w-v97r-4m45": {"pkg": ("PyPI", "jinja2"), "versions": ["2.10"], "fixed": "2.10.1", "cve": "CVE-2019-10906",
                            "summary": "Jinja2 sandbox escape via str.format_map", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"},
    "GHSA-x84v-xcm2-53pg": {"pkg": ("PyPI", "requests"), "versions": ["2.19.0", "2.19.1"], "fixed": "2.20.0", "cve": "CVE-2018-18074",
                            "summary": "Requests sends Authorization header on HTTPS->HTTP redirect", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "GHSA-p6mc-m468-83gw": {"pkg": ("npm", "lodash"), "versions": ["4.17.15", "4.17.16"], "fixed": "4.17.19", "cve": "CVE-2020-8203",
                            "summary": "Prototype pollution in lodash zipObjectDeep", "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"},
    "GHSA-xvch-5gv4-984h": {"pkg": ("npm", "minimist"), "versions": ["1.2.0", "1.2.5"], "fixed": "1.2.6", "cve": "CVE-2021-44906",
                            "summary": "Prototype pollution in minimist", "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
}


@app.get("/kev.json")
def kev():
    return {"title": "Lab KEV", "catalogVersion": f"lab.{len(KEV)}", "count": len(KEV), "vulnerabilities": KEV}


@app.post("/admin/kev/add")
async def kev_add(req: Request):
    cve = (await req.json())["cve"]
    if not any(v["cveID"] == cve for v in KEV):
        KEV.append({"cveID": cve, **EXTRA_KEV.get(cve, {"vendorProject": "Lab", "product": "Lab", "vulnerabilityName": cve,
                                                       "dateAdded": "2026-11-29", "dueDate": "2026-12-20",
                                                       "knownRansomwareCampaignUse": "Unknown", "requiredAction": "Patch."})})
    return {"count": len(KEV)}


@app.get("/epss")
def epss(cve: str = ""):
    data = [{"cve": c, "epss": f"{EPSS[c][0]:.5f}", "percentile": f"{EPSS[c][1]:.5f}", "date": "2026-11-29"}
            for c in cve.split(",") if c in EPSS]
    return {"status": "OK", "total": len(data), "data": data}


@app.post("/osv/querybatch")
async def querybatch(req: Request):
    out = []
    for q in (await req.json())["queries"]:
        eco, name, ver = q["package"]["ecosystem"], q["package"]["name"].lower(), q["version"]
        vulns = [{"id": vid, "modified": "2026-01-01T00:00:00Z"} for vid, a in ADV.items() if a["pkg"] == (eco, name) and ver in a["versions"]]
        out.append({"vulns": vulns} if vulns else {})
    return {"results": out}


@app.get("/osv/vulns/{vid}")
def vuln(vid: str):
    a = ADV[vid]
    return {"id": vid, "summary": a["summary"], "aliases": [a["cve"]],
            "severity": [{"type": "CVSS_V3", "score": a["cvss"]}],
            "affected": [{"package": {"ecosystem": a["pkg"][0], "name": a["pkg"][1]}, "versions": a["versions"],
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": a["fixed"]}]}]}]}
