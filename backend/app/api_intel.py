"""Vulnerability intelligence API: feed status, org-wide risk-ranked findings, CVE lookups,
and repository dependency scans."""
from __future__ import annotations

import json
import re

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import db, entitlements, security, store
from .intel import feeds, rescore, service
from .repos import providers

router = APIRouter(prefix="/api")
CVE_FULL = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@router.get("/intel/status")
def status(request: Request):
    security.require(request)
    return feeds.feed_status()


@router.post("/intel/refresh")
async def refresh(request: Request):
    p = security.require(request, "admin")
    res = await service.refresh(force=True)
    store.audit(p.org_id, p.user_id, "intel.refresh", "kev", detail={"ok": res.get("ok"), "added": len(res.get("added") or [])},
                ip=security.client_ip(request))
    return {"result": {k: v for k, v in res.items() if k != "added"} | {"added": len(res.get("added") or [])},
            "status": feeds.feed_status()}


def _latest_sources(org_id: str):
    """Latest completed scan per target and latest completed dependency scan per repository."""
    seen, scans = set(), []
    for s in db.list_scans(org_id, limit=300):
        if s["status"] == "completed" and s["target"] not in seen:
            seen.add(s["target"])
            scans.append(s)
        if len(scans) >= 40:
            break
    deps = store.q("""SELECT d.id, d.repo_id, d.finished, d.doc, r.full_name FROM dep_scans d JOIN repositories r ON r.id=d.repo_id
                      WHERE d.org_id=? AND d.status='completed' ORDER BY d.finished DESC""", (org_id,))
    latest, seen_r = [], set()
    for d in deps:
        if d["repo_id"] not in seen_r:
            seen_r.add(d["repo_id"])
            latest.append(d)
    return scans, latest[:40]


@router.get("/intel/overview")
def overview(request: Request, limit: int = 100):
    p = security.require(request)
    scans, deps = _latest_sources(p.org_id)
    items = []
    for s in scans:
        doc = db.get(s["id"], p.org_id) or {}
        fs = doc.get("findings") or []
        rescore(fs)
        for f in fs:
            if (f.get("intel") or {}).get("tier"):
                items.append({"source": {"kind": "scan", "id": s["id"], "name": s["target"]}, "finding": f})
    for d in deps:
        fs = store.jload(d["doc"], {}).get("findings") or []
        rescore(fs)
        for f in fs:
            if (f.get("intel") or {}).get("tier"):
                items.append({"source": {"kind": "repository", "id": d["repo_id"], "scan_id": d["id"], "name": d["full_name"]}, "finding": f})
    items.sort(key=lambda i: -(i["finding"]["intel"]["score"] or 0))
    tiers = {t: 0 for t in ("P1", "P2", "P3", "P4")}
    for i in items:
        tiers[i["finding"]["intel"]["tier"]] += 1
    kev_items = [i for i in items if i["finding"]["intel"].get("kev")]
    slim = [{"source": i["source"], "finding": {k: i["finding"].get(k) for k in
             ("id", "title", "severity", "status", "confidence", "url", "parameter", "cwe", "cvss_score", "owasp", "check_id", "intel")}}
            for i in items[:max(1, min(limit, 500))]]
    return {"tiers": tiers, "total": len(items), "kev_count": len(kev_items), "sources": {"scans": len(scans), "repositories": len(deps)},
            "items": slim, "feeds": feeds.feed_status()}


@router.get("/intel/cve/{cve}")
async def cve(cve: str, request: Request):
    p = security.require(request)
    cve = cve.strip().upper()
    if not CVE_FULL.match(cve):
        raise HTTPException(400, "Expected a CVE identifier like CVE-2024-12345")
    epss = (await feeds.epss_lookup([cve])).get(cve)
    return {"cve": cve, "kev": feeds.kev_lookup([cve]).get(cve), "epss": epss,
            "exposures": [{k: e[k] for k in ("source_kind", "source_id", "title", "ref", "severity", "updated")}
                          for e in feeds.exposures_for([cve], p.org_id)],
            "links": {"nvd": f"https://nvd.nist.gov/vuln/detail/{cve}", "osv": f"https://osv.dev/vulnerability/{cve}"}}


# ------------------------------------------------------------------ dependency scans
@router.post("/repos/{repo_id}/dependencies", status_code=202)
async def start_dependencies(repo_id: str, request: Request):
    p = security.require(request, "member")
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    entitlements.require(p.org_id, "web.dependency_scan")
    entitlements.check_scan_quota(p.org_id, "web")
    sid = service.start_dep_scan(p.org_id, repo_id)
    if not sid:
        raise HTTPException(409, "A dependency scan is already running for this repository")
    entitlements.count_scan(p.org_id, "web")
    store.audit(p.org_id, p.user_id, "repo.dependency_scan", repo["full_name"], ip=security.client_ip(request))
    return {"id": sid, "status": "queued"}


@router.get("/repos/{repo_id}/dependencies")
def list_dependencies(repo_id: str, request: Request):
    p = security.require(request)
    if not providers.load_repo(p.org_id, repo_id):
        raise HTTPException(404, "Repository not found")
    rows = store.q("""SELECT id, status, branch, commit_sha, created, finished, error, summary, doc FROM dep_scans
                      WHERE org_id=? AND repo_id=? ORDER BY created DESC LIMIT 20""", (p.org_id, repo_id))
    for r in rows:
        r["summary"] = store.jload(r["summary"], {})
        findings = store.jload(r.pop("doc"), {}).get("findings") or []
        if findings:  # current priority against today's feeds, not the one stored at scan time
            r["summary"]["priority"] = rescore(findings)
    return rows


@router.get("/intel/dependency-scans/{sid}")
def get_dependency_scan(sid: str, request: Request):
    p = security.require(request)
    r = service.load_dep_scan(p.org_id, sid)
    if not r:
        raise HTTPException(404, "Dependency scan not found")
    return r


# ------------------------------------------------------------------ container images
class ImageIn(BaseModel):
    image: str


@router.post("/intel/image-scans")
async def start_image_scan(body: ImageIn, request: Request):
    from .intel import images
    p = security.require(request, "member")
    entitlements.require(p.org_id, "web.container_scan")
    try:
        ref = images.parse_ref(body.image)
    except images.ImageError as e:
        raise HTTPException(400, str(e))
    entitlements.check_scan_quota(p.org_id, "web")
    sid = service.start_image_scan(p.org_id, ref["display"])
    if not sid:
        raise HTTPException(409, "That image is already being scanned")
    entitlements.count_scan(p.org_id, "web")
    store.audit(p.org_id, p.user_id, "image.scan", ref["display"], ip=security.client_ip(request))
    return {"id": sid, "status": "queued", "image": ref["display"]}


@router.get("/intel/image-scans")
def list_image_scans(request: Request):
    p = security.require(request)
    rows = store.q("""SELECT id, image, digest, status, created, finished, error, summary FROM image_scans
                      WHERE org_id=? ORDER BY created DESC LIMIT 50""", (p.org_id,))
    for r in rows:
        r["summary"] = store.jload(r["summary"], {})
    return rows


@router.get("/intel/image-scans/{sid}")
def get_image_scan(sid: str, request: Request):
    p = security.require(request)
    r = service.load_image_scan(p.org_id, sid)
    if not r:
        raise HTTPException(404, "Image scan not found")
    return r


@router.get("/intel/dependency-scans/{sid}/sbom.json")
def sbom(sid: str, request: Request):
    """CycloneDX 1.5 JSON: every package found (with its licence, for scans that recorded licences), plus the
    vulnerabilities affecting each. Older scans without licence data list the vulnerable packages only."""
    p = security.require(request)
    r = service.load_dep_scan(p.org_id, sid)
    if not r or r["status"] != "completed":
        raise HTTPException(404, "Dependency scan not found")
    purl_type = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo", "RubyGems": "gem", "Packagist": "composer"}
    comps, vulns, refs = [], [], set()

    def component(eco, name, ver, lic=None):
        ref = f"pkg:{purl_type.get(eco, eco.lower())}/{name}@{ver}"
        if ref not in refs:
            refs.add(ref)
            c = {"type": "library", "bom-ref": ref, "name": name, "version": ver, "purl": ref}
            if lic:
                c["licenses"] = [{"expression": lic}] if (" OR " in lic or " AND " in lic) else [{"license": {"id": lic}}]
            comps.append(c)
        return ref
    for pk in (r["doc"].get("licenses") or {}).get("packages", []):
        component(pk["ecosystem"], pk["name"], pk["version"], pk.get("license"))
    for f in r["doc"].get("findings", []):
        name, ver = f["parameter"].rsplit("@", 1)
        ref = component(f["evidence"]["ecosystem"], name, ver)
        for a in f["evidence"]["advisories"]:
            vulns.append({"id": a["id"], "source": {"name": "OSV", "url": a["url"]}, "description": a["summary"],
                          "ratings": [{"score": a["cvss"], "method": "CVSSv3"}], "affects": [{"ref": ref}],
                          "references": [{"id": c, "source": {"name": "NVD"}} for c in a["cves"]]})
    body = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": r["repo_name"]}}, "components": comps, "vulnerabilities": vulns}
    from fastapi.responses import Response
    return Response(json.dumps(body, indent=2), media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition": f'attachment; filename="cataphract-{sid}-cyclonedx.json"'})
