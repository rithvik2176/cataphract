"""Container image scanning.

Pulls a public image's layers straight from its registry (the Docker Registry HTTP API v2, the same protocol
`docker pull` uses; no Docker daemon needed), reads the package databases out of the layers, and matches every
installed package against OSV, the same advisory source dependency scanning uses.

Read from the image:
  * the distribution, from /etc/os-release
  * Debian and Ubuntu packages (/var/lib/dpkg/status and status.d/), matched by source package
  * Alpine packages (/lib/apk/db/installed), matched by origin package
  * Python packages installed in site-packages (*.dist-info/METADATA)
  * npm packages under node_modules (package.json)
RPM-based images (RHEL, Fedora, Amazon Linux) are reported as "OS packages not assessed"; their language packages
are still checked. Layers are applied in order, honouring whiteouts, so a package removed in a later layer is not
reported.

Safety: the registry (and its token server) must pass the same SSRF policy as scan targets; only public images
are supported (anonymous registry tokens); downloads are capped (config.IMAGE_MAX_BYTES, compressed) and layers are
streamed to a temporary file that is deleted afterwards. Nothing in the image is executed.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import tarfile
import tempfile
import time
from typing import Dict, List, Optional, Tuple

import httpx

from .. import config, retry, store

SCHEMA = """
CREATE TABLE IF NOT EXISTS image_scans (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, image TEXT NOT NULL, digest TEXT, status TEXT NOT NULL,
  created {FLOAT} NOT NULL, finished {FLOAT}, error TEXT, summary TEXT, doc TEXT);
CREATE INDEX IF NOT EXISTS ix_image_scans_org ON image_scans (org_id, created)
"""
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
REF = re.compile(rf"^(?:(?P<reg>{_LABEL}(?:\.{_LABEL})*(?::\d{{1,5}})?)/)?(?P<repo>[a-z0-9]+(?:[._/-][a-z0-9]+)*)(?::(?P<tag>[\w][\w.-]{{0,127}}))?(?:@(?P<digest>sha256:[a-f0-9]{{64}}))?$")
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MAX_PACKAGES = 8000
MAX_FILE = 8_000_000
OS_ECOSYSTEM = re.compile(r"^(Debian|Ubuntu|Alpine):")


class ImageError(Exception):
    pass


def init():
    from .. import db
    db.database().script(SCHEMA)


# ------------------------------------------------------------------ references
def parse_ref(raw: str) -> Dict[str, str]:
    """'nginx:1.25' -> registry-1.docker.io / library/nginx / 1.25. Raises ImageError for anything else."""
    s = (raw or "").strip()
    if len(s) > 300 or not s:
        raise ImageError("Enter an image reference such as nginx:1.25 or ghcr.io/owner/app:tag")
    m = REF.match(s.lower() if "@" not in s else s.split("@")[0].lower() + "@" + s.split("@", 1)[1])
    if not m:
        raise ImageError("That isn't a valid image reference (expected name[:tag] or registry/name[:tag][@sha256:...])")
    reg, repo = m.group("reg"), m.group("repo")
    if reg and "." not in reg and ":" not in reg and reg != "localhost":
        repo, reg = f"{reg}/{repo}", None  # 'owner/app' is a Docker Hub path, not a registry host
    if not reg or reg in ("docker.io", "index.docker.io"):
        reg = "registry-1.docker.io"
        if "/" not in repo:
            repo = f"library/{repo}"
    ref = m.group("digest") or m.group("tag") or "latest"
    return {"registry": reg, "repository": repo, "reference": ref,
            "display": s if (m.group("tag") or m.group("digest")) else f"{s}:latest"}


# ------------------------------------------------------------------ registry client
class Registry:
    def __init__(self, registry: str, repository: str):
        self.base = f"https://{registry}"
        self.repo = repository
        self.token: Optional[str] = None
        from ..net import PinnedTransport  # registry, token realm and blob storage hosts are all checked and pinned
        self.client = httpx.AsyncClient(timeout=httpx.Timeout(30, read=120), follow_redirects=False,
                                        headers={"User-Agent": config.USER_AGENT}, transport=PinnedTransport())

    async def close(self):
        await self.client.aclose()

    async def _check(self, url: str):
        from ..net import TargetError, validate_url
        try:
            await validate_url(url)
        except TargetError as e:
            raise ImageError(f"Registry blocked by network policy: {e}")

    async def _auth(self, header: str):
        m = dict(re.findall(r'(\w+)="([^"]*)"', header))
        realm = m.get("realm")
        if not header.lower().startswith("bearer") or not realm or not realm.startswith("https://"):
            raise ImageError("The registry requires credentials; only public images are supported")
        await self._check(realm)
        params = {k: v for k, v in (("service", m.get("service")), ("scope", m.get("scope") or f"repository:{self.repo}:pull")) if v}
        r = await retry.send(lambda: self.client.get(realm, params=params))
        if r.status_code != 200:
            raise ImageError("The registry refused anonymous access; only public images are supported")
        body = r.json()
        self.token = body.get("token") or body.get("access_token")
        if not self.token:
            raise ImageError("The registry did not issue an access token")

    async def _open(self, url: str, headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        return await retry.send(lambda: self.client.send(self.client.build_request("GET", url, headers=headers), stream=True))

    async def get(self, path: str, accept: str = ACCEPT, stream: bool = False):
        url = f"{self.base}/v2/{self.repo}/{path}"
        await self._check(url)
        for attempt in range(2):
            headers = {"Accept": accept}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            r = await self._open(url, headers)
            if r.status_code == 401 and attempt == 0:
                hdr = r.headers.get("www-authenticate", "")
                await r.aclose()
                await self._auth(hdr)
                continue
            # Blob downloads redirect to storage (S3, a CDN); follow one hop after checking it, without the token.
            if r.status_code in (301, 302, 307, 308) and r.headers.get("location"):
                loc = str(httpx.URL(url).join(r.headers["location"]))
                await r.aclose()
                if not loc.startswith("https://"):
                    raise ImageError("The registry redirected to a non-HTTPS location")
                await self._check(loc)
                r = await self._open(loc)
            if r.status_code == 404:
                await r.aclose()
                raise ImageError("Image not found (check the name and tag)")
            if r.status_code != 200:
                await r.aclose()
                raise ImageError(f"The registry answered HTTP {r.status_code}")
            if not stream:
                await r.aread()
                await r.aclose()
            return r
        raise ImageError("The registry refused access")

    async def manifest(self, reference: str) -> Tuple[Dict, str]:
        r = await self.get(f"manifests/{reference}")
        doc, digest = r.json(), r.headers.get("docker-content-digest", "")
        if doc.get("mediaType") in INDEX_TYPES or "manifests" in doc:
            pick = next((m for m in doc.get("manifests", []) if (m.get("platform") or {}).get("os") == "linux"
                         and (m.get("platform") or {}).get("architecture") == "amd64"), None)
            if not pick:
                raise ImageError("The image has no linux/amd64 variant")
            r = await self.get(f"manifests/{pick['digest']}")
            doc, digest = r.json(), pick["digest"]
        if not isinstance(doc.get("layers"), list):
            raise ImageError("Unsupported manifest format (Docker v1 manifests are not supported)")
        return doc, digest

    async def blob_to_file(self, digest: str, fh, budget: List[int]):
        r = await self.get(f"blobs/{digest}", accept="*/*", stream=True)
        try:
            async for chunk in r.aiter_bytes(1 << 20):
                budget[0] -= len(chunk)
                if budget[0] < 0:
                    raise ImageError(f"The image is larger than the {config.IMAGE_MAX_BYTES // 1_000_000} MB scan limit")
                fh.write(chunk)
        finally:
            await r.aclose()


# ------------------------------------------------------------------ layer filesystem (only the files we need)
def _wanted(path: str) -> bool:
    return (path in ("etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status", "lib/apk/db/installed")
            or path.startswith("var/lib/dpkg/status.d/")
            or path in ("var/lib/rpm/Packages", "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite")
            or (path.endswith(".dist-info/METADATA") and "site-packages/" in path)
            or (path.endswith("/package.json") and re.search(r"node_modules/(@[^/]+/)?[^/]+/package\.json$", path) is not None))


def apply_layer(fs: Dict[str, bytes], fileobj) -> None:
    """Apply one layer tarball (gzip or plain) to `fs` (path -> bytes for wanted files), honouring whiteouts."""
    try:
        tar = tarfile.open(fileobj=fileobj, mode="r:*")
    except tarfile.TarError as e:
        raise ImageError(f"Unreadable image layer: {e}")
    with tar:
        for m in tar:
            path = m.name
            while path.startswith("./"):
                path = path[2:]
            path = path.lstrip("/")
            base = os.path.basename(path)
            parent = os.path.dirname(path)
            if base == ".wh..wh..opq":  # opaque directory: everything below it from lower layers is gone
                pre = parent + "/"
                for k in [k for k in fs if k.startswith(pre)]:
                    del fs[k]
                continue
            if base.startswith(".wh."):
                gone = os.path.join(parent, base[4:]).replace("\\", "/")
                for k in [k for k in fs if k == gone or k.startswith(gone + "/")]:
                    del fs[k]
                continue
            if not m.isfile() or not _wanted(path):
                continue
            if m.size > MAX_FILE:
                continue
            f = tar.extractfile(m)
            if f:
                fs[path] = f.read()


# ------------------------------------------------------------------ package databases
def os_release(fs: Dict[str, bytes]) -> Dict[str, str]:
    raw = fs.get("etc/os-release") or fs.get("usr/lib/os-release") or b""
    out = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def os_ecosystem(rel: Dict[str, str]) -> Optional[str]:
    did, ver = rel.get("ID", "").lower(), rel.get("VERSION_ID", "")
    if did == "debian" and ver:
        return f"Debian:{ver.split('.')[0]}"
    if did == "ubuntu" and ver:
        return f"Ubuntu:{ver}"
    if did == "alpine" and ver:
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    return None


def parse_dpkg(text: str, eco: str, file: str) -> List[Dict]:
    out = []
    for block in text.split("\n\n"):
        f, last = {}, None
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and last:
                continue
            if ":" in line:
                last, v = line.split(":", 1)
                f[last] = v.strip()
        if not f.get("Package") or "installed" not in f.get("Status", "installed").split():
            continue
        name, version = f["Package"], f.get("Version", "")
        src = f.get("Source")
        if src:  # "openssl" or "openssl (3.0.11-1~deb12u2)": advisories are filed against source packages
            mm = re.match(r"^(\S+)(?:\s+\((\S+)\))?", src)
            if mm:
                name, version = mm.group(1), mm.group(2) or version
        if version:
            out.append({"ecosystem": eco, "name": name, "version": version, "file": file, "line": None, "direct": False,
                        "binary": f["Package"]})
    return out


def parse_apk(text: str, eco: str) -> List[Dict]:
    out = []
    for block in text.split("\n\n"):
        f = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                f.setdefault(line[0], line[2:].strip())
        if f.get("P") and f.get("V"):
            out.append({"ecosystem": eco, "name": f.get("o") or f["P"], "version": f["V"], "file": "lib/apk/db/installed",
                        "line": None, "direct": False, "binary": f["P"]})
    return out


def parse_python(fs: Dict[str, bytes]) -> List[Dict]:
    out = []
    for path, raw in fs.items():
        if not path.endswith(".dist-info/METADATA"):
            continue
        head = raw[:4000].decode("utf-8", "replace")
        n = re.search(r"^Name:\s*(\S+)", head, re.M)
        v = re.search(r"^Version:\s*(\S+)", head, re.M)
        if n and v:
            out.append({"ecosystem": "PyPI", "name": re.sub(r"[-_.]+", "-", n.group(1)).lower(), "version": v.group(1),
                        "file": path.rsplit("/", 1)[0], "line": None, "direct": False})
    return out


def parse_node(fs: Dict[str, bytes]) -> List[Dict]:
    out = []
    for path, raw in fs.items():
        if not path.endswith("/package.json") or "node_modules/" not in path:
            continue
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("name"), str) and isinstance(d.get("version"), str):
            out.append({"ecosystem": "npm", "name": d["name"], "version": d["version"], "file": path, "line": None, "direct": False})
    return out


def inventory(fs: Dict[str, bytes]) -> Dict:
    rel = os_release(fs)
    eco = os_ecosystem(rel)
    pkgs: List[Dict] = []
    os_note = None
    if eco and eco.startswith(("Debian", "Ubuntu")):
        texts = [("var/lib/dpkg/status", fs.get("var/lib/dpkg/status", b""))]
        texts += [(k, v) for k, v in fs.items() if k.startswith("var/lib/dpkg/status.d/") and not k.endswith(".md5sums")]
        for file, raw in texts:
            pkgs += parse_dpkg(raw.decode("utf-8", "replace"), eco, file)
    elif eco and eco.startswith("Alpine"):
        pkgs += parse_apk(fs.get("lib/apk/db/installed", b"").decode("utf-8", "replace"), eco)
    elif (any(k.startswith(("var/lib/rpm/", "usr/lib/sysimage/rpm/")) for k in fs)
          or rel.get("ID", "").lower() in ("rhel", "centos", "fedora", "amzn", "rocky", "almalinux", "ol", "sles", "opensuse-leap")):
        os_note = f"{rel.get('PRETTY_NAME') or 'This distribution'} uses RPM packages, which aren't assessed yet; language packages are."
    elif rel:
        os_note = f"OS packages for {rel.get('PRETTY_NAME') or rel.get('ID')} aren't assessed; language packages are."
    else:
        os_note = "No OS release file was found (a scratch or distroless image); language packages are assessed."
    # One entry per source package: several binaries (libssl3, openssl) share one source and one set of advisories.
    seen, uniq = set(), []
    for p in pkgs + parse_python(fs) + parse_node(fs):
        k = (p["ecosystem"], p["name"], p["version"])
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return {"os": {"id": rel.get("ID"), "version": rel.get("VERSION_ID"), "name": rel.get("PRETTY_NAME"), "ecosystem": eco},
            "os_note": os_note, "packages": uniq[:MAX_PACKAGES], "truncated": len(uniq) > MAX_PACKAGES}


# ------------------------------------------------------------------ job
async def pull(ref: Dict[str, str]) -> Tuple[Dict[str, bytes], str, int, int]:
    """Download every layer of the image (within the size budget) and return the wanted files."""
    reg = Registry(ref["registry"], ref["repository"])
    fs: Dict[str, bytes] = {}
    budget = [config.IMAGE_MAX_BYTES]
    try:
        manifest, digest = await reg.manifest(ref["reference"])
        layers = manifest["layers"]
        declared = sum(int(l.get("size") or 0) for l in layers)
        if declared > config.IMAGE_MAX_BYTES:
            raise ImageError(f"The image is {declared // 1_000_000} MB compressed, over the "
                             f"{config.IMAGE_MAX_BYTES // 1_000_000} MB scan limit")
        for layer in layers:
            with tempfile.TemporaryFile() as fh:
                await reg.blob_to_file(layer["digest"], fh, budget)
                fh.seek(0)
                await asyncio.to_thread(apply_layer, fs, fh)
        return fs, digest, len(layers), declared
    finally:
        await reg.close()


async def run(org_id: str, scan_id: str) -> None:
    from . import enrich_findings, feeds, sca
    row = store.q("SELECT * FROM image_scans WHERE id=? AND org_id=?", (scan_id, org_id), one=True)
    if not row:
        return
    store.x("UPDATE image_scans SET status='running' WHERE id=?", (scan_id,))
    try:
        ref = parse_ref(row["image"])
        fs, digest, n_layers, size = await pull(ref)
        inv = inventory(fs)
        deps = inv["packages"]
        ids = await feeds.osv_query(deps) if deps else []
        details = await feeds.osv_details([i for lst in ids for i in lst])
        findings = sca.build_findings(deps, ids, details, {"py": "", "js": ""})
        for f in findings:
            eco = f["evidence"]["ecosystem"]
            f["check_id"] = "SCA-VULN-IMAGE"
            f["fingerprint"] = f"image|{row['image']}|{eco}|{f['parameter'].rsplit('@', 1)[0]}"
            kind = "OS package" if OS_ECOSYSTEM.match(eco) else f"{eco} package"
            f["title"] = f["title"].replace("Vulnerable dependency", f"Vulnerable {kind}")
            f["description"] = f["description"].replace("dependency) declared at", "package) installed at")
            f["description"] = f["description"].replace(", transitive", "")
            f["evidence"]["image"] = row["image"]
        await enrich_findings(findings)
        findings.sort(key=lambda f: -(f["intel"].get("score") or 0))
        feeds.record_exposures(org_id, "image", scan_id,
                               [{"cve": c, "title": f["title"], "ref": scan_id, "severity": f["severity"]}
                                for f in findings for c in f["intel"]["cves"]])
        from ..risk import summarize
        summary = summarize(findings)
        by_eco: Dict[str, int] = {}
        for p in deps:
            by_eco[p["ecosystem"]] = by_eco.get(p["ecosystem"], 0) + 1
        summary.update(packages=len(deps), vulnerable_packages=len(findings), layers=n_layers, size_bytes=size,
                       os=inv["os"].get("name"), ecosystems=by_eco)
        summary["incomplete"] = sca.missing_advisories(ids, details) + (
            [{"part": "Packages", "reason": "The image has more packages than one scan covers"}] if inv["truncated"] else [])
        doc = {"findings": findings, "os": inv["os"], "os_note": inv["os_note"], "truncated": inv["truncated"],
               "incomplete": summary["incomplete"],
               "packages": [{k: p[k] for k in ("ecosystem", "name", "version")} for p in deps]}
        store.x("UPDATE image_scans SET status='completed', digest=?, finished=?, summary=?, doc=? WHERE id=?",
                (digest, time.time(), json.dumps(summary), json.dumps(doc), scan_id))
    except Exception as e:
        msg = str(e) if isinstance(e, ImageError) else f"{type(e).__name__}: {e}"
        store.x("UPDATE image_scans SET status='failed', error=?, finished=? WHERE id=?", (msg[:500], time.time(), scan_id))
