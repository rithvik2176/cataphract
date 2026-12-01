"""Container image scanning: references, layer application with whiteouts, package databases, and the API gate."""
import io
import sys
import tarfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import catalog, config, entitlements, store  # noqa: E402
from app.intel import images  # noqa: E402


def layer(files=None, whiteouts=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for path, data in (files or {}).items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        for path in whiteouts:
            info = tarfile.TarInfo(path)
            info.size = 0
            t.addfile(info, io.BytesIO(b""))
    buf.seek(0)
    return buf


DPKG = b"""Package: libssl3
Status: install ok installed
Source: openssl (3.0.9-1)
Version: 3.0.9-1

Package: openssl
Status: install ok installed
Source: openssl
Version: 3.0.9-1

Package: gone
Status: deinstall ok config-files
Version: 1.0

Package: zlib1g
Status: install ok installed
Source: zlib
Version: 1:1.2.13.dfsg-1
"""
APK = b"""P:musl
V:1.2.4-r0
o:musl

P:libcrypto3
V:3.1.0-r0
o:openssl
"""


@pytest.mark.parametrize("raw,reg,repo,ref", [
    ("nginx", "registry-1.docker.io", "library/nginx", "latest"),
    ("nginx:1.25", "registry-1.docker.io", "library/nginx", "1.25"),
    ("bitnami/redis:7.2", "registry-1.docker.io", "bitnami/redis", "7.2"),
    ("docker.io/library/alpine:3.18", "registry-1.docker.io", "library/alpine", "3.18"),
    ("ghcr.io/owner/app:v1.2.3", "ghcr.io", "owner/app", "v1.2.3"),
    ("registry.example.com:5000/team/svc@sha256:" + "a" * 64, "registry.example.com:5000", "team/svc", "sha256:" + "a" * 64),
])
def test_parse_ref(raw, reg, repo, ref):
    r = images.parse_ref(raw)
    assert (r["registry"], r["repository"], r["reference"]) == (reg, repo, ref)


@pytest.mark.parametrize("raw", ["", "http://evil/x", "UPPER Case", "a" * 400, "nginx:bad tag", "../etc/passwd"])
def test_parse_ref_rejects(raw):
    with pytest.raises(images.ImageError):
        images.parse_ref(raw)


def test_layers_apply_in_order_with_whiteouts():
    fs = {}
    images.apply_layer(fs, layer({"./etc/os-release": b'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian 12"\n',
                                  "var/lib/dpkg/status": DPKG,
                                  "usr/lib/python3/site-packages/requests-2.25.0.dist-info/METADATA": b"Name: requests\nVersion: 2.25.0\n",
                                  "app/node_modules/lodash/package.json": b'{"name": "lodash", "version": "4.17.15"}',
                                  "app/node_modules/old/package.json": b'{"name": "old", "version": "1.0.0"}',
                                  "app/README.md": b"not wanted"}))
    assert "app/README.md" not in fs
    images.apply_layer(fs, layer(whiteouts=["app/node_modules/.wh.old", "usr/lib/python3/site-packages/.wh..wh..opq"]))
    assert "app/node_modules/old/package.json" not in fs
    assert not any("site-packages" in k for k in fs)
    inv = images.inventory(fs)
    assert inv["os"]["ecosystem"] == "Debian:12" and inv["os_note"] is None
    got = {(p["ecosystem"], p["name"], p["version"]) for p in inv["packages"]}
    # two binaries from one source package collapse into one entry; deinstalled packages are skipped
    assert got == {("Debian:12", "openssl", "3.0.9-1"), ("Debian:12", "zlib", "1:1.2.13.dfsg-1"), ("npm", "lodash", "4.17.15")}


def test_alpine_uses_origin_and_rpm_is_reported_not_guessed():
    fs = {}
    images.apply_layer(fs, layer({"etc/os-release": b"ID=alpine\nVERSION_ID=3.18.4\n", "lib/apk/db/installed": APK}))
    inv = images.inventory(fs)
    assert inv["os"]["ecosystem"] == "Alpine:v3.18"
    assert {(p["name"], p["version"]) for p in inv["packages"]} == {("musl", "1.2.4-r0"), ("openssl", "3.1.0-r0")}
    rpm = images.inventory({"etc/os-release": b'ID="rhel"\nVERSION_ID="9.0"\nPRETTY_NAME="RHEL 9"\n'})
    assert rpm["packages"] == [] and "RPM" in rpm["os_note"]
    assert "scratch or distroless" in images.inventory({})["os_note"]


def test_image_scan_api_is_gated_validated_and_metered(monkeypatch):
    from fastapi.testclient import TestClient
    from app import security
    from app.intel import service
    from app.main import app
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    org, uid = store.new_id("org"), store.new_id("usr")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "I", time.time(), "{}"))
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "owner", time.time()))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "t"))
    tc.headers[security.CSRF_HEADER] = "1"
    started = []
    monkeypatch.setattr(service, "start_image_scan", lambda o, image: started.append(image) or "img_x")
    assert tc.post("/api/intel/image-scans", json={"image": "not a ref!"}).status_code == 400
    r = tc.post("/api/intel/image-scans", json={"image": "nginx"})
    assert r.status_code == 200 and r.json()["image"] == "nginx:latest" and started == ["nginx:latest"]
    assert entitlements.scans_this_month(org, "web") == 1
    # a plan without the capability is refused before anything is queued
    doc = catalog.validate(catalog.current())
    doc["divisions"]["web"]["free"]["capabilities"].remove("web.container_scan")
    catalog.save(doc, "usr_img_test", "test")
    try:
        assert tc.post("/api/intel/image-scans", json={"image": "nginx"}).status_code == 402 and len(started) == 1
    finally:
        store.x("DELETE FROM catalog WHERE saved_by='usr_img_test'")
        catalog.invalidate()
