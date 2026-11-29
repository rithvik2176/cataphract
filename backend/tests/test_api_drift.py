"""API schema drift between consecutive scans of the same API asset."""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import db, store  # noqa: E402
from app.apisec import drift  # noqa: E402
from app.net import Resp  # noqa: E402


def op(method, path, auth):
    return {"method": method, "path": path, "auth": auth, "params": [], "body": False}


class FakeOp:
    def __init__(self, d):
        self.d = d

    def key(self):
        return f"{self.d['method']} {self.d['path']}"

    def to_dict(self):
        return self.d


def test_diff_classifies_changes():
    prev = {"GET /a": op("GET", "/a", True), "GET /old": op("GET", "/old", False), "POST /b": op("POST", "/b", True)}
    cur = {"GET /a": op("GET", "/a", False), "POST /b": op("POST", "/b", True), "GET /new": op("GET", "/new", False)}
    d = drift.diff(prev, cur)
    assert d == {"added": ["GET /new"], "removed": ["GET /old"], "auth_removed": ["GET /a"], "added_public": ["GET /new"]}


def test_run_against_previous_scan_and_probe_removed_get():
    store.init()
    org, asset = store.new_id("org"), store.new_id("ast")
    prev_ops = [op("GET", "/users", True), op("GET", "/legacy/export", False), op("DELETE", "/users/{id}", True)]
    db.save({"id": store.new_id("scn"), "target": "http://api.test/", "status": "completed", "created": time.time() - 60, "org_id": org,
             "asset_id": asset, "division": "web", "kind": "api", "site": {"operations": prev_ops}, "summary": {}})
    found, probed = [], []

    async def get(url, **kw):
        probed.append(url)
        return Resp(url=url, method="GET", status=200, headers=httpx.Headers({"content-type": "application/json"}),
                    body=json.dumps([{"id": 1, "email": "a@b.test"}]).encode(), elapsed=0.0, req_headers={})
    ctx = SimpleNamespace(add=lambda **kw: found.append(kw), get=get)
    scan = SimpleNamespace(org_id=org, id=store.new_id("scn"), meta={"asset_id": asset}, extra={})
    tester = SimpleNamespace(base="http://api.test", soft404_like=lambda r: False)
    spec = SimpleNamespace(base_path="/v1", operations=[FakeOp(op("GET", "/users", False)), FakeOp(op("GET", "/health", False))])
    d = asyncio.run(drift.run(scan, ctx, tester, spec))
    ids = {f["check_id"] for f in found}
    assert {"API9-DRIFT", "API9-DRIFT-AUTH-REMOVED", "API9-DRIFT-ADDED-PUBLIC", "API9-REMOVED-STILL-LIVE"} <= ids
    assert probed == ["http://api.test/v1/legacy/export"]            # DELETE and parameterised paths are never probed
    assert scan.extra["api_drift"]["removed"] == ["DELETE /users/{id}", "GET /legacy/export"]
    # first scan of another asset: no baseline, nothing reported
    found.clear()
    scan2 = SimpleNamespace(org_id=org, id=store.new_id("scn"), meta={"asset_id": "ast_other"}, extra={})
    assert asyncio.run(drift.run(scan2, ctx, tester, spec)) is None and found == []
