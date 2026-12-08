"""The sandbox runner service. Run it on a host of its own, never on an API or worker node:

    CATAPHRACT_SANDBOX_TOKEN=... CATAPHRACT_SANDBOX_RUNTIME=runsc uvicorn app.sandbox.service:app --host 0.0.0.0 --port 8090

POST /v1/run   body: tar.gz of a project; headers: Authorization: Bearer <token>, X-Content-SHA256, X-Framework
               (pytest | npm | go | maven), X-Select (JSON list of test paths). Answers run_tests-shaped JSON.
GET  /healthz

Each run: the archive is checked like an uploaded snapshot (regular files only; no absolute paths, "..", .git or
links; size and count limits), extracted into a fresh directory, and tested with remediation/testing.execute_in_containers
using CATAPHRACT_SANDBOX_RUNTIME (gVisor's runsc in production): dependencies installed by one container, tests run by
another with no network. The directory is deleted afterwards. The service has no database, no secrets other than its
token, and no access to Cataphract's storage; concurrency is capped (CATAPHRACT_SANDBOX_CONCURRENCY, default 2).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import os
import shutil
import tarfile
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from .. import config

FRAMEWORKS = {"pytest", "npm", "go", "maven"}
MAX_BODY = 50 * 1024 * 1024
app = FastAPI(title="Cataphract sandbox runner", docs_url=None, redoc_url=None, openapi_url=None)
_slots = asyncio.Semaphore(int(os.environ.get("CATAPHRACT_SANDBOX_CONCURRENCY") or 2))


def _authorized(request: Request) -> bool:
    token = config.SANDBOX_TOKEN
    given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    return bool(token) and len(token) >= 32 and hmac.compare_digest(given.encode(), token.encode())


@app.get("/healthz")
def healthz():
    return {"status": "ok", "runtime": config.SANDBOX_RUNTIME or "default"}


def extract(data: bytes, dest: Path) -> int:
    """Same member rules as CLI snapshots (snapshots._members), without a manifest."""
    from ..snapshots import SnapshotError, _members
    n = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            gen = _members(tf, manifest_required=False)
            while True:
                try:
                    m, path = next(gen)
                except StopIteration:
                    break
                target = dest.joinpath(*path.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(m) as src, open(target, "xb") as f:
                    shutil.copyfileobj(src, f)
                n += 1
    except SnapshotError as e:
        raise HTTPException(422, f"archive rejected: {e}")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise HTTPException(422, f"not a valid archive ({type(e).__name__})")
    return n


@app.post("/v1/run")
async def run(request: Request):
    if not _authorized(request):
        raise HTTPException(401, "unauthorized")
    framework = request.headers.get("x-framework", "")
    if framework not in FRAMEWORKS:
        raise HTTPException(400, "unsupported framework")
    try:
        select = json.loads(request.headers.get("x-select") or "[]")
    except ValueError:
        raise HTTPException(400, "X-Select must be a JSON list")
    from ..snapshots import SnapshotError, check_name
    try:
        select = [check_name(s) for s in select if isinstance(s, str)][:50]
    except SnapshotError:
        raise HTTPException(400, "unsafe test path")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "archive too large")
    if hashlib.sha256(body).hexdigest() != request.headers.get("x-content-sha256", "").lower():
        raise HTTPException(400, "X-Content-SHA256 mismatch")
    from ..remediation import testing
    async with _slots:
        work = Path(tempfile.mkdtemp(prefix="cataphract-run-"))
        try:
            files = extract(bytes(body), work)
            res = await asyncio.to_thread(testing.execute_in_containers, work, framework, select, config.SANDBOX_RUNTIME, "runner")
        finally:
            shutil.rmtree(work, ignore_errors=True)
    res["runtime"] = config.SANDBOX_RUNTIME or "runc"
    res["files"] = files
    return res
