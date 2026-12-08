"""Worker side of the sandbox runner: package a job's working copy, send it, return the runner's test results.

Only regular files are sent (no symlinks, no .git, no bytecode or caches), with the archive's SHA-256. Files the tests
create stay on the runner, so they never reach the job's copy (or its patch).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
from typing import Dict, List, Optional

import httpx

from .. import config

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules", ".venv", "venv"}
MAX_BYTES = 50 * 1024 * 1024


def pack(root: Path) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
            for name in sorted(filenames):
                full = Path(dirpath) / name
                if full.is_symlink() or not full.is_file() or name.endswith((".pyc", ".pyo")):
                    continue
                rel = full.relative_to(root).as_posix()
                ti = tf.gettarinfo(str(full), arcname=rel)
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                with open(full, "rb") as fh:
                    tf.addfile(ti, fh)
    data = buf.getvalue()
    if len(data) > MAX_BYTES:
        raise ValueError(f"the project is larger than {MAX_BYTES // (1024 * 1024)} MB compressed")
    return data


def run(root: Path, framework: str, select: Optional[List[str]] = None) -> Dict:
    """Test results in run_tests' shape, with mode "runner"; never raises (a runner problem is a test run that did not
    happen, which keeps the fix out of the low risk tier)."""
    try:
        data = pack(root)
        r = httpx.post(f"{config.SANDBOX_URL}/v1/run", content=data, timeout=config.TEST_TIMEOUT_S * 2 + 60,
                       headers={"Authorization": f"Bearer {config.SANDBOX_TOKEN}", "Content-Type": "application/gzip",
                                "X-Content-SHA256": hashlib.sha256(data).hexdigest(), "X-Framework": framework,
                                "X-Select": json.dumps(select or [])})
    except (OSError, ValueError, httpx.HTTPError) as e:
        return {"ran": False, "mode": "runner", "reason": f"sandbox runner unavailable: {type(e).__name__}: {str(e)[:200]}"}
    if r.status_code != 200:
        return {"ran": False, "mode": "runner", "reason": f"sandbox runner refused the run ({r.status_code}): {r.text[:200]}"}
    out = r.json()
    out["mode"] = "runner"  # what counts is who ran it, not what the response claims
    return out
