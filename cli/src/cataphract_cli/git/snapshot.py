"""Build the snapshot the server accepts (backend/app/snapshots.py): a tar.gz of regular files plus a manifest.

Entries are written in sorted order with fixed metadata (mode 0644, owner 0, mtime 0), so the same files always give
the same archive. Files that are too large or binary are skipped and reported, never silently truncated.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass
from typing import Dict, Iterator, List, Tuple

from ..exitcodes import USAGE, CliError
from .scope import MAX_FILE, Selection

MANIFEST_NAME = ".git/cataphract-manifest.json"
MAX_COMPRESSED = 50 * 1024 * 1024


@dataclass
class Snapshot:
    data: bytes
    sha256: str
    files: List[str]
    uncompressed: int


def _info(name: str, size: int) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = size, 0o644, 0, 0, 0, "", ""
    return ti


def contents(sel: Selection) -> Iterator[Tuple[str, bytes]]:
    """(path, bytes) for every selected file that is readable, small enough and text. Skips are recorded on `sel`.
    Used for uploads and for local scans, so both see exactly the same files."""
    for path in sel.upload:
        try:
            data = sel.read(path)
        except (OSError, KeyError):
            sel.skip("unreadable", path)
            continue
        if len(data) > MAX_FILE:
            sel.skip(f"larger than {MAX_FILE // 1000} kB", path)
            continue
        if b"\0" in data[:8192]:
            sel.skip("binary", path)
            continue
        yield path, data


def build(sel: Selection) -> Snapshot:
    buf = io.BytesIO()
    manifest: List[Dict] = []
    total = 0
    included: List[str] = []
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for path, data in contents(sel):
            tf.addfile(_info(path, len(data)), io.BytesIO(data))
            manifest.append({"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            included.append(path)
            total += len(data)
        raw = json.dumps({"version": 1, "scope": sel.scope, "files": manifest}, sort_keys=True).encode()
        tf.addfile(_info(MANIFEST_NAME, len(raw)), io.BytesIO(raw))
    data = buf.getvalue()
    if len(data) > MAX_COMPRESSED:
        raise CliError(f"The snapshot is {len(data) // (1024 * 1024)} MB compressed, more than the "
                       f"{MAX_COMPRESSED // (1024 * 1024)} MB limit. Narrow the scope or add exclude globs.", USAGE)
    if sel.report is not None:
        keep = set(included)
        sel.report = [p for p in sel.report if p in keep]
    return Snapshot(data, hashlib.sha256(data).hexdigest(), included, total)
