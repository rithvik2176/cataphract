"""Source snapshots uploaded by the CLI: hardened intake, encryption at rest, safe extraction, retention.

Format: a gzip-compressed tar of regular files at repository-relative paths, plus one manifest member at
MANIFEST_NAME. Git cannot track paths under `.git/`, so that name can never collide with a repository file, and every
other `.git/` entry is refused. The manifest lists every file with its size and SHA-256; the server checks the archive
against it, and the archive against the SHA-256 the client sends in X-Content-SHA256.

Intake (API node), in order:
  1. consent: the project must allow the declared scope (412 otherwise), checked before the body is read;
  2. the body is streamed to a temporary file with a hard byte limit (413);
  3. archive checks: regular files only; no absolute paths, `..`, backslashes, NUL, symlinks, hardlinks, devices or
     `.git/` entries; per-file, total and file-count limits; a compression-ratio cap; the manifest must match exactly;
  4. the archive is encrypted with the master key (MultiFernet, so key rotation covers it) and the plaintext is removed.

Extraction (worker) repeats the member checks, so a stored archive is never trusted more than an uploaded one.
Snapshots are deleted when their analysis finishes; the retention sweep removes anything older than RETENTION_S.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import shutil
import tarfile
import tempfile
import time
from pathlib import Path
from typing import AsyncIterator, Dict, List, Optional

from fastapi import HTTPException

from . import config, security, store

MANIFEST_NAME = ".git/cataphract-manifest.json"
MAX_COMPRESSED = 50 * 1024 * 1024
MAX_UNCOMPRESSED = 300 * 1024 * 1024
MAX_FILES = 20_000
MAX_FILE = 1_500_000
MAX_MANIFEST = 8 * 1024 * 1024
MAX_RATIO = 100            # uncompressed / compressed, checked once the archive is larger than RATIO_FLOOR
RATIO_FLOOR = 20 * 1024 * 1024
RETENTION_S = 7 * 86400
SCOPES = ("staged", "changed", "full")

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, repo_id TEXT NOT NULL, scope TEXT NOT NULL, sha256 TEXT NOT NULL,
  bytes INTEGER NOT NULL, files INTEGER NOT NULL, uncompressed INTEGER NOT NULL, base_commit TEXT, head_commit TEXT,
  branch TEXT, path TEXT NOT NULL, created_by TEXT, via TEXT, created {FLOAT} NOT NULL, expires {FLOAT} NOT NULL,
  used INTEGER NOT NULL DEFAULT 0, deleted {FLOAT});
CREATE INDEX IF NOT EXISTS ix_snapshots_org ON snapshots(org_id, repo_id, created);
CREATE INDEX IF NOT EXISTS ix_snapshots_expires ON snapshots(expires)
"""


class SnapshotError(ValueError):
    """The archive breaks a rule; the message is safe to return to the client."""


def root() -> Path:
    return config.DATA_DIR / "snapshots"


def check_name(name: str) -> str:
    """A safe repository-relative POSIX path, or SnapshotError."""
    if not name or len(name) > 1000 or "\x00" in name or "\\" in name:
        raise SnapshotError("invalid path in archive")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise SnapshotError(f"absolute path in archive: {name[:200]}")
    norm = posixpath.normpath(name)
    parts = norm.split("/")
    if norm != name.rstrip("/") or ".." in parts or "." in parts:
        raise SnapshotError(f"path traversal or unnormalised path in archive: {name[:200]}")
    if parts[0] == ".git":
        raise SnapshotError(f"git metadata is not accepted: {name[:200]}")
    return norm


def _members(tf: tarfile.TarFile, manifest_required: bool = True):
    """Validate every member. Yields (member, path) for files; returns the parsed manifest via StopIteration value."""
    count, total = 0, 0
    seen = set()
    manifest = None
    for m in tf:
        if m.name == MANIFEST_NAME:
            if not m.isreg() or m.size > MAX_MANIFEST or manifest is not None:
                raise SnapshotError("invalid manifest")
            raw = tf.extractfile(m).read()
            try:
                manifest = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise SnapshotError("manifest is not valid JSON")
            continue
        if m.isdir():
            check_name(m.name)
            continue
        if not m.isreg():
            raise SnapshotError(f"only regular files are accepted (not links or devices): {m.name[:200]}")
        path = check_name(m.name)
        if path in seen:
            raise SnapshotError(f"duplicate path in archive: {path[:200]}")
        seen.add(path)
        count += 1
        total += m.size
        if m.size > MAX_FILE:
            raise SnapshotError(f"{path[:200]} is larger than {MAX_FILE} bytes")
        if count > MAX_FILES:
            raise SnapshotError(f"more than {MAX_FILES} files")
        if total > MAX_UNCOMPRESSED:
            raise SnapshotError(f"more than {MAX_UNCOMPRESSED // (1024 * 1024)} MB uncompressed")
        yield m, path
    if manifest_required and manifest is None:
        raise SnapshotError("the archive has no manifest")
    return manifest


def validate(archive: Path, compressed: int) -> Dict:
    """Check an archive file completely. Returns {files, uncompressed, paths}."""
    hashes: Dict[str, str] = {}
    sizes: Dict[str, int] = {}
    try:
        with tarfile.open(archive, mode="r:gz") as tf:
            gen = _members(tf)
            while True:
                try:
                    m, path = next(gen)
                except StopIteration as stop:
                    manifest = stop.value
                    break
                h = hashlib.sha256()
                f = tf.extractfile(m)
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
                hashes[path], sizes[path] = h.hexdigest(), m.size
    except (tarfile.TarError, EOFError, OSError, Exception) as e:
        if isinstance(e, SnapshotError):
            raise
        raise SnapshotError(f"not a valid tar.gz archive ({type(e).__name__})")
    total = sum(sizes.values())
    if total > RATIO_FLOOR and compressed and total / compressed > MAX_RATIO:
        raise SnapshotError("compression ratio is too high")
    files = (manifest or {}).get("files")
    if not isinstance(files, list):
        raise SnapshotError("manifest.files must be a list")
    listed: Dict[str, Dict] = {}
    for e in files:
        if not isinstance(e, dict) or not isinstance(e.get("path"), str):
            raise SnapshotError("invalid manifest entry")
        listed[check_name(e["path"])] = e
    if set(listed) != set(hashes):
        missing, extra = sorted(set(listed) - set(hashes)), sorted(set(hashes) - set(listed))
        raise SnapshotError(f"manifest does not match the archive (missing {missing[:3]}, unlisted {extra[:3]})")
    for path, e in listed.items():
        if e.get("sha256") != hashes[path] or e.get("size") != sizes[path]:
            raise SnapshotError(f"manifest hash or size mismatch for {path[:200]}")
    return {"files": len(hashes), "uncompressed": total, "paths": sorted(hashes)}


async def intake(p: security.Principal, repo: Dict, body: AsyncIterator[bytes], scope: str, declared_sha256: str,
                 base_commit: str, head_commit: str, branch: str, ip: str) -> Dict:
    from . import projects
    from .services.remediation_service import audit_via
    if scope not in SCOPES:
        raise HTTPException(400, "scope must be staged, changed or full")
    if not projects.allows(repo, scope):
        mode = projects.consent_of(repo).get("mode", "none")
        raise HTTPException(412, f"This project's consent ('{mode}') does not allow uploading a '{scope}' snapshot. An admin "
                                 f"can change it with `cataphract project init --consent ...` or in the console.")
    declared = (declared_sha256 or "").lower()
    if len(declared) != 64 or any(c not in "0123456789abcdef" for c in declared):
        raise HTTPException(400, "X-Content-SHA256 header (the archive's SHA-256) is required")
    work = config.WORK_DIR / repo["org_id"]
    work.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="upload-", suffix=".tgz", dir=work)
    tmp = Path(tmp_name)
    try:
        h, n = hashlib.sha256(), 0
        with os.fdopen(fd, "wb") as out:
            async for chunk in body:
                n += len(chunk)
                if n > MAX_COMPRESSED:
                    raise HTTPException(413, f"Snapshot is larger than {MAX_COMPRESSED // (1024 * 1024)} MB compressed")
                h.update(chunk)
                out.write(chunk)
        if not n:
            raise HTTPException(400, "Empty upload")
        if h.hexdigest() != declared:
            raise HTTPException(400, "The upload does not match X-Content-SHA256 (corrupted or altered in transit)")
        import asyncio
        try:
            info = await asyncio.to_thread(validate, tmp, n)
        except SnapshotError as e:
            raise HTTPException(422, f"Snapshot rejected: {e}")
        sid = store.new_id("snap")
        dest = root() / repo["org_id"] / f"{sid}.bin"
        dest.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(_encrypt_to, tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)
    now = time.time()
    via = audit_via(p)
    store.x("""INSERT INTO snapshots (id, org_id, repo_id, scope, sha256, bytes, files, uncompressed, base_commit, head_commit, branch,
               path, created_by, via, created, expires) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (sid, repo["org_id"], repo["id"], scope, declared, n, info["files"], info["uncompressed"], _commit(base_commit),
             _commit(head_commit), (branch or "")[:200] or None, str(dest.relative_to(root())), p.user_id, via["via"], now,
             now + RETENTION_S))
    store.audit(repo["org_id"], p.user_id, "snapshot.uploaded", repo["full_name"],
                {**via, "snapshot": sid, "scope": scope, "bytes": n, "files": info["files"], "sha256": declared}, ip)
    return {"id": sid, "scope": scope, "files": info["files"], "bytes": n, "uncompressed": info["uncompressed"],
            "sha256": declared, "expires": now + RETENTION_S}


def _commit(c: str) -> Optional[str]:
    c = (c or "").strip().lower()
    return c if 7 <= len(c) <= 64 and all(ch in "0123456789abcdef" for ch in c) else None


def _encrypt_to(src: Path, dest: Path):
    data = security.fernet().encrypt(src.read_bytes())
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(data)
    os.replace(tmp, dest)


def load(org_id: str, snapshot_id: str) -> Optional[Dict]:
    return store.q("SELECT * FROM snapshots WHERE id=? AND org_id=?", ((snapshot_id or "")[:40], org_id), one=True)


def extract(row: Dict, dest: Path) -> List[str]:
    """Decrypt and extract a stored snapshot into an empty directory, re-checking every member."""
    raw = security.fernet().decrypt((root() / row["path"]).read_bytes())
    dest.mkdir(parents=True, exist_ok=False)
    out: List[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        gen = _members(tf)
        while True:
            try:
                m, path = next(gen)
            except StopIteration:
                break
            target = dest.joinpath(*path.split("/"))
            if not str(target.resolve()).startswith(str(dest.resolve())):
                raise SnapshotError("path escapes the extraction directory")
            target.parent.mkdir(parents=True, exist_ok=True)
            with tf.extractfile(m) as src, open(target, "xb") as f:
                shutil.copyfileobj(src, f)
            out.append(path)
    return out


def delete(row: Dict, reason: str = "analysis finished"):
    (root() / row["path"]).unlink(missing_ok=True)
    if store.x("UPDATE snapshots SET deleted=? WHERE id=? AND deleted IS NULL", (time.time(), row["id"])):
        store.audit(row["org_id"], None, "snapshot.deleted", row["id"], {"reason": reason})


def sweep(now: Optional[float] = None, dry_run: bool = False) -> int:
    """Delete expired snapshots (files and rows past expiry)."""
    now = time.time() if now is None else now
    rows = store.q("SELECT * FROM snapshots WHERE expires < ?", (now,))
    if dry_run:
        return len(rows)
    for r in rows:
        (root() / r["path"]).unlink(missing_ok=True)
        store.x("DELETE FROM snapshots WHERE id=?", (r["id"],))
    return len(rows)
