"""Which files a scan covers, and their contents, without letting git read the working tree (see safe_git.py).

  staged   exactly what `git commit` would record: index blobs (read from the object database) that differ from HEAD
  changed  files that differ from merge-base(HEAD, base): committed on this branch, staged, or edited and not yet
           staged; contents from the working tree
  full     every tracked file; contents from the working tree

Upload set vs. report set: with consent `changed`, only the changed files are uploaded. With consent `full`, the whole
tracked tree is uploaded (so cross-file analysis sees everything) and results are filtered to the changed files.

Never included: untracked files (an untracked `.env` stays on this machine), symlinks, submodules, files over the
size limit, binary files, and paths matched by the project file's `exclude` globs. Each is counted and reported.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from ..exitcodes import USAGE, CliError
from . import safe_git

MAX_FILE = 1_500_000
MAX_FILES = 20_000
REGULAR = ("100644", "100755")


@dataclass
class Selection:
    scope: str
    upload: List[str]                     # paths whose contents are uploaded
    report: Optional[List[str]]           # paths results are restricted to (None: everything uploaded)
    read: Callable[[str], bytes]
    head: Optional[str] = None
    base: Optional[str] = None
    branch: Optional[str] = None
    skipped: Dict[str, List[str]] = field(default_factory=dict)
    untracked: int = 0

    def skip(self, reason: str, path: str):
        self.skipped.setdefault(reason, []).append(path)


def _entries(raw: bytes, tree: bool) -> Dict[str, Tuple[str, str]]:
    """ls-files -s -z: '<mode> <oid> <stage>\\t<path>'; ls-tree -r -z: '<mode> <type> <oid>\\t<path>'."""
    out: Dict[str, Tuple[str, str]] = {}
    for rec in safe_git.nul_list(raw):
        meta, _, path = rec.partition("\t")
        parts = meta.split()
        if len(parts) != 3:
            continue
        mode, oid = parts[0], (parts[2] if tree else parts[1])
        if not tree and parts[2] != "0":
            mode = "conflict"
        out[path] = (mode, oid)
    return out


def index_entries(root: Path) -> Dict[str, Tuple[str, str]]:
    return _entries(safe_git.run(["ls-files", "-s", "-z"], root), tree=False)


def tree_entries(root: Path, rev: Optional[str]) -> Dict[str, Tuple[str, str]]:
    if not rev:
        return {}
    return _entries(safe_git.run(["ls-tree", "-r", "-z", rev], root), tree=True)


def head(root: Path) -> Optional[str]:
    out = safe_git.run(["rev-parse", "--verify", "-q", "HEAD"], root, check=False).decode().strip()
    return out or None


def current_branch(root: Path) -> Optional[str]:
    out = safe_git.run(["symbolic-ref", "-q", "--short", "HEAD"], root, check=False).decode("utf-8", "replace").strip()
    return out or None


def object_format(root: Path) -> str:
    out = safe_git.run(["rev-parse", "--show-object-format"], root, check=False).decode().strip()
    return out if out in ("sha1", "sha256") else "sha1"


def blob_id(data: bytes, fmt: str = "sha1") -> str:
    h = hashlib.new(fmt)
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


def read_worktree(root: Path, path: str) -> bytes:
    """A tracked file's bytes, refusing anything that is not a regular file inside the repository."""
    full = root.joinpath(*path.split("/"))
    st = os.lstat(full)
    if not stat.S_ISREG(st.st_mode):
        raise OSError("not a regular file")
    real_root = os.path.realpath(root)
    if os.path.commonpath([os.path.realpath(full), real_root]) != real_root:
        raise OSError("outside the repository")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(full, flags)
    with os.fdopen(fd, "rb") as f:
        return f.read(MAX_FILE + 1)


def read_blobs(root: Path, oids: List[str]) -> Dict[str, bytes]:
    """Object contents through `cat-file --batch` (raw objects: no filters, no text conversion)."""
    if not oids:
        return {}
    raw = safe_git.run(["cat-file", "--batch"], root, input=("\n".join(oids) + "\n").encode(), timeout=300)
    out, i = {}, 0
    for oid in oids:
        nl = raw.index(b"\n", i)
        header = raw[i:nl].decode().split()
        i = nl + 1
        if len(header) < 3 or header[1] != "blob":
            continue
        size = int(header[2])
        out[oid] = raw[i:i + size]
        i += size + 1
    return out


def worktree_changed(root: Path, index: Dict[str, Tuple[str, str]], fmt: str) -> List[str]:
    """Tracked files edited in the working tree but not staged, by hashing them here (not through git)."""
    out = []
    for path, (mode, oid) in index.items():
        if mode not in REGULAR:
            continue
        try:
            data = read_worktree(root, path)
        except OSError:
            continue  # deleted or replaced by something that is not a file: nothing to scan
        if blob_id(data, fmt) != oid and blob_id(data.replace(b"\r\n", b"\n"), fmt) != oid:
            out.append(path)
    return out


def resolve_base(root: Path, base: str) -> str:
    for cand in (f"origin/{base}", base):
        if cand.startswith("-"):
            continue
        out = safe_git.run(["rev-parse", "--verify", "-q", f"{cand}^{{commit}}"], root, check=False).decode().strip()
        if out:
            mb = safe_git.run(["merge-base", "HEAD", out], root, check=False).decode().strip()
            if mb:
                return mb
    raise CliError(f"Could not find the base branch '{base}' (tried origin/{base} and {base}). Use --base REF.", USAGE)


def _excluded(path: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(path, p.rstrip("/") + "/*") for p in patterns)


def select(root: Path, scope: str, consent: str, base: Optional[str] = None, exclude: Optional[List[str]] = None) -> Selection:
    exclude = list(exclude or [])
    index = index_entries(root)
    h = head(root)
    fmt = object_format(root)
    staged_blobs = scope == "staged"
    if scope == "staged":
        head_tree = tree_entries(root, h)
        changed = [p for p, e in index.items() if head_tree.get(p) != e]
        base_commit = h
    elif scope == "changed":
        base_commit = resolve_base(root, base or "main")
        base_tree = tree_entries(root, base_commit)
        changed = sorted({p for p, e in index.items() if base_tree.get(p) != e} | set(worktree_changed(root, index, fmt)))
        changed = [p for p in changed if p in index]
    elif scope == "full":
        changed, base_commit = None, None
    else:
        raise CliError("scope must be staged, changed or full", USAGE)
    if consent == "full" or scope == "full":
        candidates = sorted(index)
    else:
        candidates = sorted(changed or [])
    if staged_blobs:
        blobs = read_blobs(root, [index[p][1] for p in candidates if index[p][0] in REGULAR])

        def read(path: str) -> bytes:
            return blobs[index[path][1]]
    else:
        def read(path: str) -> bytes:
            return read_worktree(root, path)

    sel = Selection(scope, [], None, read, head=h, base=base_commit, branch=current_branch(root))
    for p in candidates:
        mode = index[p][0]
        if mode == "120000":
            sel.skip("symlink", p)
        elif mode == "160000":
            sel.skip("submodule", p)
        elif mode not in REGULAR:
            sel.skip("unmerged", p)
        elif _excluded(p, exclude):
            sel.skip("excluded by the project file", p)
        else:
            sel.upload.append(p)
    if changed is not None:
        keep = set(sel.upload)
        sel.report = [p for p in changed if p in keep]
    sel.untracked = len(safe_git.nul_list(safe_git.run(["ls-files", "--others", "--exclude-standard", "-z"], root, check=False)))
    if len(sel.upload) > MAX_FILES:
        raise CliError(f"{len(sel.upload)} files is more than the {MAX_FILES} a snapshot may hold; narrow the scope "
                       "(--changed) or add exclude globs to .cataphract.toml", USAGE)
    return sel
