"""Applying a server-issued fix to the developer's checkout, and reverting it (PHASE4_CLI_DESIGN.md, 9.4, 10.2 T3/E4, 10.4).

Before anything is written:
  * the diff is the one the server granted: its SHA-256 must match the grant (T3);
  * HEAD must be the commit the fix was made for: a fix for other code is not applied (T3);
  * every path in the diff must be relative, normalised, inside the repository, outside .git, not through a symlink,
    with no mode changes, renames or binary hunks (E4);
  * every hunk of every file must match the working tree exactly where the diff says (no fuzz, no searching).

The patch is applied here, in Python, not with `git apply`: git consults the repository's own .gitattributes when it
reads and writes working-tree files, and a filter driver named there runs a command. Git's switch to ignore them
(GIT_ATTR_SOURCE / --attr-source) is not dependable: Git for Windows 2.53 crashes with it in `git apply`. Writing the
files ourselves keeps git out of it entirely.

Each touched file's original bytes are saved under .git/cataphract/applied/<job>/ before any file is written, with
the patch and the grant, so `revert()` can reverse-apply the patch, or restore the saved bytes if the file changed since.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..exitcodes import USAGE, CliError
from . import safe_git

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FilePatch:
    old: Optional[str]                       # None: the file is created
    new: Optional[str]                       # None: the file is deleted
    hunks: List[Tuple[int, int, List[Tuple[str, str]]]] = field(default_factory=list)  # (old_start, new_start, [(tag, line)])

    @property
    def path(self) -> str:
        return self.new or self.old or ""


def parse(diff: str) -> List[FilePatch]:
    """A git unified diff, strictly. Lines are split on "\\n" only, so a "\\r" before it stays part of the line."""
    files: List[FilePatch] = []
    cur: Optional[FilePatch] = None
    lines = diff.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith(("old mode", "new mode", "rename from", "rename to", "copy from", "copy to", "similarity index",
                          "GIT binary patch", "Binary files ")) or (ln.startswith("new file mode") and not ln.endswith("100644")):
            raise CliError(f"The patch contains something this CLI never applies automatically ({ln.strip()[:60]}).", USAGE)
        if ln.startswith("diff --git ") or ln.startswith(("index ", "new file mode", "deleted file mode")):
            i += 1
            continue
        if ln.startswith("--- "):
            if not i + 1 < len(lines) or not lines[i + 1].startswith("+++ "):
                raise CliError("Malformed patch (--- without +++).", USAGE)
            cur = FilePatch(_path(ln[4:]), _path(lines[i + 1][4:]))
            files.append(cur)
            i += 2
            continue
        m = HUNK.match(ln)
        if m:
            if cur is None:
                raise CliError("Malformed patch (hunk before a file header).", USAGE)
            old_len = int(m.group(2)) if m.group(2) is not None else 1
            new_len = int(m.group(4)) if m.group(4) is not None else 1
            body: List[Tuple[str, str]] = []
            i += 1
            seen_old = seen_new = 0
            while i < len(lines) and (seen_old < old_len or seen_new < new_len or (i < len(lines) and lines[i].startswith("\\"))):
                b = lines[i]
                if b.startswith("\\"):  # "\ No newline at end of file": the previous line has no terminator
                    if body:
                        body[-1] = (body[-1][0], body[-1][1][:-1] if body[-1][1].endswith("\n") else body[-1][1])
                    i += 1
                    continue
                tag, text = (b[:1], b[1:]) if b else (" ", "")
                if tag not in (" ", "-", "+"):
                    raise CliError(f"Malformed patch line: {b[:60]!r}", USAGE)
                body.append((tag, text + "\n"))
                seen_old += tag in (" ", "-")
                seen_new += tag in (" ", "+")
                i += 1
            if seen_old != old_len or seen_new != new_len:
                raise CliError("Malformed patch (hunk length mismatch).", USAGE)
            cur.hunks.append((int(m.group(1)), int(m.group(3)), body))
            continue
        i += 1
    if not files:
        raise CliError("The patch is empty.", USAGE)
    return files


def _path(p: str) -> Optional[str]:
    p = p.split("\t")[0].strip()
    if p == "/dev/null":
        return None
    if p.startswith('"'):
        raise CliError("The patch contains a quoted (unusual) file name; review and apply it by hand.", USAGE)
    if not p.startswith(("a/", "b/")):
        raise CliError(f"Unexpected path in patch: {p[:200]}", USAGE)
    return p[2:]


def diff_paths(diff: str) -> List[str]:
    return sorted({p for f in parse(diff) for p in (f.old, f.new) if p})


def validate(root: Path, paths: List[str]) -> None:
    real_root = os.path.realpath(root)
    for p in paths:
        norm = posixpath.normpath(p)
        parts = norm.split("/")
        if p.startswith("/") or "\\" in p or "\x00" in p or norm != p or ".." in parts or parts[0] == ".git" or (len(p) > 1 and p[1] == ":"):
            raise CliError(f"Refusing to apply: unsafe path in patch ({p[:200]})", USAGE)
        full = root.joinpath(*parts)
        cur = root
        for part in parts:  # no symlink anywhere on the way, so writes cannot leave the repository
            cur = cur / part
            if os.path.lexists(cur) and stat.S_ISLNK(os.lstat(cur).st_mode):
                raise CliError(f"Refusing to apply: {p} goes through a symbolic link", USAGE)
        if os.path.commonpath([os.path.realpath(full), real_root]) != real_root:
            raise CliError(f"Refusing to apply: {p} is outside the repository", USAGE)


def _lines(data: bytes) -> List[str]:
    text = data.decode("utf-8", "surrogateescape")
    out = text.split("\n")
    lines = [x + "\n" for x in out[:-1]]
    if out[-1]:
        lines.append(out[-1])
    return lines


def _patch_lines(lines: List[str], fp: FilePatch, reverse: bool) -> List[str]:
    out: List[str] = []
    pos = 0  # index into `lines` already copied
    for old_start, new_start, body in fp.hunks:
        start = (new_start if reverse else old_start)
        expect = [t for tag, t in body if tag in (" ", "+" if reverse else "-")]
        repl = [t for tag, t in body if tag in (" ", "-" if reverse else "+")]
        at = max(0, start - 1) if expect else start  # a pure insertion at line N goes after line N
        if at < pos or lines[at:at + len(expect)] != expect:
            raise CliError(f"The patch does not match {fp.path} at line {start} (the file changed since the fix was made).", USAGE)
        out += lines[pos:at] + repl
        pos = at + len(expect)
    return out + lines[pos:]


def apply_to_tree(root: Path, diff: str, reverse: bool = False, backup: Optional[Path] = None) -> List[str]:
    """Check every file first; then write them (atomically, keeping file modes). Returns the paths written."""
    planned: List[Tuple[Path, Optional[bytes]]] = []
    for fp in parse(diff):
        old, new = (fp.new, fp.old) if reverse else (fp.old, fp.new)
        target = root.joinpath(*(new or old).split("/"))
        if old is None:  # creation
            if os.path.lexists(target):
                raise CliError(f"Refusing to create {new}: it already exists.", USAGE)
            data = "".join(_patch_lines([], fp, reverse)).encode("utf-8", "surrogateescape")
        else:
            src = root.joinpath(*old.split("/"))
            if not src.is_file():
                raise CliError(f"The patch changes {old}, which is not in your working tree.", USAGE)
            res = _patch_lines(_lines(src.read_bytes()), fp, reverse)
            data = None if new is None else "".join(res).encode("utf-8", "surrogateescape")
            if new is None and res:
                raise CliError(f"The patch deletes {old}, but the file has other content.", USAGE)
        planned.append((target, data))
    if backup is not None:
        backup.mkdir(parents=True, exist_ok=True)
        for target, _ in planned:
            if target.is_file():
                rel = target.relative_to(root).as_posix().replace("/", "__")
                shutil.copy2(target, backup / rel)
    written = []
    for target, data in planned:
        if data is None:
            target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(target.name + ".cataphract-tmp")
            tmp.write_bytes(data)
            if target.exists():
                shutil.copymode(target, tmp)
            os.replace(tmp, target)
        written.append(target.relative_to(root).as_posix())
    return written


def _store(root: Path) -> Path:
    gitdir = Path(safe_git.text(["rev-parse", "--git-dir"], root))
    d = (gitdir if gitdir.is_absolute() else root / gitdir) / "cataphract" / "applied"
    d.mkdir(parents=True, exist_ok=True)
    return d


def head(root: Path) -> str:
    return safe_git.text(["rev-parse", "HEAD"], root, check=False)


def apply(root: Path, job: str, grant: Dict, finding: str) -> Dict:
    diff = grant["diff"]
    if hashlib.sha256(diff.encode()).hexdigest() != grant.get("sha256"):
        raise CliError("The patch does not match the server's grant (corrupted or altered); nothing was applied.", USAGE)
    base, here = grant.get("base_commit") or "", head(root)
    if not base or not here or not (here.startswith(base) or base.startswith(here)):
        raise CliError(f"This fix was made for commit {base[:12] or '(unknown)'}, but your HEAD is {here[:12] or '(none)'}. Nothing was "
                       "applied. Run `cataphract fix` again on the current code, or use --no-apply to have the server deliver it "
                       "(pull request or branch, per the repository policy).", USAGE)
    paths = diff_paths(diff)
    validate(root, paths)
    store = _store(root)
    saved = store / f"{job}.diff"
    saved.write_bytes(diff.encode())
    try:
        written = apply_to_tree(root, diff, backup=store / job)
    except CliError as e:
        raise CliError(f"{e.message} Nothing was changed; the patch is saved at {saved}.", USAGE)
    meta = {"job": job, "grant": grant["grant_id"], "finding": finding, "base_commit": base, "files": written, "applied_at": time.time()}
    (store / f"{job}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def find_applied(root: Path, ident: str) -> Optional[Dict]:
    """The most recent application recorded for a job ID or finding ID (prefix) that is not reverted yet."""
    best = None
    for f in _store(root).glob("*.json"):
        try:
            m = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (m.get("job", "").startswith(ident) or m.get("finding", "").startswith(ident)) and not m.get("reverted_at"):
            if best is None or m.get("applied_at", 0) > best.get("applied_at", 0):
                best = m
    return best


def revert(root: Path, meta: Dict) -> Dict:
    store = _store(root)
    saved = store / f"{meta['job']}.diff"
    if not saved.is_file():
        raise CliError(f"The applied patch for {meta['job']} is missing from {store}; the original files are in {store / meta['job']}.", USAGE)
    diff = saved.read_bytes().decode("utf-8")  # not read_text: its newline translation would rewrite CRLF lines
    validate(root, diff_paths(diff))
    try:
        apply_to_tree(root, diff, reverse=True)
    except CliError as e:
        raise CliError(f"The fix cannot be reversed cleanly ({e.message}). The files as they were before the fix are in "
                       f"{store / meta['job']}.", USAGE)
    meta["reverted_at"] = time.time()
    (store / f"{meta['job']}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta
