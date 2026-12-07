"""git with hostile-repository hardening (PHASE4_CLI_DESIGN.md, 10.3).

A repository's own configuration can make git run programs: core.fsmonitor, hooks, diff.external, textconv filters,
core.sshCommand. The CLI runs git inside repositories it did not create, so every call:
  * overrides those settings on the command line (-c), which wins over repository and global config;
  * ignores the system config (GIT_CONFIG_NOSYSTEM) and never prompts (GIT_TERMINAL_PROMPT=0);
  * never asks for external diff drivers or text conversion (--no-ext-diff --no-textconv are added to diffs);
  * avoids `git status`, which refreshes the index and can trigger fsmonitor;
  * never lets git read working-tree files: clean/smudge filters (`filter.<name>.clean` with a `.gitattributes` entry)
    run when git reads the working tree, and their names cannot all be overridden. scope.py therefore compares index
    and tree blob IDs itself and hashes working-tree files in Python; blobs are read with `cat-file` (no --filters).
  * leaves git's safe.directory check on: a repository owned by another user is refused, not trusted.
Output is bytes: paths are separated with NUL (-z), so no file name can confuse the parser.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional

from ..exitcodes import USAGE, CliError

_EMPTY_HOOKS: Optional[str] = None


def _hooks_dir() -> str:
    global _EMPTY_HOOKS
    if _EMPTY_HOOKS is None:
        _EMPTY_HOOKS = tempfile.mkdtemp(prefix="cataphract-nohooks-")
    return _EMPTY_HOOKS


def hardening() -> List[str]:
    return ["-c", "core.fsmonitor=false", "-c", f"core.hooksPath={_hooks_dir()}", "-c", "core.untrackedCache=false",
            "-c", "diff.external=", "-c", "core.sshCommand=", "-c", "core.pager=cat", "-c", "protocol.file.allow=user",
            "-c", "core.quotePath=false"]


def env() -> dict:
    e = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    e.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    return e


def run(args: List[str], cwd: Path, check: bool = True, input: Optional[bytes] = None, timeout: int = 120) -> bytes:
    cmd = ["git", *hardening(), *args]
    if args and args[0] in ("diff", "log", "show"):
        cmd = ["git", *hardening(), args[0], "--no-ext-diff", "--no-textconv", *args[1:]]
    try:
        cp = subprocess.run(cmd, cwd=str(cwd), env=env(), input=input, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise CliError("git is not installed or not on PATH", USAGE)
    except subprocess.TimeoutExpired:
        raise CliError(f"git {args[0]} timed out", USAGE)
    if check and cp.returncode != 0:
        msg = cp.stderr.decode("utf-8", "replace").strip().splitlines()
        raise CliError(f"git {args[0]} failed: {msg[-1] if msg else cp.returncode}", USAGE)
    return cp.stdout


def text(args: List[str], cwd: Path, check: bool = True) -> str:
    return run(args, cwd, check).decode("utf-8", "replace").strip()


def toplevel(start: Optional[Path] = None) -> Path:
    out = run(["rev-parse", "--show-toplevel"], start or Path.cwd(), check=False).decode("utf-8", "replace").strip()
    if not out:
        raise CliError("Not inside a git repository", USAGE)
    return Path(out)


def nul_list(raw: bytes) -> List[str]:
    return [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]
