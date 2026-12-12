"""Hardened git subprocess wrapper.

* Never uses the operator's global/system git config or credential helpers.
* Hooks are disabled for every command (a cloned repo cannot execute code via hooks).
* Credentials are passed as an HTTP extra header through GIT_CONFIG_* environment
  variables - never embedded in URLs, argv or written to .git/config.
* Only https (and file:// for explicitly-allowed local repos) transports are permitted.
"""
from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

from .. import config


class GitError(Exception):
    pass


import threading
from contextlib import contextmanager

_locks: Dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


@contextmanager
def clone_lock(path: Path):
    """Serialise operations that mutate a shared clone (.git/config, refs, worktree list)."""
    key = str(Path(path).resolve()).lower()
    with _locks_guard:
        lock = _locks.setdefault(key, threading.Lock())
    with lock:
        yield


def _empty_dir() -> str:
    d = config.DATA_DIR / "empty-hooks"
    d.mkdir(parents=True, exist_ok=True)
    return str(d)


def _empty_cfg() -> str:
    f = config.DATA_DIR / "empty-gitconfig"
    if not f.exists():
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        f.write_text("")
    return str(f)


def auth_header(kind: str, token: str) -> Dict[str, str]:
    if kind == "github":
        raw = f"x-access-token:{token}"
    elif kind == "gitlab":
        raw = f"oauth2:{token}"
    else:
        return {}
    return {"http.extraHeader": "Authorization: Basic " + base64.b64encode(raw.encode()).decode()}


def pinned(host: str, port: int, ips: List[str]) -> Dict[str, str]:
    """Config that makes git connect to these already checked addresses only, and follow no redirect: a customer-chosen
    server must not be able to point git (and the token it sends) at another host after the check."""
    _require_pinning()
    # curl rewrites other spellings (trailing dot, non-ASCII, percent-encoding) before it looks for the pinned entry. It
    # would not find it, and would quietly resolve the name again.
    if not re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*|[0-9a-f:.]+:[0-9a-f:.]*", host):
        raise GitError("Write the git server's host name in plain form, such as gitlab.example.com")
    addresses = ",".join(f"[{ip}]" if ":" in ip else ip for ip in ips)
    return {"http.curloptResolve": f"{host}:{port}:{addresses}", "http.followRedirects": "false"}


@lru_cache(maxsize=1)
def _require_pinning():
    """Older git ignores http.curloptResolve silently, so its absence must be an error, not an unpinned connection."""
    m = re.search(r"(\d+)\.(\d+)", run(["--version"]).stdout)
    if not m or (int(m[1]), int(m[2])) < (2, 37):
        raise GitError("Self-hosted git servers need git 2.37 or newer on this node")


def run(args: List[str], cwd: Optional[Path] = None, extra_config: Optional[Dict[str, str]] = None,
        allow_file: bool = False, timeout: int = 300, check: bool = True) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": _empty_cfg(),
                "GIT_ASKPASS": "echo", "SSH_ASKPASS": "echo", "GCM_INTERACTIVE": "never"})
    cfg = {"core.hooksPath": _empty_dir(), "protocol.allow": "never", "protocol.https.allow": "always",
           "core.longpaths": "true", "credential.helper": "", "core.fsmonitor": "false",
           "safe.directory": "*", "advice.detachedHead": "false"}
    if allow_file:
        cfg["protocol.file.allow"] = "always"
    cfg.update(extra_config or {})
    env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg.items()):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v
    try:
        cp = subprocess.run([config.GIT_BIN, *args], cwd=str(cwd) if cwd else None, env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise GitError(f"git {args[0]} timed out")
    if check and cp.returncode != 0:
        msg = (cp.stderr or cp.stdout).strip()
        if (extra_config or {}).get("http.extraHeader"):  # never echo credentials
            msg = msg.replace(extra_config["http.extraHeader"], "[redacted]")
        raise GitError(f"git {args[0]} failed: {msg[-600:]}")
    return cp


def ensure_clone(repo: Dict, auth: Dict[str, str]) -> Path:
    if repo["provider"] == "cli":
        # Projects created by the CLI have no remote Cataphract may clone: only uploaded snapshots are analysed.
        raise GitError("This project was created from the CLI and has no server-side clone; scan it with `cataphract scan`.")
    dest = config.REPO_DIR / repo["org_id"] / repo["id"]
    local = repo["provider"] == "local"
    with clone_lock(dest):
        return _ensure_clone(repo, auth, dest, local)


def _ensure_clone(repo: Dict, auth: Dict[str, str], dest: Path, local: bool) -> Path:
    if not (dest / ".git").exists():
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        dest.parent.mkdir(parents=True, exist_ok=True)
        run(["clone", "--no-checkout", "--no-tags", repo["clone_url"], str(dest)], extra_config=auth,
            allow_file=local, timeout=900)
    else:
        run(["fetch", "--prune", "--no-tags", "origin"], cwd=dest, extra_config=auth, allow_file=local, timeout=900)
    return dest


def add_worktree(clone: Path, path: Path, branch: str, base: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with clone_lock(clone):
        run(["worktree", "prune"], cwd=clone, check=False)
        run(["worktree", "add", "--no-track", "-B", branch, str(path), f"origin/{base}"], cwd=clone)
    return path


def init_snapshot_repo(path: Path, branch: str) -> str:
    """Make an extracted CLI snapshot a git repository: one commit holding exactly the uploaded files, then the fix
    branch. Diffs against it are the developer's own paths. No remote exists, so nothing can ever be pushed from it.
    (The snapshot carries no .git: its .gitattributes can name filter drivers, but none is configured on the server,
    so git runs none.)"""
    run(["init", "-q", "-b", "cataphract-base"], cwd=path)
    run(["add", "-A"], cwd=path)
    run(["-c", "user.name=Cataphract", "-c", "user.email=cataphract-bot@users.noreply.localhost",
         "commit", "-q", "-m", "snapshot", "--no-verify", "--allow-empty"], cwd=path)
    run(["checkout", "-q", "-b", branch], cwd=path)
    return head_sha(path)


def remove_worktree(clone: Path, path: Path, branch: Optional[str] = None):
    with clone_lock(clone):
        run(["worktree", "remove", "--force", str(path)], cwd=clone, check=False)
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
        run(["worktree", "prune"], cwd=clone, check=False)
        if branch:
            run(["branch", "-D", branch], cwd=clone, check=False)


# What running a project's tests leaves in a job's copy. Never part of a fix: excluded from every diff and commit, so a
# patch cannot pick up bytecode or caches, whatever the test tooling wrote.
ARTIFACTS = ["--", ".", ":(exclude,glob)**/__pycache__/**", ":(exclude,glob)**/*.py[co]", ":(exclude,glob)**/.pytest_cache/**",
             ":(exclude).cataphract-junit.xml"]


def untracked(worktree: Path) -> set:
    """Untracked files (respecting .gitignore), as repository-relative paths."""
    out = run(["ls-files", "--others", "--exclude-standard", "-z"], cwd=worktree, check=False).stdout
    return {p for p in out.split("\0") if p}


def remove_new_files(worktree: Path, before: set, keep: Optional[set] = None) -> list:
    """Delete untracked files that appeared since `before` (what a test run created: databases, reports, caches), so
    only the Engineer's change can become the patch. Paths outside the worktree are never touched."""
    root = worktree.resolve()
    gone = []
    for rel in sorted(untracked(worktree) - before - (keep or set())):
        p = (worktree / rel).resolve()
        if root in p.parents and p.is_file():
            p.unlink()
            gone.append(rel)
    return gone


def diff(worktree: Path, base_ref: str = "HEAD") -> str:
    run(["add", "-A", "--intent-to-add", *ARTIFACTS], cwd=worktree, check=False)
    return run(["diff", base_ref, *ARTIFACTS], cwd=worktree).stdout


def diff_stat(worktree: Path, base_ref: str = "HEAD") -> str:
    return run(["diff", "--stat", base_ref, *ARTIFACTS], cwd=worktree).stdout


def changed_files(worktree: Path, base_ref: str = "HEAD") -> List[str]:
    out = run(["diff", "--name-only", base_ref, *ARTIFACTS], cwd=worktree).stdout
    return [l.strip() for l in out.splitlines() if l.strip()]


def reset_hard(worktree: Path):
    run(["reset", "--hard", "HEAD"], cwd=worktree)
    run(["clean", "-fdq"], cwd=worktree)


def commit(worktree: Path, message: str):
    run(["add", "-A", *ARTIFACTS], cwd=worktree)
    run(["-c", "user.name=Cataphract", "-c", "user.email=cataphract-bot@users.noreply.localhost",
         "commit", "-m", message, "--no-verify"], cwd=worktree)


def push(worktree: Path, branch: str, auth: Dict[str, str], allow_file: bool = False):
    run(["push", "--force-with-lease", "origin", f"HEAD:refs/heads/{branch}"], cwd=worktree, extra_config=auth,
        allow_file=allow_file, timeout=600)  # each job pushes its own unique branch


def head_sha(worktree: Path) -> str:
    return run(["rev-parse", "HEAD"], cwd=worktree).stdout.strip()


def remote_branches(clone: Path) -> List[str]:
    out = run(["branch", "-r", "--format=%(refname:short)"], cwd=clone).stdout
    return sorted({l.strip().split("/", 1)[1] for l in out.splitlines() if "/" in l and "HEAD" not in l})
