"""Fetch the pinned external corpora (manifest.json) into a local cache, for analysis only.

    python benchmarks/external/fetch.py [name ...] [--cache DIR]

Each corpus is fetched at exactly its pinned commit into its own fresh directory (`<cache>/<name>-<commit[:12]>`):
`git init`, a shallow fetch of that one commit, checkout, then the checked-out HEAD is compared with the pin. Nothing
from the download is executed, installed or imported: no hooks (an empty hooks path), no submodules, no LFS smudge
filters. A directory that already holds the pinned commit is reused. The cache defaults to benchmarks/.cache/external
(gitignored), or $SI_EXTERNAL_CACHE.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
DEFAULT_CACHE = HERE.parent / ".cache" / "external"
SHA = re.compile(r"^[0-9a-f]{40}$")


class FetchError(RuntimeError):
    pass


def load_manifest(path: Path = MANIFEST) -> List[Dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for c in data["corpora"]:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", c["name"]):
            raise ValueError(f"corpus name {c['name']!r} is not a plain slug")
        if not SHA.match(c["commit"]):
            raise ValueError(f"{c['name']}: commit must be a full 40-character SHA")
        if c.get("include") and not c.get("license"):
            raise ValueError(f"{c['name']}: an included corpus needs a declared license")
        out.append(c)
    return out


def cache_dir(override: Optional[str] = None) -> Path:
    return Path(override or os.environ.get("SI_EXTERNAL_CACHE") or DEFAULT_CACHE)


def target(corpus: Dict, cache: Path) -> Path:
    return cache / f"{corpus['name']}-{corpus['commit'][:12]}"


def _git(args: List[str], cwd: Path) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GIT_CONFIG_NOSYSTEM": "1"}
    hooks = tempfile.mkdtemp(prefix="si-nohooks-")      # an empty hooks directory: nothing in the clone can run
    try:
        r = subprocess.run(["git", "-c", f"core.hooksPath={hooks}", "-c", "core.symlinks=false", "-c", "submodule.recurse=false",
                            *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=600)
    finally:
        shutil.rmtree(hooks, ignore_errors=True)
    if r.returncode != 0:
        raise FetchError(f"git {' '.join(args[:2])} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout.strip()


def head(path: Path) -> Optional[str]:
    if not (path / ".git").is_dir():
        return None
    try:
        return _git(["rev-parse", "HEAD"], path)
    except FetchError:
        return None


def fetch(corpus: Dict, cache: Path, url: Optional[str] = None) -> Path:
    """Fetch one corpus at its pin. `url` overrides the manifest's (tests use a local repository)."""
    dest = target(corpus, cache)
    if head(dest) == corpus["commit"]:
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    try:
        _git(["init", "-q"], dest)
        _git(["remote", "add", "origin", url or corpus["url"]], dest)
        _git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", corpus["commit"]], dest)
        _git(["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], dest)
        got = head(dest)
        if got != corpus["commit"]:
            raise FetchError(f"{corpus['name']}: checked out {got}, expected the pinned {corpus['commit']}")
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return dest


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("names", nargs="*", help="corpora to fetch (default: every included one)")
    ap.add_argument("--cache", help="cache directory")
    a = ap.parse_args(argv)
    corpora = [c for c in load_manifest() if c.get("include") and (not a.names or c["name"] in a.names)]
    unknown = set(a.names) - {c["name"] for c in corpora}
    if unknown:
        print(f"not in the manifest (or excluded): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    cache = cache_dir(a.cache)
    failed = 0
    for c in corpora:
        try:
            print(f"{c['name']}: {fetch(c, cache)}")
        except FetchError as e:
            failed += 1
            print(f"{c['name']}: FAILED {e}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
