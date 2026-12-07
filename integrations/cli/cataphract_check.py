#!/usr/bin/env python3
"""cataphract-check: catch leaked secrets and known-vulnerable dependencies before they're committed.

Superseded by the Cataphract CLI for most uses: `cataphract scan --staged --local` and `cataphract hook install` run
the full local engine (rules, secrets and IaC). This script remains for the dependency check, which the local engine
does not do yet.

Secrets are detected by the shared engine (`cataphract_engine`, packages/engine), the same signatures the server
uses, so the two can no longer disagree. Install it with `pip install cataphract-engine` (from a checkout:
`pip install ./packages/engine`); when this file sits in a Cataphract checkout it finds the engine there. Runs
locally: file contents never leave your machine. The only network call is the dependency check, which sends package
names and versions (nothing else) to OSV.dev, the same open advisory database Cataphract uses.

  python cataphract_check.py secrets [FILE ...]   scan files for credentials (default: files staged for commit)
  python cataphract_check.py deps [FILE ...]      check lockfiles against OSV (default: staged lockfiles)
  python cataphract_check.py all                  both, on staged files (what the hook runs)
  python cataphract_check.py install-hook         add a git pre-commit hook that runs `all`

Exit code 1 means something was found, so a pre-commit hook blocks the commit. To accept a specific line, add
"cataphract:allow" to it (for example in a comment). To skip the hook once: git commit --no-verify.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

VERSION = "1.1.0"
OSV_API = os.environ.get("CATAPHRACT_OSV_API", "https://api.osv.dev/v1").rstrip("/")
MAX_BYTES = 1_000_000
ALLOW = "cataphract:allow"
def _can_print(ch: str) -> bool:
    try:
        ch.encode(sys.stdout.encoding or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


OK, NO = ("✓", "✗") if _can_print("✓✗") else ("OK", "X")
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target", ".tox"}



def _engine():
    """cataphract_engine.secrets_scan: installed, or the copy in the Cataphract checkout this file belongs to."""
    try:
        from cataphract_engine import secrets_scan
        return secrets_scan
    except ImportError:
        src = Path(__file__).resolve().parents[2] / "packages" / "engine" / "src"
        if (src / "cataphract_engine").is_dir():
            sys.path.insert(0, str(src))
            from cataphract_engine import secrets_scan
            return secrets_scan
    sys.exit("cataphract-check: the secret check needs the Cataphract engine: pip install cataphract-engine "
             "(or use the Cataphract CLI: cataphract scan --staged --local)")


LOCKFILES = ("requirements.txt", "package-lock.json", "poetry.lock", "Pipfile.lock", "Cargo.lock")


# ------------------------------------------------------------------ helpers
def staged_files() -> List[Path]:
    try:
        out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
                             capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        sys.exit("cataphract-check: not a git repository (pass files explicitly)")
    return [Path(p) for p in out.decode("utf-8", "replace").split("\0") if p]


def staged_text(path: Path) -> Optional[str]:
    """The staged version of a file (what will actually be committed), falling back to the working copy."""
    try:
        raw = subprocess.run(["git", "show", f":{path.as_posix()}"], capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        try:
            raw = path.read_bytes()
        except OSError:
            return None
    if len(raw) > MAX_BYTES or b"\0" in raw[:8000]:
        return None  # large or binary
    return raw.decode("utf-8", "replace")


# ------------------------------------------------------------------ secrets
def find_secrets(text: str, path: str = "file") -> List[Tuple[int, str, str]]:
    """(line, kind, masked value): at most one per line, from the shared engine. Lines containing "cataphract:allow"
    (or the engine's `cataphract: ignore`, `gitleaks:allow`, `nosec`) are skipped."""
    hits, seen = [], set()
    for f in sorted(_engine().scan_text(text, path), key=lambda f: f["line"]):
        if f["line"] in seen:
            continue
        seen.add(f["line"])
        hits.append((f["line"], f["secret"]["kind"], f["secret"]["masked"] or f["title"]))
    return hits


def cmd_secrets(files: List[Path], staged: bool) -> int:
    found = 0
    for f in files:
        text = staged_text(f) if staged else _read(f)
        if text is None:
            continue
        for line, name, sample in find_secrets(text, f.as_posix()):
            found += 1
            print(f"  {f.as_posix()}:{line}  {name}  {sample}")
    if found:
        print(f"\n{NO} {found} possible secret{'s' if found != 1 else ''} found. Remove {'them' if found != 1 else 'it'}, "
              f"rotate anything real, or mark a false positive with '{ALLOW}' on that line.")
        return 1
    print(f"{OK} no secrets found")
    return 0


def _read(f: Path) -> Optional[str]:
    try:
        raw = f.read_bytes()
    except OSError:
        return None
    return None if len(raw) > MAX_BYTES or b"\0" in raw[:8000] else raw.decode("utf-8", "replace")


# ------------------------------------------------------------------ dependencies
def parse_lockfile(name: str, text: str) -> List[Dict]:
    deps: List[Dict] = []
    if name.startswith("requirements") and name.endswith(".txt"):
        for line in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)", line)
            if m:
                deps.append({"ecosystem": "PyPI", "name": re.sub(r"[-_.]+", "-", m.group(1)).lower(), "version": m.group(2)})
    elif name == "package-lock.json":
        d = json.loads(text)
        for path, info in (d.get("packages") or {}).items():
            if path and isinstance(info, dict) and info.get("version") and not info.get("link"):
                deps.append({"ecosystem": "npm", "name": info.get("name") or path.split("node_modules/")[-1], "version": info["version"]})
        if not d.get("packages"):
            def walk(node):
                for n, i in (node.get("dependencies") or {}).items():
                    if i.get("version"):
                        deps.append({"ecosystem": "npm", "name": n, "version": i["version"]})
                    walk(i)
            walk(d)
    elif name in ("poetry.lock", "Cargo.lock"):
        eco = "PyPI" if name == "poetry.lock" else "crates.io"
        for block in re.findall(r"\[\[package\]\](.*?)(?=\n\[\[|\Z)", text, re.S):
            n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
            v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
            if n and v:
                deps.append({"ecosystem": eco, "name": n.group(1).lower() if eco == "PyPI" else n.group(1), "version": v.group(1)})
    elif name == "Pipfile.lock":
        d = json.loads(text)
        for section in ("default", "develop"):
            for n, i in (d.get(section) or {}).items():
                v = str(i.get("version", ""))
                if v.startswith("=="):
                    deps.append({"ecosystem": "PyPI", "name": n.lower(), "version": v[2:]})
    seen, out = set(), []
    for x in deps:
        k = (x["ecosystem"], x["name"], x["version"])
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _post(url: str, body: Dict) -> Dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json",
                                                                              "User-Agent": f"cataphract-check/{VERSION}"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (fixed https endpoint)
        return json.load(r)


def _get(url: str) -> Dict:
    req = urllib.request.Request(url, headers={"User-Agent": f"cataphract-check/{VERSION}"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
        return json.load(r)


def osv_lookup(deps: List[Dict]) -> List[List[str]]:
    results: List[List[str]] = []
    for i in range(0, len(deps), 1000):
        chunk = deps[i:i + 1000]
        res = _post(f"{OSV_API}/querybatch", {"queries": [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]},
                                                            "version": d["version"]} for d in chunk]}).get("results", [])
        results += [[v["id"] for v in (r.get("vulns") or [])] for r in res]
    return results


def _vkey(v: str):
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.\-+]", v)]


def fixed_in(adv: Dict, dep: Dict) -> List[str]:
    out = set()
    for a in adv.get("affected") or []:
        if (a.get("package") or {}).get("ecosystem") != dep["ecosystem"]:
            continue
        for r in a.get("ranges") or []:
            if r.get("type") != "GIT":  # GIT ranges hold upstream commit hashes, not releases
                out |= {e["fixed"] for e in r.get("events") or [] if e.get("fixed")}
    return sorted(out)


def cmd_deps(files: List[Path], staged: bool) -> int:
    lockfiles = [f for f in files if f.name in LOCKFILES or re.match(r"requirements.*\.txt$", f.name)]
    if not lockfiles:
        print(f"{OK} no lockfiles to check")
        return 0
    deps: List[Dict] = []
    for f in lockfiles:
        text = staged_text(f) if staged else _read(f)
        if text:
            try:
                deps += [{**d, "file": f.as_posix()} for d in parse_lockfile(f.name, text)]
            except ValueError as e:
                print(f"  skipped {f.as_posix()}: {e}")
    if not deps:
        print(f"{OK} no pinned dependencies found")
        return 0
    try:
        ids = osv_lookup(deps)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"! dependency check skipped: couldn't reach OSV ({e}). Commit not blocked.")
        return 0
    bad = [(d, v) for d, v in zip(deps, ids) if v]
    if not bad:
        print(f"{OK} {len(deps)} dependencies checked, no known vulnerabilities")
        return 0
    details: Dict[str, Dict] = {}
    for _, vs in bad:
        for vid in vs:
            if vid not in details and len(details) < 60:
                try:
                    details[vid] = _get(f"{OSV_API}/vulns/{vid}")
                except (urllib.error.URLError, OSError, ValueError):
                    details[vid] = {}
    for d, vs in bad:
        fixes = sorted({x for vid in vs for x in fixed_in(details.get(vid, {}), d)}, key=_vkey)
        print(f"  {d['file']}  {d['name']} {d['version']} ({d['ecosystem']}): {len(vs)} advisor{'y' if len(vs) == 1 else 'ies'}"
              f"{' - upgrade to ' + fixes[-1] + ' or later' if fixes else ' - no fixed release yet'}")
        for vid in vs[:3]:
            summ = (details.get(vid) or {}).get("summary") or ""
            print(f"      https://osv.dev/vulnerability/{vid}  {summ[:90]}")
    print(f"\n{NO} {len(bad)} vulnerable dependenc{'ies' if len(bad) != 1 else 'y'}. Upgrade, or commit with --no-verify to accept the risk.")
    return 1


# ------------------------------------------------------------------ hook
HOOK = """#!/bin/sh
# Installed by cataphract-check: blocks commits that add secrets or known-vulnerable dependencies.
exec "{python}" "{script}" all
"""


def cmd_install_hook(force: bool) -> int:
    try:
        git_dir = subprocess.run(["git", "rev-parse", "--git-path", "hooks"], capture_output=True, check=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        print("Not a git repository.")
        return 2
    hook = Path(git_dir) / "pre-commit"
    if hook.exists() and not force:
        print(f"{hook} already exists. Add this line to it instead, or re-run with --force to replace it:\n"
              f'  "{sys.executable}" "{Path(__file__).resolve()}" all')
        return 2
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK.format(python=Path(sys.executable).as_posix(), script=Path(__file__).resolve().as_posix()), encoding="utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    print(f"{OK} pre-commit hook installed at {hook}")
    return 0


def tree_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for n in filenames:
            yield Path(dirpath, n).relative_to(root) if root == Path(".") else Path(dirpath, n)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="cataphract-check", description="Catch secrets and vulnerable dependencies before commit.")
    ap.add_argument("--version", action="version", version=f"cataphract-check {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("secrets", "deps"):
        p = sub.add_parser(c)
        p.add_argument("files", nargs="*", type=Path)
        p.add_argument("--all-files", action="store_true", help="scan the whole working tree instead of staged files")
    sub.add_parser("all")
    p = sub.add_parser("install-hook")
    p.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "install-hook":
        return cmd_install_hook(a.force)
    if a.cmd == "all":
        files = staged_files()
        return max(cmd_secrets(files, True), cmd_deps(files, True))
    staged = not a.files and not a.all_files
    files = a.files or (list(tree_files(Path("."))) if a.all_files else staged_files())
    return cmd_secrets(files, staged) if a.cmd == "secrets" else cmd_deps(files, staged)


if __name__ == "__main__":
    sys.exit(main())
