"""Secret detection in a repository's working tree and (optionally) its commit history.

Working tree: provider-specific key formats (signatures.SECRETS plus the formats below), private keys, committed
environment files, and credential-named assignments whose value has high entropy and is not a placeholder.

History: secrets that were committed and later deleted are still in every clone. The history pass reads added lines
from the most recent commits of the analysed branch (bounded by commit count, bytes and time) and reports secrets
that no longer appear in the working tree, with the commit that introduced them.

Values are never stored or returned: findings carry a masked preview and a SHA-256 prefix so the same secret can be
matched across scans without keeping it.
"""
from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .signatures import SECRETS, mask

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".next", "coverage", "site-packages", ".terraform"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
            ".jar", ".class", ".so", ".dll", ".exe", ".bin", ".lock", ".min.js", ".map", ".svg", ".webp"}
MAX_FILES, MAX_BYTES = 6000, 1_000_000
EXTRA = {
    "Anthropic API key": re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}\b"),
    "OpenAI API key": re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{40,}\b"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_\-]{20}\b"),
    "npm token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    "Azure storage key": re.compile(r"AccountKey=[A-Za-z0-9+/]{86}=="),
    "Database URL with password": re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@'\"]+:([^@\s/'\"]{4,})@[^\s'\"]+"),
    "Hugging Face token": re.compile(r"\bhf_[A-Za-z0-9]{34}\b"),
}
ALL_SIGS = {**SECRETS, **EXTRA}
SEVERITY = {"Private key": "critical", "AWS access key ID": "high", "Cataphract token": "high", "Stripe live secret key": "critical", "Database URL with password": "high",
            "Generic credential assignment": "medium"}
PLACEHOLDER = re.compile(r"^(?:x+|\*+|changeme|change_me|your[_-].*|example.*|sample.*|dummy.*|test.*|fake.*|placeholder.*|<.*>|\$\{.*\}|"
                         r"%\(.*\)s|0+|1234.*|abcd.*|password|secret|none|null|undefined|todo|redacted|xxxx.*)$", re.I)
ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|defaults)[\w-]+)?$", re.I)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _matches(text: str) -> List[Tuple[str, str, int]]:
    """(kind, value, offset)"""
    out = []
    for kind, rx in ALL_SIGS.items():
        for m in rx.finditer(text):
            value = m.group(1) if m.groups() and m.group(1) else m.group(0)
            if kind == "Generic credential assignment" and (PLACEHOLDER.match(value) or entropy(value) < 3.2):
                continue
            if kind == "Database URL with password" and PLACEHOLDER.match(value):
                continue
            out.append((kind, value, m.start()))
            if len(out) > 50:
                return out
    return out


def _finding(kind: str, value: str, file: str, line: int, code: str, source: str, commit: Optional[str] = None) -> Dict:
    test = bool(re.search(r"(?:^|/)(?:tests?|fixtures?|examples?|docs?)/", file, re.I))
    sev = SEVERITY.get(kind, "high")
    if test:
        sev = {"critical": "high", "high": "medium"}.get(sev, sev)
    where = f" (commit {commit[:10]}, no longer in the working tree)" if commit else ""
    return {"engine": "secrets", "rule": "secret-" + re.sub(r"[^a-z0-9]+", "-", kind.lower()).strip("-"),
            "check_id": "SECRET-HISTORY" if commit else "SECRET-" + re.sub(r"[^A-Z0-9]+", "-", kind.upper()).strip("-"),
            "title": f"{kind} committed to the repository{where}", "severity": sev, "status": "potential",
            "confidence": "tentative" if test else ("firm" if kind != "Generic credential assignment" else "tentative"),
            "cwe": "CWE-798", "owasp": "A04", "vclass": "secrets", "file": file, "line": line, "end_line": line,
            "code": code.replace(value, mask(value))[:300] if value else code[:300],
            "secret": {"kind": kind, "masked": mask(value), "sha256": fingerprint(value), "source": source, "commit": commit},
            "description": f"A {kind.lower()} appears in {file}:{line}{where}. Anyone with read access to the repository, its "
                           "history, a fork or a leaked build has it.",
            "impact": "The credential can be used directly against the service it belongs to.",
            "remediation": "Revoke and rotate the credential first (deleting the file does not remove it from history), then move it "
                           "to a secret manager or environment variable and add a pre-commit secret check"
                           + (", and purge it from history with git filter-repo if the repository is shared." if commit else "."),
            "secure_example": "API_KEY = os.environ['API_KEY']  # value injected at deploy time",
            "references": ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"],
            "test_code": test, "ai_pattern": False}


def scan_tree(root: Path) -> List[Dict]:
    root = Path(root)
    out: List[Dict] = []
    n = 0
    for p in sorted(root.rglob("*")):
        if n >= MAX_FILES:
            break
        rel = p.relative_to(root).as_posix()
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts) or not p.is_file():
            continue
        name = p.name.lower()
        if any(name.endswith(e) for e in SKIP_EXT) or name in ("package-lock.json", "yarn.lock", "poetry.lock", "pnpm-lock.yaml"):
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
        n += 1
        out += scan_text(text, rel)
    return _dedupe(out)


SUPPRESS = re.compile(r"cataphract:\s*(?:ignore|allow)|gitleaks:allow|nosec", re.I)


def scan_text(text: str, rel: str) -> List[Dict]:
    """Secrets in one file's text at repository path `rel` (the per-file part of scan_tree, also used on staged blobs
    and by the standalone pre-commit checker). A line containing `cataphract: ignore`, `cataphract:allow`,
    `gitleaks:allow` or `nosec` is skipped."""
    out: List[Dict] = []
    if ENV_FILE.search(rel):
        assigns = [ln for ln in text.splitlines() if re.match(r"\s*[A-Z][A-Z0-9_]*\s*=\s*\S{6,}", ln) and not PLACEHOLDER.match(ln.split("=", 1)[1].strip().strip("'\""))]
        if assigns:
            out.append({**_finding("Environment file", "", rel, 1, f"{len(assigns)} populated variable(s)", "tree"),
                        "check_id": "SECRET-ENV-FILE", "rule": "secret-env-file", "severity": "high",
                        "title": f"Environment file with {len(assigns)} populated value(s) committed",
                        "secret": {"kind": "Environment file", "masked": "", "sha256": "", "source": "tree", "commit": None}})
    lines = None
    for kind, value, pos in _matches(text):
        if lines is None:
            lines = text.splitlines()
        line = text.count("\n", 0, pos) + 1
        src = lines[line - 1] if line - 1 < len(lines) else ""
        if SUPPRESS.search(src):
            continue
        out.append(_finding(kind, value, rel, line, src.strip(), "tree"))
    return out


GitRunner = Callable[[List[str], Path, int], str]


def run_git(args: List[str], cwd: Path, timeout: int) -> str:
    """Default runner: git with repository-controlled command execution switched off (hooks, fsmonitor, external
    diffs, text conversion, pagers) and no system or global config. Servers pass their own runner."""
    import os
    import subprocess
    import tempfile
    empty = tempfile.mkdtemp(prefix="cataphract-nohooks-")
    cfg = ["-c", f"core.hooksPath={empty}", "-c", "core.fsmonitor=false", "-c", "diff.external=", "-c", "core.pager=cat",
           "-c", "core.sshCommand=", "-c", "credential.helper="]
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"})
    try:
        cp = subprocess.run([os.environ.get("CATAPHRACT_GIT_BIN") or "git", *cfg, *args], cwd=str(cwd), env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return cp.stdout or ""
    finally:
        os.rmdir(empty)


def scan_history(worktree: Path, current: List[Dict], max_commits: int = 200, max_bytes: int = 8_000_000,
                 git: Optional[GitRunner] = None) -> Tuple[List[Dict], Dict]:
    """Secrets added in recent commits that are no longer present in the working tree."""
    stats = {"commits": 0, "truncated": False}
    try:
        out = (git or run_git)(["log", "-p", f"-n{max_commits}", "--no-color", "--unified=0", "--format=@@COMMIT %H",
                                "--no-ext-diff", "--no-textconv", "HEAD"], Path(worktree), 120)
    except Exception as e:
        stats["error"] = type(e).__name__
        return [], stats
    data = (out or "")[:max_bytes]
    stats["truncated"] = len(out or "") > max_bytes
    present = {f["secret"]["sha256"] for f in current if f.get("secret")}
    out, commit, file, seen = [], None, "", set()
    for ln in data.splitlines():
        if ln.startswith("@@COMMIT "):
            commit = ln.split(" ", 1)[1].strip()
            stats["commits"] += 1
            continue
        if ln.startswith("+++ b/"):
            file = ln[6:]
            continue
        if not ln.startswith("+") or ln.startswith("+++") or not commit:
            continue
        for kind, value, _ in _matches(ln[1:]):
            fp = fingerprint(value)
            if fp in present or fp in seen:
                continue
            seen.add(fp)
            out.append(_finding(kind, value, file, 0, ln[1:].strip(), "history", commit))
    return out, stats


def _dedupe(fs: List[Dict]) -> List[Dict]:
    seen, out = set(), []
    for f in fs:
        k = (f["file"], f["line"], f["secret"]["sha256"] or f["check_id"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out
