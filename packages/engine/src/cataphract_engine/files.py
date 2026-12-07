"""Which files the engine reads, and how. Shared by the server's repository inventory and the local scan, so both
analyse exactly the same text for the same tree (a requirement of the fingerprint parity tests)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Iterator

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", "target", "vendor",
             ".next", ".nuxt", "coverage", ".tox", ".mypy_cache", ".pytest_cache", "bower_components", ".idea", ".vscode",
             "site-packages", ".gradle", "out", "bin", "obj"}
MAX_FILES = 20000
MAX_BYTES = 1_500_000

LANG_EXT = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".kt": "Kotlin", ".go": "Go", ".rb": "Ruby",
    ".php": "PHP", ".cs": "C#", ".rs": "Rust", ".scala": "Scala", ".swift": "Swift", ".c": "C", ".cpp": "C++",
    ".html": "HTML", ".vue": "Vue", ".svelte": "Svelte", ".sql": "SQL", ".sh": "Shell",
}
CODE_LANGS = {"Python", "JavaScript", "TypeScript", "Java", "Kotlin", "Go", "Ruby", "PHP", "C#", "Rust", "Scala", "Vue", "Svelte"}


def iter_files(root: Path) -> Iterator[Path]:
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d in (".github",)]
        for f in filenames:
            p = Path(dirpath) / f
            try:
                if p.is_symlink() or p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p
            n += 1
            if n >= MAX_FILES:
                return


def read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def code_texts(root: Path) -> Dict[str, str]:
    """Source files the rule engine reads: {repository path: text}, for every language in CODE_LANGS."""
    out: Dict[str, str] = {}
    root = Path(root)
    for p in iter_files(root):
        if LANG_EXT.get(p.suffix.lower()) in CODE_LANGS:
            out[rel(root, p)] = read(p)
    return out
