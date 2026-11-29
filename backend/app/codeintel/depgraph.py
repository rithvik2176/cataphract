"""Internal dependency graph: which source files import which, resolved to files in the repository.

Python: absolute and relative imports (ast, respecting `level`), resolved against every module
path the repository defines, including `src/` layouts. JS/TS: relative `import`/`require`/dynamic
`import()` specifiers resolved with the usual extensions and index files. Third-party imports are
not edges here (they are listed as dependencies by the inventory).

Used for: retrieval context (what a vulnerable file uses and who calls it), and the Regression
Analyst's blast radius (every file that transitively depends on a changed file, and the tests
among them).
"""
from __future__ import annotations

import ast
import posixpath
import re
from collections import defaultdict
from typing import Dict, Iterable, List, Set

JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte")
JS_IMPORT = re.compile(r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|export\s+[\w*{}\s,]+\s+from\s+|require\(\s*|import\(\s*)['"](\.{1,2}/[^'"]+)['"]""")
TEST_RX = re.compile(r"(?:^|/)(?:tests?|__tests__|spec)/|(?:^|/)test_[^/]+\.py$|_test\.py$|\.(?:test|spec)\.[jt]sx?$")


def _py_modules(files: Iterable[str]) -> Dict[str, str]:
    """module name -> file, for every Python file (also without a leading src/ or lib/)."""
    out: Dict[str, str] = {}
    for f in files:
        if not f.endswith(".py"):
            continue
        parts = f[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            continue
        names = [".".join(parts)]
        if parts[0] in ("src", "lib", "app") and len(parts) > 1:
            names.append(".".join(parts[1:]))
        for n in names:
            out.setdefault(n, f)
    return out


def _resolve_py(name: str, mods: Dict[str, str]) -> str:
    """Longest module prefix of `name` that the repository defines."""
    parts = name.split(".")
    for i in range(len(parts), 0, -1):
        f = mods.get(".".join(parts[:i]))
        if f:
            return f
    return ""


def _py_edges(path: str, tree: ast.AST, mods: Dict[str, str]) -> Set[str]:
    pkg = path[:-3].split("/")
    if pkg[-1] == "__init__":
        pkg = pkg[:-1]
    else:
        pkg = pkg[:-1]
    out = set()
    for node in ast.walk(tree):
        names: List[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = pkg[: len(pkg) - (node.level - 1)] if node.level > 1 else pkg
                prefix = ".".join(base + ([node.module] if node.module else []))
            else:
                prefix = node.module or ""
            names = [f"{prefix}.{a.name}" if prefix else a.name for a in node.names] + ([prefix] if prefix else [])
        for n in names:
            f = _resolve_py(n, mods) or (_resolve_py(n.split(".", 1)[1], mods) if n.startswith(("src.", "lib.")) else "")
            if f and f != path:
                out.add(f)
    return out


def _js_edges(path: str, text: str, files: Set[str]) -> Set[str]:
    out = set()
    base = posixpath.dirname(path)
    for spec in JS_IMPORT.findall(text):
        target = posixpath.normpath(posixpath.join(base, spec.split("?")[0]))
        cands = [target] + [target + e for e in JS_EXT] + [f"{target}/index{e}" for e in JS_EXT]
        hit = next((c for c in cands if c in files), None)
        if hit and hit != path:
            out.add(hit)
    return out


class DepGraph:
    def __init__(self, texts: Dict[str, str], py_trees: Dict[str, ast.AST]):
        files = set(texts)
        mods = _py_modules(files)
        self.deps: Dict[str, Set[str]] = defaultdict(set)
        for path, tree in py_trees.items():
            self.deps[path] |= _py_edges(path, tree, mods)
        for path, text in texts.items():
            if path.endswith(JS_EXT):
                self.deps[path] |= _js_edges(path, text, files)
        self.rdeps: Dict[str, Set[str]] = defaultdict(set)
        for a, bs in self.deps.items():
            for b in bs:
                self.rdeps[b].add(a)

    def dependents(self, files: Iterable[str], depth: int = 6) -> Dict[str, int]:
        """Files that (transitively) import any of `files`, with their distance."""
        seen: Dict[str, int] = {}
        frontier = list(files)
        for d in range(1, depth + 1):
            nxt = []
            for f in frontier:
                for g in self.rdeps.get(f, ()):
                    if g not in seen and g not in files:
                        seen[g] = d
                        nxt.append(g)
            frontier = nxt
            if not frontier:
                break
        return seen

    def neighbours(self, f: str) -> Dict[str, List[str]]:
        return {"imports": sorted(self.deps.get(f, ())), "imported_by": sorted(self.rdeps.get(f, ()))}

    def cycles(self, limit: int = 10) -> List[List[str]]:
        """Strongly connected components with more than one file (Tarjan, iterative)."""
        index, low, on, stack, out, counter = {}, {}, set(), [], [], [0]
        nodes = set(self.deps) | set(self.rdeps)
        for start in sorted(nodes):
            if start in index:
                continue
            work = [(start, iter(sorted(self.deps.get(start, ()))))]
            index[start] = low[start] = counter[0]
            counter[0] += 1
            stack.append(start)
            on.add(start)
            while work:
                v, it = work[-1]
                for w in it:
                    if w not in index:
                        index[w] = low[w] = counter[0]
                        counter[0] += 1
                        stack.append(w)
                        on.add(w)
                        work.append((w, iter(sorted(self.deps.get(w, ())))))
                        break
                    if w in on:
                        low[v] = min(low[v], index[w])
                else:
                    work.pop()
                    if work:
                        low[work[-1][0]] = min(low[work[-1][0]], low[v])
                    if low[v] == index[v]:
                        comp = []
                        while True:
                            w = stack.pop()
                            on.discard(w)
                            comp.append(w)
                            if w == v:
                                break
                        if len(comp) > 1:
                            out.append(sorted(comp))
        return sorted(out, key=len, reverse=True)[:limit]

    def summary(self) -> Dict:
        edges = sum(len(v) for v in self.deps.values())
        nodes = set(self.deps) | set(self.rdeps)
        fan_in = sorted(((f, len(v)) for f, v in self.rdeps.items()), key=lambda x: -x[1])[:12]
        return {"files": len(nodes), "edges": edges, "most_depended_on": [{"file": f, "dependents": n} for f, n in fan_in],
                "cycles": self.cycles()}


def is_test(path: str) -> bool:
    return bool(TEST_RX.search(path))
