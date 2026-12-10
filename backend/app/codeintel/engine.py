"""Codebase intelligence facade: inventory + Python index/taint + polyglot routes +
Semgrep + contextual retrieval (BM25 over function chunks, boosted structurally)."""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

from .. import config
from . import inventory, polyglot
from .depgraph import DepGraph
from .pyindex import PyIndex

RULES = Path(__file__).parent / "rules" / "cataphract.yml"
TOKEN_RX = re.compile(r"[A-Za-z][a-z]+|[A-Z]+(?![a-z])|\d+")


def tokens(s: str) -> List[str]:
    return [t.lower() for t in TOKEN_RX.findall(s) if len(t) > 1]


def semgrep_available() -> bool:
    return Path(config.SEMGREP_BIN).exists() or bool(_which(config.SEMGREP_BIN))


def _which(b):
    import shutil
    return shutil.which(b)


def run_semgrep(root: Path, paths: Optional[List[str]] = None, timeout: int = 240) -> Dict:
    if not semgrep_available():
        return {"available": False, "results": [], "errors": ["semgrep not installed"]}
    env = {k: v for k, v in os.environ.items() if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA")}
    env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONUTF8": "1"})
    targets = paths or ["."]
    cmd = [config.SEMGREP_BIN, "scan", "--config", str(RULES), "--json", "--metrics=off", "--disable-version-check",
           "--quiet", "--timeout", "20", "--max-target-bytes", "1500000", *targets]
    try:
        cp = subprocess.run(cmd, cwd=str(root), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        data = json.loads(cp.stdout or "{}")
    except (subprocess.TimeoutExpired, ValueError, OSError) as e:
        return {"available": True, "results": [], "errors": [f"semgrep failed: {type(e).__name__}"]}
    res = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        res.append({"rule": r["check_id"].split(".")[-2] + "." + r["check_id"].split(".")[-1] if "." in r["check_id"] else r["check_id"],
                    "vclass": meta.get("vclass", ""), "cwe": meta.get("cwe", ""), "file": r["path"].replace("\\", "/"),
                    "line": r["start"]["line"], "end_line": r["end"]["line"], "message": r.get("extra", {}).get("message", ""),
                    "code": (r.get("extra", {}).get("lines") or "").strip()[:300]})
    return {"available": True, "results": res, "errors": [e.get("message", "")[:200] for e in data.get("errors", [])][:5]}


class CodeIntel:
    """Built per worktree; cheap enough (seconds) to rebuild after patching."""

    def __init__(self, root: Path, with_semgrep: bool = True):
        self.root = Path(root)
        self.inv = inventory.build(self.root)
        self.texts: Dict[str, str] = self.inv.pop("_texts")
        self.py = PyIndex(self.texts)
        self.poly_routes = polyglot.routes(self.texts)
        from cataphract_engine import jsindex
        self.hits = self.py.trace_all() + jsindex.trace_all(self.texts)     # SI-S6: JS/TS routes too
        self.graph = DepGraph(self.texts, self.py.trees)
        self.semgrep = run_semgrep(self.root) if with_semgrep else {"available": False, "results": [], "errors": ["skipped"]}
        from . import iac
        try:
            self.iac = iac.scan(self.root)
        except Exception as e:  # IaC parsing never breaks code analysis
            self.iac = {"files": 0, "by_kind": {}, "findings": [], "counts": {}, "error": type(e).__name__}
        self._build_chunks()

    # ------------------------------------------------------------- retrieval
    def _build_chunks(self):
        self.chunks: List[Dict] = []
        for path, text in self.texts.items():
            if path.endswith(".py") and path in self.py.trees:
                funcs = [f for f in self.py.funcs if f.file == path]
                covered = set()
                for f in funcs:
                    self.chunks.append({"file": path, "start": f.line - len(f.decorators), "end": f.end_line, "name": f.qualname, "kind": "function"})
                    covered.update(range(f.line, f.end_line + 1))
                lines = text.splitlines()
                top = [i + 1 for i in range(len(lines)) if (i + 1) not in covered]
                if top:  # module-level code (imports, config, app setup)
                    for s in range(0, len(top), 60):
                        seg = top[s:s + 60]
                        self.chunks.append({"file": path, "start": seg[0], "end": seg[-1], "name": "<module>", "kind": "module"})
            else:
                self.chunks += polyglot.chunks(path, text)
        self.df = Counter()
        for c in self.chunks:
            c["tokens"] = Counter(tokens(self.snippet(c["file"], c["start"], c["end"]) + " " + c["file"] + " " + c["name"]))
            c["len"] = sum(c["tokens"].values()) or 1
            self.df.update(set(c["tokens"]))
        self.avglen = sum(c["len"] for c in self.chunks) / max(1, len(self.chunks))

    def snippet(self, file: str, start: int, end: int) -> str:
        lines = self.texts.get(file, "").splitlines()
        return "\n".join(lines[max(0, start - 1):end])

    def numbered(self, file: str, start: int, end: int) -> str:
        lines = self.texts.get(file, "").splitlines()
        start, end = max(1, start), min(len(lines), end)
        return "\n".join(f"{i:>5}  {lines[i - 1]}" for i in range(start, end + 1))

    def search(self, query: str, k: int = 8, boost_files: Optional[Dict[str, float]] = None) -> List[Dict]:
        q = tokens(query)
        N = max(1, len(self.chunks))
        scored = []
        for c in self.chunks:
            s = 0.0
            for t in q:
                tf = c["tokens"].get(t, 0)
                if not tf:
                    continue
                idf = math.log(1 + (N - self.df[t] + 0.5) / (self.df[t] + 0.5))
                s += idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * c["len"] / self.avglen))
            if boost_files and c["file"] in boost_files:
                s *= boost_files[c["file"]]
            if s > 0:
                scored.append((s, c))
        scored.sort(key=lambda x: -x[0])
        return [{"file": c["file"], "start": c["start"], "end": c["end"], "name": c["name"], "score": round(s, 3)} for s, c in scored[:k]]

    def grep(self, pattern: str, limit: int = 50) -> List[Dict]:
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))
        out = []
        for path, t in self.texts.items():
            for i, line in enumerate(t.splitlines(), 1):
                if rx.search(line):
                    out.append({"file": path, "line": i, "code": line.strip()[:200]})
                    if len(out) >= limit:
                        return out
        return out

    def routes(self) -> List[Dict]:
        return self.py.routes() + [{k: v for k, v in r.items() if k != "regex"} for r in self.poly_routes]

    def find_routes(self, url_path: str) -> List[Dict]:
        out = [{"file": f.file, "line": f.line, "handler": f.qualname, "path": f.route.path, "methods": f.route.methods,
                "params": list(f.source_params.values()), "framework": f.route.framework} for f in self.py.find_route(url_path)]
        out += [{k: v for k, v in r.items() if k != "regex"} for r in polyglot.find_route(self.poly_routes, url_path)]
        return out

    def summary(self) -> Dict:
        by_class = Counter(h.vclass for h in self.hits)
        return {**inventory.public(self.inv) | {"catalogs": self.inv["catalogs"]},
                "routes": self.routes()[:300],
                "python": {"functions": len(self.py.funcs), "parse_errors": self.py.errors[:20], "app_objects": self.py.app_objects},
                "taint": {"total": len(self.hits), "request_bound": sum(1 for h in self.hits if h.origin == "request"),
                          "by_class": dict(by_class),
                          "hits": [{"vclass": h.vclass, "file": h.file, "line": h.line, "sink": h.sink, "origin": h.origin,
                                    "function": h.function, "labels": h.labels} for h in self.hits[:200]]},
                "semgrep": {"available": self.semgrep["available"], "count": len(self.semgrep["results"]),
                            "results": self.semgrep["results"][:200], "errors": self.semgrep["errors"]},
                "iac": self.iac,
                "treesitter": polyglot.treesitter_available(), "chunks": len(self.chunks),
                "dependency_graph": self.graph.summary()}


def _server_git(args, cwd, timeout) -> str:
    """The engine's history pass runs git through the server's hardened runner (repos/gitops.py)."""
    from ..repos import gitops
    return gitops.run(args, cwd=cwd, timeout=timeout, check=False).stdout or ""


def analyze_tree(root: Path, options: Optional[Dict] = None, commit: Optional[str] = None, branch: Optional[str] = None) -> Dict:
    """Summarise a source tree and run the code security scan (code_findings.py) on it. The tree is a server-side
    worktree or an extracted CLI snapshot; nothing in it is executed. options: history (git-history secrets; needs a
    worktree), custom_rules, previous (last code findings for the baseline diff), model_extensions (the org's
    accepted sanitizers, applied for this analysis only)."""
    options = options or {}
    from cataphract_engine import model_ext
    with model_ext.use(options.get("model_extensions")):      # accepted sanitizers, for this analysis only
        return _analyze_tree(root, options, commit, branch)


def _analyze_tree(root: Path, options: Dict, commit: Optional[str], branch: Optional[str]) -> Dict:
    import time
    from cataphract_engine import model_ext
    t0 = time.time()
    ci = CodeIntel(root)
    s = ci.summary()
    s["branch"], s["commit"], s["analyzed_at"] = branch, commit, time.time()
    from . import code_findings
    try:
        cf = code_findings.build(ci, root, history=bool(options.get("history")), custom_rules=options.get("custom_rules"),
                                 previous=options.get("previous"), git=_server_git)
    except Exception as e:  # the code scan never breaks code intelligence
        cf = {"findings": [], "summary": code_findings.summarize([]), "diff": {}, "errors": [f"{type(e).__name__}: {e}"[:200]]}
    cf["analyzed_at"], cf["commit"], cf["branch"] = s["analyzed_at"], commit, branch
    if options.get("assess") and cf.get("findings"):
        # SI-S3: assessments need the tree, which exists only now. The caller pops them out before storing the analysis.
        try:
            from cataphract_engine.assessment import assess_findings
            cf["assessments"] = assess_findings(cf["findings"], ci.texts, ci.py, commit, complete=options.get("tree_complete", True))
        except Exception as e:  # assessment never breaks the analysis
            cf["assessments"] = []
            cf.setdefault("errors", []).append(f"assessment: {type(e).__name__}: {e}"[:200])
    cf["model_extensions"] = model_ext.active()     # provenance: the accepted sanitizers this analysis applied
    s["code_findings"] = cf
    s["duration_s"] = round(time.time() - t0, 1)
    return s


def analyze_branch(repo: Dict, options: Optional[Dict] = None) -> Dict:
    """Fetch the repository's selected branch into a throwaway worktree and analyse it (analyze_tree)."""
    import shutil
    from ..repos import gitops, providers
    auth = providers.git_auth(repo)
    clone = gitops.ensure_clone(repo, auth)
    wt = config.WORK_DIR / repo["org_id"] / f"analyze-{repo['id']}"
    gitops.remove_worktree(clone, wt)
    branch = repo.get("branch") or repo.get("default_branch") or "main"
    try:
        with gitops.clone_lock(clone):
            gitops.run(["worktree", "add", "--detach", str(wt), f"origin/{branch}"], cwd=clone)
        return analyze_tree(wt, options, commit=gitops.head_sha(wt), branch=branch)
    finally:
        gitops.remove_worktree(clone, wt)
        shutil.rmtree(wt, ignore_errors=True)
