"""Dependency scanning (SCA) for connected repositories.

Reads lockfiles and manifests from a throwaway worktree of the repository's selected branch,
matches exact versions against OSV.dev, and reports each vulnerable package with the real
file and line that declares it (locations are read from the file, never inferred), the
advisories, the CVEs, the first fixed version, KEV/EPSS threat context and a
reachability hint for direct dependencies (is the package imported anywhere?).

Supported: requirements*.txt, poetry.lock, Pipfile.lock (PyPI); package-lock.json,
yarn.lock (npm); go.mod (Go); Cargo.lock (crates.io); Gemfile.lock (RubyGems);
composer.lock (Packagist).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .. import store
from ..risk import cvss3_score, severity_from_score

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox", "site-packages", "target"}
MAX_FILES = 300
MAX_FILE_BYTES = 25_000_000
MAX_PACKAGES = 5000
SEV_LABEL = {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
PY_ALIASES = {"pyyaml": ["yaml"], "beautifulsoup4": ["bs4"], "pillow": ["PIL"], "python-dateutil": ["dateutil"],
              "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "pyjwt": ["jwt"], "python-jose": ["jose"],
              "protobuf": ["google.protobuf"], "attrs": ["attr", "attrs"], "setuptools": ["setuptools", "pkg_resources"],
              "psycopg2-binary": ["psycopg2"], "python-multipart": ["multipart", "python_multipart"], "pycryptodome": ["Crypto"],
              "pyopenssl": ["OpenSSL"], "msgpack-python": ["msgpack"], "djangorestframework": ["rest_framework"]}


def _norm_py(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


class Dep(dict):
    """{ecosystem, name, version, file, line, direct}"""


# ------------------------------------------------------------------ parsers
def _line_of(text: str, needle: str, start: int = 0) -> int:
    i = text.find(needle, start)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


def parse_requirements(text: str, rel: str) -> Tuple[List[Dep], List[Dict]]:
    deps, unpinned = [], []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split(" #")[0].strip()
        # URL and VCS requirements can't be matched to a version; packages *named* http... (httpx, httpcore) are fine
        if not line or line.startswith(("#", "-", "git+", "http://", "https://", "file:")):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)", line)
        if m:
            deps.append(Dep(ecosystem="PyPI", name=_norm_py(m.group(1)), version=m.group(3), file=rel, line=no, direct=True))
        else:
            n = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
            if n:
                unpinned.append({"name": _norm_py(n.group(1)), "file": rel, "line": no, "spec": line[:120]})
    return deps, unpinned


def _toml_packages(text: str, rel: str, eco: str) -> List[Dep]:
    deps = []
    for m in re.finditer(r'^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text, re.M):
        name = _norm_py(m.group(1)) if eco == "PyPI" else m.group(1)
        deps.append(Dep(ecosystem=eco, name=name, version=m.group(2), file=rel, line=text.count("\n", 0, m.start()) + 2, direct=False))
    return deps


def parse_pipfile_lock(text: str, rel: str) -> List[Dep]:
    data = json.loads(text)
    deps = []
    for sect in ("default", "develop"):
        for name, meta in (data.get(sect) or {}).items():
            v = str((meta or {}).get("version", ""))
            if v.startswith("=="):
                deps.append(Dep(ecosystem="PyPI", name=_norm_py(name), version=v[2:], file=rel, line=_line_of(text, f'"{name}"'), direct=False))
    return deps


def parse_package_lock(text: str, rel: str) -> List[Dep]:
    data = json.loads(text)
    deps: List[Dep] = []
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for path, meta in pkgs.items():
            if not path or not isinstance(meta, dict) or not meta.get("version") or meta.get("link"):
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            deps.append(Dep(ecosystem="npm", name=name, version=meta["version"], file=rel, line=_line_of(text, f'"{path}"'), direct=False,
                            license=meta.get("license") if isinstance(meta.get("license"), str) else None))
        return deps

    def walk(d: Dict):
        for name, meta in (d or {}).items():
            if isinstance(meta, dict) and meta.get("version") and not str(meta["version"]).startswith(("file:", "git", "http")):
                deps.append(Dep(ecosystem="npm", name=name, version=meta["version"], file=rel, line=_line_of(text, f'"{name}"'), direct=False))
                walk(meta.get("dependencies"))
    walk(data.get("dependencies"))
    return deps


def parse_yarn_lock(text: str, rel: str) -> List[Dep]:
    deps = []
    for m in re.finditer(r'^"?((?:@[^@/\s"]+/)?[^@\s",]+)@[^\n]*:\s*\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?\s+"?([^"\s]+)"?', text, re.M):
        deps.append(Dep(ecosystem="npm", name=m.group(1), version=m.group(2), file=rel, line=text.count("\n", 0, m.start()) + 1, direct=False))
    return deps


def parse_go_mod(text: str, rel: str) -> List[Dep]:
    deps, block = [], False
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//")[0].strip()
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+(v\d\S*)$", line) if (block or line.startswith("require ")) else None
        if m:
            deps.append(Dep(ecosystem="Go", name=m.group(1), version=m.group(2).lstrip("v").split("+")[0], file=rel, line=no,
                            direct="// indirect" not in raw))
    return deps


def parse_pom(text: str, rel: str) -> List[Dep]:
    """Maven pom.xml: declared dependencies with ${property} versions resolved from <properties> (and the project
    version). Dependencies whose version comes from a parent POM or BOM are not resolvable offline and are skipped."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(re.sub(r"\sxmlns(:\w+)?=\"[^\"]+\"", "", text, count=5))
    except ET.ParseError as e:
        raise ValueError(f"pom.xml parse error: {e}")
    props = {}
    pe = root.find("properties")
    if pe is not None:
        for c in pe:
            props[c.tag] = (c.text or "").strip()
    pv = root.findtext("version") or root.findtext("parent/version") or ""
    props.setdefault("project.version", pv.strip())

    def res(v: str) -> str:
        for _ in range(3):
            v = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
        return v
    deps = []
    for d in root.iter("dependency"):
        g, a, v = (d.findtext("groupId") or "").strip(), (d.findtext("artifactId") or "").strip(), res((d.findtext("version") or "").strip())
        scope = (d.findtext("scope") or "").strip()
        if not g or not a or not v or "${" in v or v.startswith(("[", "(")) or scope in ("test", "provided", "import"):
            continue
        deps.append(Dep(ecosystem="Maven", name=f"{g}:{a}", version=v, file=rel, line=_line_of(text, f"<artifactId>{a}</artifactId>"),
                        direct=True))
    return deps


def parse_gradle_lockfile(text: str, rel: str) -> List[Dep]:
    deps = []
    for no, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^([\w.\-]+):([\w.\-]+):([\w.\-]+)=(.*)$", line.strip())
        if m and "test" not in m.group(4).lower().split(",")[0]:
            deps.append(Dep(ecosystem="Maven", name=f"{m.group(1)}:{m.group(2)}", version=m.group(3), file=rel, line=no, direct=False))
    return deps


def parse_nuget_lock(text: str, rel: str) -> List[Dep]:
    """NuGet packages.lock.json: resolved versions for every target framework, direct and transitive."""
    doc = json.loads(text)
    deps, seen = [], set()
    for fw in (doc.get("dependencies") or {}).values():
        for name, info in (fw or {}).items():
            v = (info or {}).get("resolved")
            if not v or (name, v) in seen or (info or {}).get("type") == "Project":
                continue
            seen.add((name, v))
            deps.append(Dep(ecosystem="NuGet", name=name, version=v, file=rel, line=_line_of(text, f'"{name}"'),
                            direct=(info or {}).get("type") == "Direct"))
    return deps


def parse_csproj(text: str, rel: str) -> List[Dep]:
    deps = []
    for m in re.finditer(r"<PackageReference\s+Include=\"([^\"]+)\"\s+Version=\"([^\"\[\(\*]+)\"", text):
        deps.append(Dep(ecosystem="NuGet", name=m.group(1), version=m.group(2).strip(), file=rel, line=_line_of(text, m.group(0)), direct=True))
    return deps


def parse_gemfile_lock(text: str, rel: str) -> List[Dep]:
    deps, in_specs = [], False
    for no, raw in enumerate(text.splitlines(), 1):
        if raw.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and raw and not raw.startswith(" "):
            in_specs = False
        m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([0-9][^)\s-]*)(?:-[^)]*)?\)$", raw) if in_specs else None
        if m:
            deps.append(Dep(ecosystem="RubyGems", name=m.group(1), version=m.group(2), file=rel, line=no, direct=False))
    return deps


def parse_composer_lock(text: str, rel: str) -> List[Dep]:
    data = json.loads(text)
    deps = []
    for sect in ("packages", "packages-dev"):
        for p in data.get(sect) or []:
            if p.get("name") and p.get("version"):
                lic = p.get("license")
                deps.append(Dep(ecosystem="Packagist", name=p["name"], version=str(p["version"]).lstrip("v"), file=rel,
                                line=_line_of(text, f'"name": "{p["name"]}"'), direct=False,
                                license=" OR ".join(lic) if isinstance(lic, list) and lic else (lic if isinstance(lic, str) else None)))
    return deps


def _direct_npm(root: Path, lock_rel: str) -> Optional[set]:
    pj = root / Path(lock_rel).parent / "package.json"
    try:
        data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return set((data.get("dependencies") or {}).keys()) | set((data.get("devDependencies") or {}).keys())


def _direct_poetry(root: Path, lock_rel: str) -> Optional[set]:
    pp = root / Path(lock_rel).parent / "pyproject.toml"
    try:
        text = pp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    names = set()
    for sect in re.finditer(r"^\[tool\.poetry\.(?:group\.\w+\.)?(?:dev-)?dependencies\]\s*\n(.*?)(?=^\[|\Z)", text, re.M | re.S):
        names |= {_norm_py(m.group(1)) for m in re.finditer(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=", sect.group(1), re.M)}
    return names - {"python"}


def collect(root: Path) -> Dict:
    deps: List[Dep] = []
    unpinned: List[Dict] = []
    files: List[str] = []
    errors: List[str] = []
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            kind = ("requirements" if re.fullmatch(r"requirements[\w.-]*\.txt", low) else
                    {"poetry.lock": "poetry", "pipfile.lock": "pipfile", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm",
                     "yarn.lock": "yarn", "go.mod": "go", "cargo.lock": "cargo", "gemfile.lock": "gem", "composer.lock": "composer",
                     "pom.xml": "maven", "gradle.lockfile": "gradle", "packages.lock.json": "nuget"}.get(low)
                    or ("csproj" if low.endswith(".csproj") else None))
            if not kind:
                continue
            count += 1
            if count > MAX_FILES:
                break
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            try:
                if p.is_symlink() or p.stat().st_size > MAX_FILE_BYTES:
                    errors.append(f"{rel}: skipped (symlink or too large)")
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
                if kind == "requirements":
                    d, u = parse_requirements(text, rel)
                    unpinned += u
                elif kind == "poetry":
                    d = _toml_packages(text, rel, "PyPI")
                    direct = _direct_poetry(root, rel)
                    for x in d:
                        x["direct"] = direct is not None and x["name"] in direct
                elif kind == "pipfile":
                    d = parse_pipfile_lock(text, rel)
                elif kind == "npm":
                    d = parse_package_lock(text, rel)
                    direct = _direct_npm(root, rel)
                    for x in d:
                        x["direct"] = direct is not None and x["name"] in direct
                elif kind == "yarn":
                    d = parse_yarn_lock(text, rel)
                    direct = _direct_npm(root, rel)
                    for x in d:
                        x["direct"] = direct is not None and x["name"] in direct
                elif kind == "go":
                    d = parse_go_mod(text, rel)
                elif kind == "cargo":
                    d = _toml_packages(text, rel, "crates.io")
                elif kind == "gem":
                    d = parse_gemfile_lock(text, rel)
                elif kind == "maven":
                    d = parse_pom(text, rel)
                elif kind == "gradle":
                    d = parse_gradle_lockfile(text, rel)
                elif kind == "nuget":
                    d = parse_nuget_lock(text, rel)
                elif kind == "csproj":
                    if (p.parent / "packages.lock.json").exists():
                        continue  # the lock file next to it has the resolved (and transitive) versions
                    d = parse_csproj(text, rel)
                else:
                    d = parse_composer_lock(text, rel)
                deps += d
                files.append(rel)
            except (OSError, ValueError) as e:
                errors.append(f"{rel}: {type(e).__name__}")
    # de-duplicate (ecosystem, name, version, file); keep the first location
    seen, uniq = set(), []
    for d in deps:
        k = (d["ecosystem"], d["name"], d["version"], d["file"])
        if k not in seen:
            seen.add(k)
            uniq.append(d)
    return {"deps": uniq[:MAX_PACKAGES], "unpinned": unpinned[:200], "files": files, "errors": errors[:50],
            "truncated": len(uniq) > MAX_PACKAGES}


# ------------------------------------------------------------------ reachability (heuristic, direct deps only)
def _code_index(root: Path) -> Dict[str, str]:
    """Concatenated source text per language (bounded) for import searches."""
    buf = {"py": [], "js": []}
    size = {"py": 0, "js": 0}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            lang = "py" if fn.endswith(".py") else "js" if fn.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte")) else None
            if not lang or size[lang] > 40_000_000:
                continue
            try:
                t = (Path(dirpath) / fn).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            size[lang] += len(t)
            buf[lang].append(t)
    return {k: "\n".join(v) for k, v in buf.items()}


def reachable(dep: Dict, code: Dict[str, str]) -> Optional[bool]:
    if not dep.get("direct"):
        return None
    if dep["ecosystem"] == "PyPI":
        if not code["py"]:
            return None
        mods = PY_ALIASES.get(dep["name"], [dep["name"].replace("-", "_")])
        return any(re.search(rf"^\s*(?:import|from)\s+{re.escape(m)}\b", code["py"], re.M | re.I) for m in mods)
    if dep["ecosystem"] == "npm":
        if not code["js"]:
            return None
        n = re.escape(dep["name"])
        return re.search(rf"""(?:require\(\s*|import\(\s*|from\s+|import\s+)['"`]{n}(?:/[^'"`]*)?['"`]""", code["js"]) is not None
    return None


# ------------------------------------------------------------------ advisories -> findings
def _vkey(v: str):
    parts = re.split(r"[.\-+]", v)
    return [(0, int(p)) if p.isdigit() else (1, p) for p in parts]


def _fixed_versions(adv: Dict, dep: Dict) -> List[str]:
    out = []
    for a in adv.get("affected") or []:
        pkg = a.get("package") or {}
        nm = _norm_py(pkg.get("name", "")) if dep["ecosystem"] == "PyPI" else pkg.get("name")
        if nm != dep["name"] or pkg.get("ecosystem") != dep["ecosystem"]:
            continue
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT":  # commit hashes in the upstream repository, not releases you can upgrade to
                continue
            for ev in r.get("events") or []:
                if ev.get("fixed"):
                    out.append(ev["fixed"].lstrip("v"))
    return sorted(set(out), key=_vkey)


def _best_fix(fixes: List[str], current: str) -> Optional[str]:
    try:
        later = [f for f in fixes if _vkey(f) > _vkey(current)]
    except TypeError:
        later = fixes
    return later[0] if later else (fixes[-1] if fixes else None)


def advisory_score(adv: Dict) -> Tuple[float, str]:
    best, vec = None, ""
    for s in adv.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            sc = cvss3_score(s.get("score", ""))
            if sc is not None and (best is None or sc > best):
                best, vec = sc, s["score"]
    if best is None:
        label = str((adv.get("database_specific") or {}).get("severity", "")).upper()
        best = SEV_LABEL.get(label, 5.0)
    return best, vec


def missing_advisories(adv_ids: List[List[str]], details: Dict[str, Dict]) -> List[Dict]:
    n = len({v for ids in adv_ids for v in ids if v not in details})
    return [{"part": "Advisory details", "reason": f"{n} could not be loaded from OSV; severities of the findings that use them "
                                                   "may be too low"}] if n else []


def build_findings(deps: List[Dict], adv_ids: List[List[str]], details: Dict[str, Dict], code: Dict[str, str]) -> List[Dict]:
    findings = []
    for dep, ids in zip(deps, adv_ids):
        if not ids:
            continue
        advs, best, best_vec, cves, fixes, unfixed, unloaded = [], 0.0, "", [], [], 0, 0
        for vid in ids[:40]:
            d = details.get(vid) or {"id": vid}
            sc, vec = advisory_score(d)
            aliases = [a for a in d.get("aliases") or [] if str(a).startswith("CVE-")]
            if vid.startswith("CVE-"):
                aliases.append(vid)
            cves += aliases
            fx = _fixed_versions(d, dep)
            own = _best_fix(fx, dep["version"])  # the first release that fixes *this* advisory
            if own:
                fixes.append(own)
            else:
                unfixed += 1
            if vid not in details:
                unloaded += 1
            advs.append({"id": vid, "cves": sorted(set(aliases)), "summary": (d.get("summary") or d.get("details") or "")[:300],
                         "cvss": sc, "fixed": fx[:5], "url": f"https://osv.dev/vulnerability/{vid}"})
            if sc > best:
                best, best_vec = sc, vec
        # The upgrade target must clear every advisory: the highest of the per-advisory minimum fixes.
        try:
            fix = max(fixes, key=_vkey) if fixes else None
        except TypeError:
            fix = sorted(fixes)[-1] if fixes else None
        reach = reachable(dep, code)
        cves = sorted(set(cves))
        sev = severity_from_score(best)
        loc = f"{dep['file']}:{dep['line']}" if dep.get("line") else dep["file"]
        findings.append({
            "id": "dep" + hashlib.sha1(f"{dep['ecosystem']}|{dep['name']}|{dep['version']}|{dep['file']}".encode()).hexdigest()[:12],
            "check_id": "SCA-VULN-DEP", "owasp": "A03", "status": "confirmed", "confidence": "firm", "severity": sev,
            "title": f"Vulnerable dependency: {dep['name']} {dep['version']} ({len(advs)} advisor{'y' if len(advs) == 1 else 'ies'})",
            "description": f"{dep['name']} {dep['version']} ({dep['ecosystem']}, {'direct' if dep.get('direct') else 'transitive'} dependency) "
                           f"declared at {loc} matches {len(advs)} OSV advisories."
                           + (f" Details of {unloaded} of them could not be loaded, so the severity shown may be too low." if unloaded else ""),
            "remediation": (f"Upgrade {dep['name']} to {fix} or later" if fix else f"No fixed release is published for {dep['name']}; "
                            "consider replacing the package or mitigating the vulnerable code path") + "."
                           + (f" {unfixed} of the advisories have no published fix yet." if fix and unfixed else ""),
            "url": dep["file"], "parameter": f"{dep['name']}@{dep['version']}", "cwe": "CWE-1395",
            "cvss_vector": best_vec, "cvss_score": best, "references": [a["url"] for a in advs[:5]],
            "evidence": {"file": dep["file"], "line": dep.get("line"), "ecosystem": dep["ecosystem"], "direct": bool(dep.get("direct")),
                         "fixed_version": fix, "advisories": advs, "cves": cves},
            "fingerprint": f"sca|{dep['ecosystem']}|{dep['name']}|{dep['file']}",
            "intel": {"reachable": reach} if reach is not None else {},
        })
    return findings


# ------------------------------------------------------------------ job
SCHEMA = """
CREATE TABLE IF NOT EXISTS dep_scans (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, repo_id TEXT NOT NULL, status TEXT NOT NULL, branch TEXT, commit_sha TEXT,
  created {FLOAT} NOT NULL, finished {FLOAT}, error TEXT, summary TEXT, doc TEXT);
CREATE INDEX IF NOT EXISTS ix_dep_scans_repo ON dep_scans (org_id, repo_id, created)
"""


def _checkout(repo: Dict) -> Tuple[Path, Path, str]:
    from .. import config
    from ..repos import gitops, providers
    auth = providers.git_auth(repo)
    clone = gitops.ensure_clone(repo, auth)
    wt = config.WORK_DIR / repo["org_id"] / f"deps-{repo['id']}-{int(time.time() * 1000)}"
    branch = repo.get("branch") or repo.get("default_branch") or "main"
    with gitops.clone_lock(clone):
        gitops.run(["worktree", "add", "--detach", str(wt), f"origin/{branch}"], cwd=clone)
    return clone, wt, branch


def _cleanup(clone: Path, wt: Path):
    import shutil
    from ..repos import gitops
    try:
        gitops.remove_worktree(clone, wt)
    finally:
        shutil.rmtree(wt, ignore_errors=True)


async def run(org_id: str, scan_id: str) -> None:
    import asyncio

    from ..repos import gitops, providers
    from . import enrich_findings, feeds
    row = store.q("SELECT * FROM dep_scans WHERE id=? AND org_id=?", (scan_id, org_id), one=True)
    if not row:
        return
    repo = providers.load_repo(org_id, row["repo_id"])
    if not repo:
        store.x("UPDATE dep_scans SET status='failed', error=?, finished=? WHERE id=?", ("repository was disconnected", time.time(), scan_id))
        return
    store.x("UPDATE dep_scans SET status='running' WHERE id=?", (scan_id,))
    clone = wt = None
    try:
        clone, wt, branch = await asyncio.to_thread(_checkout, repo)
        sha = gitops.head_sha(wt)
        inv = await asyncio.to_thread(collect, wt)
        code = await asyncio.to_thread(_code_index, wt)
        deps = inv["deps"]
        ids = await feeds.osv_query(deps) if deps else []
        details = await feeds.osv_details([i for lst in ids for i in lst])
        findings = build_findings(deps, ids, details, code)
        from . import licenses
        from .. import entitlements
        lic = (licenses.assess(deps, await licenses.resolve(deps)) if entitlements.has(org_id, "web.license_risk")
               else {"packages": [], "issues": [], "counts": {}, "needs_review": 0, "not_in_plan": True})
        await enrich_findings(findings)
        findings.sort(key=lambda f: -(f["intel"].get("score") or 0))
        feeds.record_exposures(org_id, "repository", repo["id"],
                               [{"cve": c, "title": f["title"], "ref": scan_id, "severity": f["severity"]} for f in findings for c in f["intel"]["cves"]])
        from ..risk import summarize
        summary = summarize(findings)
        summary.update(packages=len(deps), manifests=len(inv["files"]), vulnerable_packages=len(findings),
                       unpinned=len(inv["unpinned"]), ecosystems=sorted({d["ecosystem"] for d in deps}),
                       license_review=lic["needs_review"], license_counts=lic["counts"])
        doc = {"findings": findings, "manifests": inv["files"], "unpinned": inv["unpinned"], "errors": inv["errors"],
               "truncated": inv["truncated"], "licenses": lic}
        doc["incomplete"] = summary["incomplete"] = missing_advisories(ids, details) + (
            [{"part": "Manifests", "reason": f"{len(inv['errors'])} could not be read: {'; '.join(inv['errors'][:3])}"}] if inv["errors"] else []) + (
            [{"part": "Packages", "reason": "The project has more packages than one scan covers"}] if inv["truncated"] else [])
        covered = not (inv["errors"] or inv["truncated"])   # a package from an unread manifest must not be closed as fixed
        store.x("UPDATE dep_scans SET status='completed', branch=?, commit_sha=?, finished=?, summary=?, doc=? WHERE id=?",
                (branch, sha, time.time(), json.dumps(summary), json.dumps(doc), scan_id))
        try:
            from .. import findings_index
            findings_index.ingest_deps(org_id, repo["id"], findings, scan_id, "dep_scan", complete=covered)
        except Exception:  # the index is derived data; a finished scan stays finished
            import logging
            logging.getLogger("cataphract.findings").exception("indexing dependency scan %s failed", scan_id)
    except Exception as e:
        msg = str(e) if isinstance(e, (providers.ProviderError, gitops.GitError)) else f"{type(e).__name__}: {e}"
        store.x("UPDATE dep_scans SET status='failed', error=?, finished=? WHERE id=?", (msg[:500], time.time(), scan_id))
    finally:
        if clone and wt:
            await asyncio.to_thread(_cleanup, clone, wt)
