"""Licence risk for dependencies.

Every package found by the dependency scan gets its declared licence(s) and a risk category. Sources, in order:
the lockfile itself (package-lock.json and composer.lock record licences), then deps.dev (Google's open-source
package API: npm, PyPI, Go, Cargo, Maven, NuGet), cached in the database. RubyGems and Packagist packages without a
lockfile licence are reported as unknown.

Categories (from SPDX identifiers; an expression with OR takes the least restrictive choice, AND the most):
  permissive        MIT, Apache-2.0, BSD, ISC, ...           no obligations beyond attribution
  public_domain     Unlicense, CC0, 0BSD, WTFPL
  weak_copyleft     LGPL, MPL, EPL, CDDL                      changes to the library itself must be shared
  strong_copyleft   GPL                                       distributing your software may require releasing it under GPL
  network_copyleft  AGPL, SSPL, OSL                           running it as a network service may require releasing your source
  non_commercial    CC-BY-NC*, PolyForm-Noncommercial, ...    commercial use not allowed
  unknown           no licence found                          no rights granted by default

The feed URL is operator-configured (CATAPHRACT_DEPSDEV_API), never user input; CATAPHRACT_LICENSES=0 disables
lookups (lockfile licences are still used). A lookup failure never fails the dependency scan.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Dict, List, Optional
from urllib.parse import quote

from .. import config, retry, store

CATEGORY_ORDER = ["public_domain", "permissive", "unknown", "weak_copyleft", "strong_copyleft", "non_commercial", "network_copyleft"]
_RESTRICTIVENESS = {c: i for i, c in enumerate(CATEGORY_ORDER)}
_PATTERNS = [
    ("network_copyleft", re.compile(r"^(AGPL|SSPL|OSL|RPL|EUPL)", re.I)),
    ("non_commercial", re.compile(r"(-NC|NonCommercial|PolyForm-Noncommercial|Commons-Clause|BUSL|Elastic-2\.0)", re.I)),
    ("strong_copyleft", re.compile(r"^(GPL|CC-BY-SA|CPAL)", re.I)),
    ("weak_copyleft", re.compile(r"^(LGPL|MPL|EPL|CDDL|CPL|MS-RL|Artistic)", re.I)),
    ("public_domain", re.compile(r"^(Unlicense|CC0|0BSD|WTFPL|PDDL|Public[- ]Domain)", re.I)),
    ("permissive", re.compile(r"^(MIT|Apache|BSD|ISC|Zlib|Python|PSF|BSL-1\.0|X11|Unicode|PostgreSQL|NCSA|MS-PL|BlueOak|CC-BY-[0-9]|HPND|OpenSSL|Ruby|Artistic-2)", re.I)),
]
RISK = {
    "network_copyleft": ("high", "Network copyleft",
                         "Using this package in a web service you run may require releasing your own source code under the same licence."),
    "non_commercial": ("high", "Non-commercial or source-available licence",
                       "The licence restricts commercial use or offering the software as a service."),
    "strong_copyleft": ("medium", "Strong copyleft",
                        "If you distribute software that includes this package, you may have to release it under the GPL."),
    "unknown": ("low", "No licence found",
                "Without a licence, no rights to use, copy or modify the package are granted by default."),
    "weak_copyleft": ("info", "Weak copyleft",
                      "Changes you make to this package itself must be shared; using it unmodified is usually fine."),
}
DEPSDEV_SYSTEM = {"npm": "NPM", "PyPI": "PYPI", "Go": "GO", "crates.io": "CARGO", "Maven": "MAVEN", "NuGet": "NUGET"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS license_cache (
  ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, licenses TEXT NOT NULL, fetched {FLOAT} NOT NULL,
  PRIMARY KEY (ecosystem, name, version))
"""
CACHE_DAYS = 30
MAX_LOOKUPS = 400


def init():
    from .. import db
    db.database().script(SCHEMA)


def _one(spdx: str) -> str:
    s = spdx.strip().strip("()").replace("+", "").replace("-or-later", "").replace("-only", "")
    if not s or s.upper() in ("NOASSERTION", "NONE", "UNKNOWN", "UNLICENSED", "SEE LICENSE IN LICENSE"):
        return "unknown"
    for cat, rx in _PATTERNS:
        if rx.search(s):
            return cat
    return "unknown"


def categorize(expression: Optional[str]) -> str:
    """Category of an SPDX expression: OR picks the least restrictive option, AND the most restrictive."""
    if not expression or not str(expression).strip():
        return "unknown"
    expr = str(expression).replace("(", " ").replace(")", " ")
    alternatives = re.split(r"\s+OR\s+", expr, flags=re.I)
    best = None
    for alt in alternatives:
        parts = [p for p in re.split(r"\s+AND\s+|\s+WITH\s+[\w.-]+", alt, flags=re.I) if p.strip()]
        worst = max((_one(p) for p in parts), key=lambda c: _RESTRICTIVENESS[c], default="unknown")
        if best is None or _RESTRICTIVENESS[worst] < _RESTRICTIVENESS[best]:
            best = worst
    return best or "unknown"


def _cached(dep: Dict) -> Optional[List[str]]:
    r = store.q("SELECT licenses, fetched FROM license_cache WHERE ecosystem=? AND name=? AND version=?",
                (dep["ecosystem"], dep["name"], dep["version"]), one=True)
    if r and time.time() - r["fetched"] < CACHE_DAYS * 86400:
        return json.loads(r["licenses"])
    return None


def _store(dep: Dict, licenses: List[str]):
    store.x("DELETE FROM license_cache WHERE ecosystem=? AND name=? AND version=?", (dep["ecosystem"], dep["name"], dep["version"]))
    store.x("INSERT INTO license_cache (ecosystem, name, version, licenses, fetched) VALUES (?,?,?,?,?)",
            (dep["ecosystem"], dep["name"], dep["version"], json.dumps(licenses), time.time()))


async def _depsdev(client, dep: Dict) -> Optional[List[str]]:
    system = DEPSDEV_SYSTEM.get(dep["ecosystem"])
    if not system:
        return None
    name, version = dep["name"], dep["version"]
    if dep["ecosystem"] == "Go" and not version.startswith("v"):
        version = "v" + version
    url = f"{config.DEPSDEV_API}/systems/{system}/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}"
    r = await retry.send(lambda: client.get(url))
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return [str(x) for x in (r.json().get("licenses") or []) if x]


async def resolve(deps: List[Dict], log=lambda m: None) -> Dict[str, List[str]]:
    """Licences per dependency key 'ecosystem|name|version': lockfile, then cache, then deps.dev."""
    import httpx
    out: Dict[str, List[str]] = {}
    todo = []
    for d in deps:
        key = f"{d['ecosystem']}|{d['name']}|{d['version']}"
        if key in out:
            continue
        if d.get("license"):
            out[key] = [d["license"]] if isinstance(d["license"], str) else list(d["license"])
            continue
        hit = _cached(d)
        if hit is not None:
            out[key] = hit
        elif config.LICENSES_ENABLED and d["ecosystem"] in DEPSDEV_SYSTEM:
            todo.append((key, d))
    todo = todo[:MAX_LOOKUPS]
    if todo:
        sem = asyncio.Semaphore(8)
        failures = 0
        async with httpx.AsyncClient(timeout=15, headers={"User-Agent": config.USER_AGENT}) as client:
            async def one(key, d):
                nonlocal failures
                async with sem:
                    if failures >= retry.STOP_AFTER * 8:   # eight run at once; the service is down
                        failures += 1
                        return
                    try:
                        lic = await _depsdev(client, d)
                    except (httpx.HTTPError, ValueError):
                        failures += 1
                        return
                    if lic is not None:
                        out[key] = lic
                        _store(d, lic)
            await asyncio.gather(*(one(k, d) for k, d in todo))
        if failures:
            log(f"Licence lookup failed for {failures} package(s); they are reported as unknown")
    return out


def assess(deps: List[Dict], licenses: Dict[str, List[str]]) -> Dict:
    """Per-package licence, category and the issues worth a decision, most restrictive first."""
    packages, seen = [], set()
    for d in deps:
        key = f"{d['ecosystem']}|{d['name']}|{d['version']}"
        if key in seen:
            continue
        seen.add(key)
        lic = licenses.get(key) or []
        expression = " OR ".join(lic) if len(lic) > 1 else (lic[0] if lic else "")
        packages.append({"ecosystem": d["ecosystem"], "name": d["name"], "version": d["version"], "file": d.get("file"),
                         "line": d.get("line"), "direct": bool(d.get("direct")), "license": expression or None,
                         "category": categorize(expression)})
    issues = []
    for p in packages:
        if p["category"] in RISK:
            sev, label, why = RISK[p["category"]]
            if p["category"] == "unknown" and p["license"] and p["license"].upper() not in ("NOASSERTION", "NONE", "UNKNOWN"):
                named = "" if p["license"].lower() == "non-standard" else f" ({p['license']})"
                label, why = "Non-standard licence", (f"The package declares a licence{named} that isn't a recognised standard one; "
                                                      "read its licence file before relying on it.")
            issues.append({**p, "severity": sev, "risk": label, "why": why})
    issues.sort(key=lambda x: (-_RESTRICTIVENESS[x["category"]], not x["direct"], x["name"]))
    counts = {c: sum(1 for p in packages if p["category"] == c) for c in CATEGORY_ORDER}
    return {"packages": packages, "issues": issues, "counts": counts,
            "needs_review": sum(1 for i in issues if i["severity"] in ("high", "medium"))}
