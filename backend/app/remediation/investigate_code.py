"""Investigation of code and dependency findings: the counterpart of mapping.investigate (which starts from a runtime
web finding's URL and parameter). It returns the same analysis shape, so the Engineer, Test Engineer, Reviewer and the
tier classifier work unchanged.

Classification (every location comes from the re-analysed worktree, never from the finding text alone):
  confirmed_source  a taint finding whose trace still reaches the same sink in this worktree
  static_potential  a rule, Semgrep, IaC or taint finding located in this worktree but without a live trace
  secret            a credential in the code: the fix is rotation, which happens outside the repository
  dependency        a vulnerable package version declared in a manifest
  unmappable        the reported location no longer exists in this tree
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from .mapping import VCLASS_LABEL, _hit, _why

EXTRA_LABEL = {"iac": "Infrastructure misconfiguration", "jwt": "JWT validation weakness", "crypto": "Weak cryptography",
               "session": "Session management weakness", "auth": "Authentication weakness", "bola": "Object-level authorization",
               "csrf": "Missing CSRF protection", "ssrf": "Server-side request forgery", "deserialization": "Insecure deserialization",
               "debug": "Debug configuration", "upload": "Unsafe file upload", "xxe": "XML external entities", "llm": "LLM integration weakness",
               "tls": "TLS verification disabled", "ratelimit": "Missing rate limiting", "mass_assignment": "Mass assignment"}


def label(vclass: str) -> str:
    return VCLASS_LABEL.get(vclass) or EXTRA_LABEL.get(vclass) or (vclass or "Weakness").replace("_", " ").capitalize()


def _major(v: str) -> Optional[str]:
    m = re.match(r"\D*(\d+)", v or "")
    return m.group(1) if m else None


def investigate(ci, finding: Dict) -> Dict:
    source = finding.get("source") or "code"
    engines = set(finding.get("engines") or [finding.get("engine")])
    vcls = (finding.get("vclass") or ("iac" if "iac" in engines else "")).lower() or None
    file, line = finding.get("file"), int(finding.get("line") or 0)
    steps: List[str] = []
    out: Dict = {"vclass": vcls, "vclass_label": label(vcls or ""), "endpoint": "", "parameter": "", "routes": [], "primary": None,
                 "related": [], "semgrep": [], "config_candidates": [], "investigation": steps, "source": source}
    if source == "dep":
        return _dependency(ci, finding, out, steps)
    if not file or file not in ci.texts and not (ci.root / file).is_file():
        out["classification"] = "unmappable"
        out["explanation"] = f"{file or 'The reported file'} does not exist in this version of the code, so there is nothing to fix here."
        steps.append("1. The finding's file is not in this tree.")
        return out
    steps.append(f"1. Located {file}:{line} ({', '.join(sorted(e for e in engines if e))} reported it).")

    if "secrets" in engines or finding.get("secret"):
        kind = (finding.get("secret") or {}).get("kind") or "credential"
        out["classification"] = "secret"
        out["primary"] = {"file": file, "line": line, "sink": kind, "code": finding.get("code", ""), "steps": [], "labels": [],
                          "context": ""}  # the line holds the secret: never echo it back, even masked context
        out["explanation"] = (f"A {kind.lower()} is committed at {file}:{line}. Removing it from the code does not make it safe: "
                              "it is in the history of every clone. Rotate it with its issuer first, then move it to a secret manager "
                              "or an environment variable.")
        steps.append("2. Secret findings are fixed by rotation outside the repository; Cataphract does not patch them.")
        return out

    same = [h for h in ci.hits if h.vclass == vcls] if vcls else []
    live = next((h for h in same if h.file == file and h.line == line), None)
    if live is None and "taint" in engines:  # the line moved (edits above it): nearest same-class sink in the same file
        near = sorted((abs(h.line - line), h.line, h) for h in same if h.file == file and abs(h.line - line) <= 30)
        live = near[0][2] if near else None
    if live is not None and live.origin == "request":
        out["classification"] = "confirmed_source"
        out["primary"] = _hit(live, ci)
        out["parameter"] = (live.labels or [""])[0]
        if live.route:
            route = {k: v for k, v in live.route.items() if k != "regex"}
            out["routes"] = [route]
            out["endpoint"] = route.get("path") or ""
        steps.append(f"2. Re-traced {', '.join(live.labels) or 'request input'} through {len(live.steps)} step(s) to "
                     f"{live.sink}() at {live.file}:{live.line}.")
        out["explanation"] = (f"Request input ({', '.join(live.labels) or 'request data'}) reaches {live.sink}() at {live.file}:{live.line}"
                              + (f" in the handler of {', '.join(live.route.get('methods') or [])} {live.route.get('path')}" if live.route else "")
                              + f". {_why(vcls, live)}").strip()
    else:
        lines = ci.texts.get(file, "").splitlines()
        code = lines[line - 1].strip() if 0 < line <= len(lines) else finding.get("code", "")
        out["classification"] = "static_potential"
        out["primary"] = {"file": file, "line": line, "sink": finding.get("rule") or finding.get("check_id"), "code": code[:300],
                          "steps": [], "labels": [], "context": ci.numbered(file, max(1, line - 8), line + 6) if file in ci.texts else ""}
        out["explanation"] = ((finding.get("description") or f"{label(vcls or '')} at {file}:{line}.")
                              + " The location is confirmed in this tree; no request-to-sink trace links it to an endpoint.")
        steps.append("2. No live taint trace for this location; treated as a static finding.")
    prim = out["primary"]
    for h in same:
        if (h.file, h.line) != (prim["file"], prim["line"]):
            out["related"].append({**_hit(h, ci, context=False), "classification": "static_potential",
                                   "reason": "same weakness, request-bound" if h.origin == "request" else "same weakness, caller-dependent"})
    steps.append(f"3. Same weakness elsewhere: {len(out['related'])} location(s).")
    if finding.get("remediation"):
        out["recommendation"] = finding["remediation"]
    return out


def _dependency(ci, finding: Dict, out: Dict, steps: List[str]) -> Dict:
    ev = finding.get("evidence") or {}
    manifest, pkg = ev.get("file") or finding.get("url"), (finding.get("parameter") or "").rsplit("@", 1)
    name, current = (pkg[0], pkg[1]) if len(pkg) == 2 else (pkg[0], "")
    fixed = ev.get("fixed_version")
    out.update(vclass="dependency", vclass_label="Vulnerable dependency", manifest=manifest, package=name, current=current, fixed=fixed,
               same_major=bool(fixed and current and _major(fixed) == _major(current)))
    if not manifest or not (ci.root / manifest).is_file():
        out["classification"] = "unmappable"
        out["explanation"] = f"The manifest {manifest or '(unknown)'} is not in this tree."
        steps.append("1. Manifest not found.")
        return out
    out["classification"] = "dependency"
    out["primary"] = {"file": manifest, "line": int(ev.get("line") or 1), "sink": name, "code": f"{name} {current}", "steps": [], "labels": [],
                      "context": ci.numbered(manifest, max(1, int(ev.get("line") or 1) - 3), int(ev.get("line") or 1) + 3)}
    out["explanation"] = (f"{name} {current} is declared in {manifest} and matches {len(ev.get('advisories') or [])} advisories. "
                          + (f"Upgrade to {fixed} or later" + (" (same major version)." if out["same_major"] else " (a new major version: check the changelog).")
                             if fixed else "No fixed release is published; replace the package or mitigate the vulnerable code path."))
    steps.append(f"1. {name} {current} declared in {manifest}; fixed in {fixed or 'no release yet'}.")
    out["recommendation"] = finding.get("remediation") or ""
    return out


def analyze(ci, finding: Dict) -> Dict:
    """Dispatch: code and dependency findings here, runtime web findings to mapping.investigate."""
    if finding.get("source") in ("code", "dep"):
        return investigate(ci, finding)
    from . import mapping
    return mapping.investigate(ci, finding)
