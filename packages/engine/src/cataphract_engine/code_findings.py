"""Code findings: one list, one format, for everything static analysis finds in a repository.

Sources (each tagged in `engine`):
  rules    Cataphract's security-integration rules (sast.py), all languages it knows
  taint    the Python inter-procedural taint tracer (pyindex.py): request data → sink, with every step's file and line
  semgrep  Cataphract's Semgrep taint rules (rules/cataphract.yml), only when the operator installed Semgrep
  secrets  working-tree secrets and, on plans that include it, secrets that live on in git history
  iac      Terraform, CloudFormation, Kubernetes, Dockerfile and docker-compose checks (iac.py)

Duplicates across engines (same file, line and weakness class) collapse into one finding that lists every engine
that saw it; agreement between engines raises confidence. Fingerprints hash the rule, file and the normalised code
of the line, not the line number, so findings survive unrelated edits above them and baselines stay meaningful.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Dict, List, Optional

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TAINT = {
    "sqli": ("SQL injection: request data reaches a query", "CWE-89", "A05", "high",
             "Use parameterised queries; never format request data into SQL."),
    "cmdi": ("OS command injection: request data reaches a shell or process call", "CWE-78", "A05", "critical",
             "Pass arguments as a list without a shell (subprocess.run([...], shell=False)) and allow-list values."),
    "code": ("Code injection: request data reaches eval/exec", "CWE-94", "A05", "critical", "Never evaluate request data."),
    "path": ("Path traversal: request data reaches a filesystem call", "CWE-22", "A01", "high",
             "Resolve the path against a base directory and reject anything outside it; prefer server-side identifiers."),
    "redirect": ("Open redirect: request data used as a redirect target", "CWE-601", "A01", "medium",
                 "Redirect only to relative paths or an allow-list (url_has_allowed_host_and_scheme)."),
    "xss": ("Cross-site scripting: request data written into HTML unescaped", "CWE-79", "A05", "medium",
            "Render through auto-escaping templates; escape explicitly with markupsafe.escape when building HTML."),
    "ssti": ("Template injection: request data used as template source", "CWE-1336", "A05", "high",
             "Render fixed templates and pass input as context variables only."),
    "deser": ("Unsafe deserialization of request data", "CWE-502", "A08", "high", "Use JSON or yaml.safe_load for untrusted input."),
    "ssrf": ("SSRF: request data used as an outbound URL", "CWE-918", "A01", "high", "Allow-list destinations and block private addresses."),
}
VCLASS_FAMILY = {"sqli": "sqli", "cmdi": "cmdi", "code": "code", "path": "path", "redirect": "redirect", "xss": "xss", "ssti": "ssti",
                 "deser": "deserialization", "deserialization": "deserialization", "ssrf": "ssrf", "cors": "cors"}


def _norm_code(code: str) -> str:
    return re.sub(r"\s+", " ", (code or "").strip())[:200]


def fingerprint(f: Dict) -> str:
    basis = f"{f.get('rule') or f.get('check_id')}|{f.get('file')}|{_norm_code(f.get('code', ''))}"
    if f.get("secret", {}).get("sha256"):
        basis = f"{f['check_id']}|{f['file']}|{f['secret']['sha256']}"
    return hashlib.sha1(basis.encode()).hexdigest()[:16]


def from_taint(hits) -> List[Dict]:
    out = []
    for h in hits:
        if h.origin != "request":
            continue  # function-parameter traces are kept in the code-intelligence view, not reported as vulnerabilities
        title, cwe, owasp, sev, fix = TAINT.get(h.vclass, (f"Tainted data reaches a {h.vclass} sink", "CWE-20", "A05", "medium", ""))
        route = h.route or {}
        out.append({"engine": "taint", "rule": f"taint-{h.vclass}", "check_id": f"SAST-TAINT-{h.vclass.upper()}", "title": title,
                    "severity": sev, "status": "potential", "confidence": "firm", "cwe": cwe, "owasp": owasp, "vclass": h.vclass,
                    "file": h.file, "line": h.line, "end_line": h.line, "code": (h.code or "")[:300],
                    "description": f"Data from the HTTP request ({', '.join(h.labels) or 'request input'}) flows into {h.sink}() in "
                                   f"{h.function}" + (f", handler of {', '.join(route.get('methods') or [])} {route.get('path')}" if route.get("path") else "")
                                   + f" without a sanitiser for {h.vclass}.",
                    "impact": title, "remediation": fix, "secure_example": "",
                    "trace": [{"file": s.get("file"), "line": s.get("line"), "code": (s.get("code") or "")[:200], "note": s.get("note", "")}
                              for s in (h.steps or [])][:25],
                    "route": ({"path": route.get("path"), "methods": route.get("methods"), "handler": route.get("handler")}
                              | ({"entry": route["entry"]} if route.get("entry") else {})) if route else None,
                    "params": sorted(set(h.labels or [])),
                    "references": [f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[-1]}.html"], "ai_pattern": False, "test_code": False})
    return out


def from_semgrep(results: List[Dict]) -> List[Dict]:
    out = []
    for r in results:
        vc = r.get("vclass") or "custom"
        t = TAINT.get(vc)
        out.append({"engine": "semgrep", "rule": f"semgrep-{r.get('rule')}", "check_id": f"SAST-SEMGREP-{str(r.get('rule')).upper().replace('.', '-')}",
                    "title": (t[0] if t else r.get("message")) or "Semgrep match", "severity": t[3] if t else "medium", "status": "potential",
                    "confidence": "firm", "cwe": r.get("cwe") or (t[1] if t else ""), "owasp": t[2] if t else "A05", "vclass": vc,
                    "file": r.get("file"), "line": r.get("line"), "end_line": r.get("end_line") or r.get("line"), "code": r.get("code", ""),
                    "description": r.get("message", ""), "impact": "", "remediation": t[4] if t else "", "secure_example": "",
                    "references": [], "ai_pattern": False, "test_code": False})
    return out


def from_iac(iac: Dict) -> List[Dict]:
    out = []
    for f in (iac or {}).get("findings", []):
        out.append({"engine": "iac", "rule": f"iac-{f.get('check_id')}", "check_id": f.get("check_id"), "title": f.get("title"),
                    "severity": f.get("severity", "medium"), "status": "potential", "confidence": "firm", "cwe": f.get("cwe", ""),
                    "owasp": "A02", "vclass": "misconfig", "file": f.get("file"), "line": f.get("line") or 0, "end_line": f.get("line") or 0,
                    "code": f.get("resource") or "", "description": f.get("description", ""), "impact": "", "remediation": f.get("remediation", ""),
                    "secure_example": "", "references": [], "ai_pattern": False, "test_code": False, "kind": f.get("kind")})
    return out


def merge(groups: List[List[Dict]]) -> List[Dict]:
    """Collapse the same weakness on the same line reported by several engines."""
    by_key: Dict = {}
    order: List = []
    for g in groups:
        for f in g:
            fam = VCLASS_FAMILY.get(f.get("vclass"), f.get("rule"))
            key = (f.get("file"), f.get("line"), fam)
            if key in by_key:
                cur = by_key[key]
                if f["engine"] not in cur["engines"]:
                    cur["engines"].append(f["engine"])
                    # Which other engine agreed, with what rule and at which line: the assessment cites it as evidence.
                    cur.setdefault("corroborated_by", []).append({"engine": f["engine"], "rule": f.get("rule"),
                                                                 "line": f.get("line"), "code": (f.get("code") or "")[:300]})
                if f.get("trace") and not cur.get("trace"):
                    cur["trace"] = f["trace"]
                if SEV_RANK.get(f["severity"], 9) < SEV_RANK.get(cur["severity"], 9):
                    cur["severity"] = f["severity"]
                if len(cur["engines"]) > 1 and cur["confidence"] == "tentative":
                    cur["confidence"] = "firm"
                continue
            f = dict(f)
            f["engines"] = [f["engine"]]
            f["fingerprint"] = fingerprint(f)
            by_key[key] = f
            order.append(key)
    out = [by_key[k] for k in order]
    out.sort(key=lambda f: (f.get("test_code", False), SEV_RANK.get(f["severity"], 9), f.get("file") or "", f.get("line") or 0))
    return out


def summarize(findings: List[Dict]) -> Dict:
    counts = {s: 0 for s in SEV_RANK}
    by_engine: Dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        for e in f.get("engines", [f.get("engine")]):
            by_engine[e] = by_engine.get(e, 0) + 1
    return {"total": len(findings), "counts": counts, "by_engine": by_engine,
            "ai_patterns": sum(1 for f in findings if f.get("ai_pattern")),
            "secrets": sum(1 for f in findings if f.get("engine") == "secrets" or "secrets" in f.get("engines", [])),
            "in_tests": sum(1 for f in findings if f.get("test_code"))}


def baseline_diff(current: List[Dict], previous: Optional[Dict]) -> Dict:
    """New / fixed / unchanged against the previous analysis of the same repository (stored on the repository row)."""
    if not previous or not previous.get("findings"):
        return {"baseline": None, "new": [f["fingerprint"] for f in current], "fixed": [], "unchanged": 0}
    prev = {f["fingerprint"]: f for f in previous["findings"] if f.get("fingerprint")}
    cur = {f["fingerprint"] for f in current}
    for f in current:
        f["baseline"] = "existing" if f["fingerprint"] in prev else "new"
    fixed = [{"fingerprint": fp, "title": p.get("title"), "file": p.get("file"), "line": p.get("line"), "severity": p.get("severity")}
             for fp, p in prev.items() if fp not in cur]
    return {"baseline": previous.get("analyzed_at"), "baseline_commit": previous.get("commit"),
            "new": [fp for fp in cur if fp not in prev], "fixed": fixed[:200], "unchanged": len(cur & set(prev))}


LOCAL_ENGINES = ("rules", "secrets", "iac")


def _custom(custom_rules: Optional[List[Dict]]):
    from . import sast
    rules, errors = [], []
    for d in custom_rules or []:
        try:
            rules.append(sast.custom_rule(d))
        except (ValueError, Exception) as e:  # an invalid customer rule never breaks the scan
            errors.append(f"custom rule {d.get('id')}: {type(e).__name__}")
    return rules, errors


def build(ci, root, history: bool = False, custom_rules: Optional[List[Dict]] = None, previous: Optional[Dict] = None,
          git=None) -> Dict:
    """Run every engine against a CodeIntel instance (already parsed, server side) and the worktree at `root`.
    `git` is the runner for the history pass (secrets_scan.run_git when omitted)."""
    from . import authz, jschecks, pychecks, sast, secrets_scan
    t0 = time.time()
    rules, errors = _custom(custom_rules)
    rule_findings = sast.scan(ci.texts, rules)
    try:
        rule_findings += authz.scan(ci.texts, ci.py)
    except Exception as e:  # these rules never break the scan
        errors.append(f"authorization rules: {type(e).__name__}")
    try:
        rule_findings = pychecks.refute(rule_findings, ci.py) + pychecks.scan(ci.texts, ci.py)
    except Exception as e:
        errors.append(f"Python checks: {type(e).__name__}")
    try:
        rule_findings += jschecks.scan(ci.texts)
    except Exception as e:
        errors.append(f"JavaScript checks: {type(e).__name__}")
    tree_secrets = secrets_scan.scan_tree(root)
    hist, hist_stats = ([], {"skipped": "not in plan"})
    if history:
        hist, hist_stats = secrets_scan.scan_history(root, tree_secrets, git=git)
    findings = merge([from_taint(ci.hits), rule_findings, from_semgrep(ci.semgrep.get("results", [])), tree_secrets, hist,
                      from_iac(getattr(ci, "iac", {}))])
    for f in findings:
        if f.get("engine") == "taint" or "taint" in f.get("engines", []):
            routes = ci.find_routes((f.get("route") or {}).get("path") or "") if f.get("route") else []
            f["entrypoint"] = routes[0] if routes else None
    diff = baseline_diff(findings, previous)
    return {"findings": findings, "summary": summarize(findings), "diff": diff, "history": hist_stats,
            "engines": {"rules": len(sast.RULES) + len(authz.RULES) + len(pychecks.RULES) + len(rules), "taint": True, "semgrep": bool(ci.semgrep.get("available")),
                        "secrets_history": history, "iac": True},
            "errors": errors, "duration_s": round(time.time() - t0, 2)}
