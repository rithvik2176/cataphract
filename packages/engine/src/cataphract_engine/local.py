"""The scan that runs on a developer's machine: the engines that need neither a server nor a full repository.

  rules    security-integration rules for every language sast.py knows
  secrets  credentials in the files (git history is server-side only)
  iac      Terraform, CloudFormation, Kubernetes, Dockerfile and docker-compose checks
  taint    the Python taint tracer, on the files that were selected (SI-S4)
  assess   reachability, exploitability and confidence for every finding (SI-S4)

Not here: Semgrep, git-history secrets and dependency advisories. A finding these engines report has the same
fingerprint locally and on the server (tests/test_parity.py). A changed-files scan sees only part of the repository,
so its taint traces can stop at a file that was not selected, and reachability never concludes `unreachable` there.

Nothing is executed and nothing leaves the machine.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List, Optional

from . import authz, code_findings, files, iac, jschecks, pychecks, sast, secrets_scan


def scan(root: Path, custom_rules: Optional[List[Dict]] = None, only: Optional[List[str]] = None,
         assess: bool = True, complete: bool = True) -> Dict:
    """Scan the files under `root`. `only`: repository paths to report on (the rest is still read, so cross-file
    context such as IaC references is the same as a full scan). `assess` (SI-S4): run the Python taint tracer and
    assess every finding (reachability, exploitability, confidence) as the server does; `complete`: the tree is the
    whole repository, which is what lets reachability prove that nothing calls a function."""
    t0 = time.time()
    root = Path(root)
    rules, errors = code_findings._custom(custom_rules)
    texts = files.code_texts(root)
    try:
        iac_result = iac.scan(root)
    except Exception as e:  # IaC parsing never breaks the scan (same rule as the server)
        iac_result = {"findings": [], "error": type(e).__name__}
        errors.append(f"iac: {type(e).__name__}")
    index, taint, not_checked, js = None, [], [], False
    if assess:
        from . import jsindex
        js = jsindex.available()
        if not js and any(jsindex._js_file(f) for f in texts):
            not_checked.append("JavaScript/TypeScript data flow: the parser is not installed (pip install "
                               "tree-sitter-language-pack); rules and secrets still ran on those files")
        try:
            from .pyindex import PyIndex
            index = PyIndex(texts)
            taint = code_findings.from_taint(index.trace_all() + jsindex.trace_all(texts))
        except Exception as e:  # the tracer never breaks the scan
            errors.append(f"taint: {type(e).__name__}")
            index = None
    from_rules, from_tree = sast.scan(texts, rules), []
    if assess:
        try:
            from_tree = authz.scan(texts, index, complete)
        except Exception as e:  # these rules never break the scan
            errors.append(f"authorization rules: {type(e).__name__}")
        if index is not None:
            try:
                from_rules = pychecks.refute(from_rules, index)
                from_tree += pychecks.scan(texts, index)
            except Exception as e:
                errors.append(f"Python checks: {type(e).__name__}")
        try:
            from_tree += jschecks.scan(texts)
        except Exception as e:
            errors.append(f"JavaScript checks: {type(e).__name__}")
    findings = code_findings.merge([taint, from_rules + from_tree, secrets_scan.scan_tree(root), code_findings.from_iac(iac_result)])
    if only is not None:
        wanted = set(only)
        findings = [f for f in findings if f.get("file") in wanted]
    if assess and findings:
        try:
            from .assessment import assess_findings, summary
            docs = {a["fingerprint"]: a for a in assess_findings(findings, texts, index, complete=complete)}
            for f in findings:
                a = docs.get(f.get("fingerprint"))
                if a and "assessment" in a:
                    f["assessment"] = summary(a["assessment"])
        except Exception as e:  # assessment never breaks the scan
            errors.append(f"assessment: {type(e).__name__}")
    return {"findings": findings, "summary": code_findings.summarize(findings),
            "engines": {"rules": len(sast.RULES) + (len(authz.RULES) + len(pychecks.RULES) if assess else 0) + len(rules), "secrets": True, "iac": True, "taint": bool(index), "javascript_taint": js, "semgrep": False,
                        "secrets_history": False, "assessment": bool(assess)},
            "errors": errors, "not_checked": not_checked, "duration_s": round(time.time() - t0, 2)}
