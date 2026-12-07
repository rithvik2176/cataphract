"""The scan that runs on a developer's machine: the engines that need neither a server nor a full repository.

  rules    security-integration rules for every language sast.py knows
  secrets  credentials in the files (git history is server-side only)
  iac      Terraform, CloudFormation, Kubernetes, Dockerfile and docker-compose checks

Not here: the Python taint tracer and Semgrep (they need the whole tree and the server's index), git-history secrets,
and dependency advisories. A finding these engines report has the same fingerprint locally and on the server
(tests/test_parity.py); when the server's taint tracer also reports the same line, the server keeps the taint
finding's identity, so that one issue is listed under a different ID locally.

Nothing is executed and nothing leaves the machine.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List, Optional

from . import code_findings, files, iac, sast, secrets_scan


def scan(root: Path, custom_rules: Optional[List[Dict]] = None, only: Optional[List[str]] = None) -> Dict:
    """Scan the files under `root`. `only`: repository paths to report on (the rest is still read, so cross-file
    context such as IaC references is the same as a full scan)."""
    t0 = time.time()
    root = Path(root)
    rules, errors = code_findings._custom(custom_rules)
    texts = files.code_texts(root)
    try:
        iac_result = iac.scan(root)
    except Exception as e:  # IaC parsing never breaks the scan (same rule as the server)
        iac_result = {"findings": [], "error": type(e).__name__}
        errors.append(f"iac: {type(e).__name__}")
    findings = code_findings.merge([sast.scan(texts, rules), secrets_scan.scan_tree(root), code_findings.from_iac(iac_result)])
    if only is not None:
        wanted = set(only)
        findings = [f for f in findings if f.get("file") in wanted]
    return {"findings": findings, "summary": code_findings.summarize(findings),
            "engines": {"rules": len(sast.RULES) + len(rules), "secrets": True, "iac": True, "taint": False, "semgrep": False,
                        "secrets_history": False},
            "errors": errors, "duration_s": round(time.time() - t0, 2)}
