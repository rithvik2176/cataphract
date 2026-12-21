"""Confidence (SI-S3, C6): two scores from 0 to 100, each with its reasons.

* detection: is the weakness really present in this code? It starts from what found it (a data-flow trace is stronger
  evidence than a pattern) and moves with engine agreement, test code, assumptions on the trace and runtime proof.
* assessment: how complete was the evidence behind the exploitability verdict? Each factor left unknown and each
  missing item lowers it.

The legacy enum (certain / firm / tentative) is derived from detection (intel_schema.legacy_confidence). The base
scores are calibrated against the benchmark corpus: see benchmarks/BASELINE.md, "Confidence calibration".
"""
from __future__ import annotations

from typing import Dict, List

from ..intel_schema import Confidence, Evidence, Missing

STRUCTURAL = {"route-missing-auth", "object-without-ownership-check", "admin-route-without-role-check",
              "role-check-skipped-without-session"}
BASE = {"taint": 92, "semgrep": 85, "iac": 80, "secrets": 85, "rules": 82, "structural": 72}
VERSION = "confidence@v1"


def _engine(f: Dict, engine: str) -> str:
    if engine == "rules" and (f.get("rule") in STRUCTURAL):
        return "structural"
    return engine


def detection(f: Dict, factors: Dict) -> (int, List[str]):
    engines = [e for e in (f.get("engines") or [f.get("engine")]) if e] or ["rules"]
    scored = sorted(((BASE.get(_engine(f, e), 50), _engine(f, e)) for e in engines), reverse=True)
    score, best = scored[0]
    reasons = [f"Found by {best} (base {score})"]
    if len(engines) > 1:
        score += 10
        reasons.append(f"Reported independently by {len(engines)} engines (+10)")
    if f.get("test_code"):
        score -= 20
        reasons.append("In test, fixture or example code (-20)")
    trace = f.get("trace") or []
    unresolved = sum(1 for s in trace if "(unresolved" in (s.get("note") or ""))
    if unresolved:
        d = min(15, 5 * unresolved)
        score -= d
        reasons.append(f"The trace assumes {unresolved} unresolved call{'s' if unresolved > 1 else ''} pass data through (-{d})")
    checks = sum(1 for s in trace if (s.get("note") or "").startswith("Checked by"))
    if checks:
        d = min(10, 5 * checks)
        score -= d
        reasons.append(f"{checks} check{'s' if checks > 1 else ''} on the path not proven to sanitise (-{d})")
    if factors.get("runtime_proof") == "proven":
        score = max(score, 95)
        reasons.append("A runtime test confirmed it (at least 95)")
    return max(5, min(99, score)), reasons


def assessment(factors: Dict, missing: List[Missing], evidence: List[Evidence]) -> (int, List[str]):
    score, reasons = 100, []
    for k in ("attacker_control", "reachability", "authentication"):
        if factors.get(k) == "unknown":
            score -= 20
            reasons.append(f"{k.replace('_', ' ')} unknown (-20)")
    extra = max(0, len(missing) - sum(1 for k in ("attacker_control", "reachability", "authentication") if factors.get(k) == "unknown"))
    if extra:
        score -= 5 * extra
        reasons.append(f"{extra} other missing item{'s' if extra > 1 else ''} (-{5 * extra})")
    if not any(e.verified for e in evidence):
        score -= 15
        reasons.append("No evidence could be re-verified against the code (-15)")
    return max(5, score), reasons


def score(f: Dict, factors: Dict, missing: List[Missing], evidence: List[Evidence]) -> Confidence:
    d, dr = detection(f, factors)
    a, ar = assessment(factors, missing, evidence)
    return Confidence(d, a, [f"detection: {r}" for r in dr] + [f"assessment: {r}" for r in ar])


__all__ = ["BASE", "VERSION", "detection", "assessment", "score"]
