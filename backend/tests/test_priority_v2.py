"""Prioritizer v2 (SI-S4, design section 7 C9). The guardrails are checked over the whole factor space (an exhaustive
grid stands in for property-based testing: every combination of the enumerated factors, not a sample):
  * a KEV match is P1;
  * runtime proof is never below P2, even when an assessment says theoretical;
  * `unknown` never scores below `possible`;
  * every factor that changed the score is in `reasons`;
  * without an assessment the score is exactly v1."""
import itertools
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.intel.priority import EXPLOIT_W, EXPOSURE_W, P2_FLOOR, path_term, prioritize  # noqa: E402

SEVERITIES = ("critical", "high", "medium", "low")
EXPLOIT = tuple(EXPLOIT_W)
REACH = tuple(EXPOSURE_W)
DETECTION = (10, 50, 72, 92, 99)
KEV = {"CVE-2020-0001": {"cve": "CVE-2020-0001", "name": "x", "date_added": "2021-01-01", "due_date": "2021-02-01",
                         "ransomware": False, "action": "patch"}}


def finding(sev, cve=False, status="potential"):
    return {"severity": sev, "status": status, "confidence": "firm", "cwe": "CWE-89", "title": "t",
            "description": "CVE-2020-0001" if cve else "", "evidence": {}}


def assessment(ex, reach, det, proof=False):
    return {"exploitability": {"verdict": ex, "rule": "exploit-table@v1#6", "factors": {"runtime_proof": "proven" if proof else "none"}},
            "reachability": {"verdict": reach}, "confidence": {"detection": det}}


GRID = list(itertools.product(SEVERITIES, EXPLOIT, REACH, DETECTION, (False, True), (False, True)))


def test_kev_is_always_p1():
    for sev, ex, reach, det, _, proof in GRID:
        p = prioritize(finding(sev, cve=True), KEV, {}, None, assessment(ex, reach, det, proof))
        assert p["tier"] == "P1", (sev, ex, reach, det)


def test_runtime_proof_is_never_below_p2():
    for sev, ex, reach, det, cve, _ in GRID:
        p = prioritize(finding(sev, cve), KEV if cve else {}, {}, None, assessment(ex, reach, det, proof=True))
        assert p["tier"] in ("P1", "P2") and p["score"] >= P2_FLOOR, (sev, ex, reach, det)


def test_unknown_never_scores_below_possible():
    for sev, _, reach, det, cve, proof in GRID:
        kev = KEV if cve else {}
        unknown = prioritize(finding(sev, cve), kev, {}, None, assessment("unknown", reach, det, proof))["score"]
        possible = prioritize(finding(sev, cve), kev, {}, None, assessment("possible", reach, det, proof))["score"]
        assert unknown >= possible, (sev, reach, det)


def test_score_is_monotonic_in_exploitability_and_exposure():
    order = ("theoretical", "possible", "likely", "proven")
    for sev, det in itertools.product(SEVERITIES, DETECTION):
        scores = [prioritize(finding(sev), {}, {}, None, assessment(e, "reachable_public", det))["score"] for e in order]
        assert scores == sorted(scores)
        exp = [prioritize(finding(sev), {}, {}, None, assessment("likely", r, det))["score"]
               for r in ("unreachable", "reachable_internal", "reachable_authenticated", "reachable_public")]
        assert exp == sorted(exp)


def test_every_factor_is_explained():
    p = prioritize(finding("high", cve=True), KEV, {}, None, assessment("possible", "reachable_authenticated", 72))
    text = " | ".join(p["reasons"])
    for needle in ("Base severity", "Exploitability possible", "exploit-table@v1#6", "Exposure reachable authenticated",
                   "Detection confidence 72", "CISA KEV", "CWE Top 25"):
        assert needle in text, needle
    assert p["model"] == "priority-v2"


def test_without_an_assessment_the_score_is_v1():
    for sev, cve in itertools.product(SEVERITIES, (False, True)):
        f = finding(sev, cve)
        v1 = prioritize(f, KEV if cve else {}, {})
        assert "model" not in v1
        assert v1 == prioritize(f, KEV if cve else {}, {}, None, None)


def test_path_term_matches_the_chain_rule():
    assert path_term("critical", "confirmed") == 12 and path_term("high", "hypothesis") == 4 and path_term("info", "confirmed") == 0
