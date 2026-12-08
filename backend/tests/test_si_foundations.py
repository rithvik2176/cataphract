"""SI-S0 (M2_SECURITY_INTELLIGENCE_DESIGN.md): the taint tracer moved into the engine without changing the server, the
evidence adapters hold on real engine output, and the benchmark gate: lost hits, new false positives, non-determinism
or a stale baseline fail this test."""
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "benchmarks"))

import si_benchmark as sb  # noqa: E402

from app.codeintel import engine, pyindex  # noqa: E402


def test_pyindex_alias_is_the_engine_module():
    import cataphract_engine.pyindex as e_pyindex
    assert pyindex is e_pyindex and engine.PyIndex is e_pyindex.PyIndex
    from app.codeintel import polyglot
    assert polyglot.route_regex is e_pyindex.route_regex


def test_monkeypatching_the_old_name_reaches_the_engine(monkeypatch):
    import cataphract_engine.pyindex as e_pyindex
    monkeypatch.setitem(pyindex.SINKS, "probe", {"probe_sink"})
    assert e_pyindex.SINKS["probe"] == {"probe_sink"}


def test_lab_code_findings_all_have_verified_evidence():
    from cataphract_engine import code_findings, evidence
    root = REPO / "testlab"
    ci = engine.CodeIntel(root, with_semgrep=False)
    findings = code_findings.build(ci, root)["findings"]
    assert findings
    for f in findings:
        b = evidence.for_finding(f, texts=ci.texts)
        assert b.evidence, f["rule"]
        assert all(e.verified for e in b.evidence), (f["file"], f["line"], f["rule"])
        assert all(evidence.verify_code(e, ci.texts) for e in b.evidence if e.locator.kind == "code")


# ------------------------------------------------------------------------------------------------ corpus loader
def test_corpus_markers_and_labels_resolve():
    roots = sb.load_corpus()
    names = {r.name for r in roots}
    assert "labs" in names and sum(n.startswith("twins/") for n in names) >= 40
    for r in roots:
        if r.fixed_twin:
            assert not r.labels
        for lab in r.labels:
            text = (r.path / lab.file).read_text(encoding="utf-8").splitlines()[lab.line - 1]
            assert text.strip() and "SI-EXPECT" not in text   # labels point at code, never at their own marker


def test_fixed_twins_may_not_carry_expectations(tmp_path):
    d = tmp_path / "twins" / "x" / "fixed"
    d.mkdir(parents=True)
    (d / "a.py").write_text("# SI-EXPECT sqli\nx = 1\n")
    with pytest.raises(ValueError):
        sb.load_corpus(tmp_path, include_labs=False)


def test_label_matching_window_and_family():
    lab = sb.Label("l", "r", "a.py", 10, ("sqli",), span=3)
    assert lab.covers({"file": "a.py", "line": 8, "vclass": "sqli"}) and lab.covers({"file": "a.py", "line": 13, "vclass": "sqli"})
    assert not lab.covers({"file": "a.py", "line": 14, "vclass": "sqli"})
    assert not lab.covers({"file": "a.py", "line": 10, "vclass": "xss"})
    assert not lab.covers({"file": "b.py", "line": 10, "vclass": "sqli"})
    assert sb.Label("d", "r", "a.py", 1, ("deserialization",)).covers({"file": "a.py", "line": 1, "vclass": "deser"})


def test_scoring_counts_hits_misses_traps_and_ambiguity():
    root = sb.Root("t", Path("."), [sb.Label("hit", "t", "a.py", 1, ("sqli",)), sb.Label("miss", "t", "a.py", 20, ("xss",)),
                                    sb.Label("amb", "t", "a.py", 40, ("authz",), "ambiguous"),
                                    sb.Label("trap", "t", "a.py", 60, ("redirect",), "absent")])
    fixed = sb.Root("f", Path("."), fixed_twin=True)
    res = sb.score([root, fixed], {"t": [{"file": "a.py", "line": 1, "vclass": "sqli", "engines": ["taint"], "rule": "r1"},
                                          {"file": "a.py", "line": 40, "vclass": "authz", "engines": ["rules"], "rule": "r2"},
                                          {"file": "a.py", "line": 60, "vclass": "redirect", "engines": ["taint"], "rule": "r3"}],
                                    "f": [{"file": "b.py", "line": 3, "vclass": "sqli", "engines": ["rules"], "rule": "r4"}]})
    t = res["totals"]
    assert (t["hits"], t["misses"], t["tp_findings"], t["fp_findings"], t["ignored_findings"]) == (1, 1, 1, 2, 1)
    assert res["traps"]["triggered"] == ["trap"] and res["fixed_twins"] == {"variants": 1, "with_fp": 1, "fp_findings": 1, "rate": 1.0}
    assert res["by_engine"]["taint"] == {"tp": 1, "fp": 1, "precision": 0.5}


def test_gate_flags_regressions_and_stale_baselines():
    base = {"determinism": {"identical": True}, "corpus": {"labels": {"true": 2}}, "hit_labels": ["a", "b"],
            "false_positives": [{"key": "fp1"}], "demotion_error": None}
    same = sb.compare(base, base)
    assert same == {"problems": [], "stale": []}
    worse = {**base, "hit_labels": ["a"], "false_positives": [{"key": "fp1"}, {"key": "fp2"}]}
    assert len(sb.compare(worse, base)["problems"]) == 2
    better = {**base, "hit_labels": ["a", "b", "c"], "false_positives": []}
    assert sb.compare(better, base) == {"problems": [], "stale": ["new hit: c", "false positive gone: fp1"]}
    flaky = {**base, "determinism": {"identical": False}}
    assert sb.compare(flaky, base)["problems"]


# ------------------------------------------------------------------------------------------------ the gate itself
def test_benchmark_matches_the_recorded_baseline():
    result = sb.run()
    verdict = sb.compare(result, sb.load_baseline())
    assert verdict == {"problems": [], "stale": []}, (
        "The engines' results on the benchmark corpus changed. If the change is intended, run "
        "`python benchmarks/run.py --write-baseline` and commit baseline.json and BASELINE.md.\n" + "\n".join(
            verdict["problems"] + verdict["stale"]))
    assert result["determinism"]["identical"]
