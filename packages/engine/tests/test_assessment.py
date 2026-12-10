"""Exploitability (C5), confidence (C6) and the assessment orchestrator. The table tests walk every row; the trap tests
check that `theoretical` needs positive evidence and that unknown factors surface as Missing entries."""
import json
import textwrap

import pytest

from cataphract_engine import exploit
from cataphract_engine.assessment import Assessor, assess_findings, inputs_hash
from cataphract_engine.confidence import assessment as assessment_conf, detection
from cataphract_engine.evidence import verify_code
from cataphract_engine.intel_schema import Evidence, Locator, Reachability
from cataphract_engine.pyindex import PyIndex
from cataphract_engine.code_findings import from_taint

W = ["ev_x"]


def reach(v, guards=()):
    return Reachability(v, W if v != "unknown" else [], list(guards))


def taint_finding(**kw):
    f = {"fingerprint": "fp1", "engine": "taint", "engines": ["taint"], "rule": "taint-sqli", "vclass": "sqli", "file": "app.py",
         "line": 9, "code": "db.execute(q)", "trace": [{"file": "app.py", "line": 7, "code": "", "note": "Untrusted input request.args.get('q')"},
                                                        {"file": "app.py", "line": 9, "code": "", "note": "Reaches execute()"}]}
    f.update(kw)
    return f


def rule_finding(rule, vclass, code="x = 1", **kw):
    f = {"fingerprint": "fp2", "engine": "rules", "engines": ["rules"], "rule": rule, "vclass": vclass, "file": "app.py", "line": 3,
         "code": code}
    f.update(kw)
    return f


# ------------------------------------------------------------------------------------------------- decision table
def verdict(f, r):
    ex, fx, missing, row = exploit.assess(f, r)
    assert ex.rule == f"{exploit.TABLE_ID}#{row['id']}"            # C5 (a): every verdict names its row
    return ex.verdict, row["id"], missing


def test_table_rows_are_numbered_and_last_matches_everything():
    ids = [r["id"] for r in exploit.TABLE["rows"]]
    assert ids == sorted(ids) == list(range(1, len(ids) + 1))
    assert exploit.TABLE["rows"][-1]["when"] == {}


@pytest.mark.parametrize("f,r,expected", [
    (taint_finding(runtime_proof="proven"), reach("reachable_public"), ("proven", 1)),
    (taint_finding(), reach("unreachable"), ("theoretical", 2)),
    (taint_finding(), reach("test_only"), ("theoretical", 2)),
    (taint_finding(), reach("reachable_public"), ("likely", 6)),
    (rule_finding("route-missing-auth", "authz"), reach("reachable_authenticated"), ("likely", 7)),
    (taint_finding(), reach("reachable_authenticated"), ("possible", 8)),
    (taint_finding(trace=[{"file": "app.py", "line": 5, "note": "Model output from client.chat.completions.create() (attacker-influenced)"}]),
     reach("reachable_public"), ("possible", 8)),
    (rule_finding("cookie-flags-disabled", "session"), reach("reachable_public"), ("possible", 8)),
    (rule_finding("sql-python-format", "sqli", code="db.execute(f'{name}')"), reach("reachable_public"), ("possible", 9)),
    (rule_finding("named-signing-key", "session"), reach("unknown"), ("possible", 9)),
    (rule_finding("sql-python-format", "sqli", code="db.execute(f'{name}')"), reach("unknown"), ("unknown", 5)),
])
def test_rows(f, r, expected):
    assert verdict(f, r)[:2] == expected


def test_runtime_proof_beats_a_demoting_reachability():
    assert verdict(taint_finding(runtime_proof="proven"), reach("unreachable"))[0] == "proven"


def test_theoretical_needs_positive_evidence():
    # A demoting reachability verdict cannot exist without a witness, so row 2 always has evidence behind it.
    with pytest.raises(ValueError):
        Reachability("unreachable", [])
    # Nothing established either way is unknown, never theoretical.
    assert verdict(rule_finding("x", "sqli", code="q(y)"), reach("unknown"))[0] == "unknown"
    # An unproven check on the path is recorded, but does not demote.
    f = taint_finding(trace=taint_finding()["trace"][:1] + [{"file": "app.py", "line": 8, "note": "Checked by startswith() (not proven to sanitise)"}])
    v, _, missing = verdict(f, reach("reachable_public"))
    assert v == "likely" and any("app.py:8" in m.what for m in missing)


def test_access_control_flaw_behind_admin_guard_is_only_possible():
    r = reach("reachable_authenticated", [{"kind": "decorator", "name": "require_admin", "evidence": "ev_x"}])
    assert verdict(rule_finding("route-missing-auth", "authz"), r)[:2] == ("possible", 8)


def test_source_in_the_matched_code_counts_as_attacker_control():
    f = rule_finding("xss-unsafe-html", "xss", code="el.innerHTML = location.hash")
    fx = exploit.factors(f, reach("reachable_public"))
    assert fx["attacker_control"] == "direct"
    assert verdict(f, reach("reachable_public"))[0] == "likely"


def test_every_unknown_factor_is_missing():
    f = rule_finding("sql-python-format", "sqli", code="db.execute(q)")
    _, _, missing = verdict(f, reach("unknown"))
    whats = {m.what for m in missing}
    assert {exploit.MISSING[k].what for k in ("attacker_control", "reachability", "authentication")} <= whats


def test_test_code_is_a_prerequisite():
    assert verdict(taint_finding(test_code=True), reach("reachable_public"))[0] == "possible"


# ------------------------------------------------------------------------------------------------- confidence
def test_detection_confidence_orders_engines_and_penalties():
    t, _ = detection(taint_finding(), {})
    r, _ = detection(rule_finding("sql-python-format", "sqli"), {})
    s, _ = detection(rule_finding("route-missing-auth", "authz"), {})
    assert t > r > s
    both, reasons = detection(taint_finding(engines=["taint", "rules"]), {})
    assert both > t and any("independently" in x for x in reasons)
    unresolved = taint_finding(trace=taint_finding()["trace"] + [{"file": "a", "line": 1, "note": "Flows through x() (unresolved: assumed)"}])
    assert detection(unresolved, {})[0] < t
    assert detection(taint_finding(test_code=True), {})[0] < t
    assert detection(rule_finding("x", "sqli"), {"runtime_proof": "proven"})[0] >= 95


def test_assessment_confidence_drops_with_unknowns_and_unverified_evidence():
    loc = Locator("code", file="a.py", start=1, end=1)
    good = [Evidence("sink", "x", loc, "deterministic", "t", verified=True)]
    bad = [Evidence("sink", "x", loc, "deterministic", "t", verified=False)]
    full, _ = assessment_conf({"attacker_control": "direct", "reachability": "reachable_public", "authentication": "none"}, [], good)
    assert full == 100
    part, _ = assessment_conf({"attacker_control": "unknown", "reachability": "reachable_public", "authentication": "none"}, [], good)
    assert part == 80
    assert assessment_conf({"attacker_control": "direct", "reachability": "reachable_public", "authentication": "none"}, [], bad)[0] == 85


# ------------------------------------------------------------------------------------------------- end to end
APP = textwrap.dedent("""
    import sqlite3
    from flask import Flask, request
    app = Flask(__name__)
    db = sqlite3.connect("x.db")

    @app.route("/s")
    def s():
        q = request.args.get("q")
        return db.execute("SELECT * FROM t WHERE c = '" + q + "'").fetchall()

    def unused(term):
        return db.execute("SELECT * FROM t WHERE c = '%s'" % term).fetchall()
""").lstrip("\n")


def findings_for(texts):
    from cataphract_engine.code_findings import fingerprint
    out = from_taint(PyIndex(texts).trace_all())
    for f in out:
        f["engines"] = [f["engine"]]
        f["fingerprint"] = fingerprint(f)
    return out


def test_assessments_cite_verified_evidence_and_are_deterministic():
    texts = {"app.py": APP}
    fs = findings_for(texts)
    assert fs
    one = assess_findings(fs, texts, commit="abc")
    two = assess_findings(json.loads(json.dumps(fs)), dict(texts), commit="abc")
    assert json.dumps(one, sort_keys=True) == json.dumps(two, sort_keys=True)
    for a in one:
        doc = a["assessment"]
        assert doc["exploitability"]["verdict"] == "likely" and doc["reachability"]["verdict"] == "reachable_public"
        ids = {e["id"] for e in a["evidence"]}
        assert set(doc["evidence"]) == ids
        assert any(e["verified"] for e in a["evidence"])
        assert set(doc["explanation"]["citations"]) <= ids and doc["explanation"]["text"]
        for s in doc["explanation"]["sentences"]:
            assert s["cites"]                                        # no uncited sentence
        for e in a["evidence"]:
            ev = Evidence.from_dict(e) if hasattr(Evidence, "from_dict") else None
            if ev is not None and ev.locator.kind == "code" and ev.verified:
                assert verify_code(ev, texts)


def test_inputs_hash_tracks_the_tree_the_finding_and_the_models():
    f = taint_finding()
    h = inputs_hash(f, "tree1", "reach-1")
    assert h == inputs_hash(dict(f), "tree1", "reach-1")
    assert h != inputs_hash(f, "tree2", "reach-1")
    assert h != inputs_hash(taint_finding(line=10), "tree1", "reach-1")
    assert h != inputs_hash(f, "tree1", "reach-2")


def test_dead_code_rule_finding_is_theoretical_and_one_bad_finding_does_not_stop_the_batch():
    texts = {"app.py": APP}
    lines = APP.splitlines()
    line = next(i for i, ln in enumerate(lines, 1) if "% term" in ln)
    dead = rule_finding("sql-python-format", "sqli", code=lines[line - 1].strip(), line=line, fingerprint="dead")
    broken = {"fingerprint": "broken", "file": "app.py", "line": "not-a-number", "engine": "rules", "engines": ["rules"]}
    out = {a["fingerprint"]: a for a in assess_findings([dead, broken], texts)}
    assert out["dead"]["assessment"]["exploitability"]["verdict"] == "theoretical"
    assert out["dead"]["assessment"]["reachability"]["verdict"] == "unreachable"
    assert "error" in out["broken"]


def test_non_python_findings_get_unknown_reachability():
    asr = Assessor({"main.tf": "resource x {}"})
    a = asr.one({"fingerprint": "tf", "engine": "iac", "engines": ["iac"], "rule": "iac-x", "vclass": "misconfig",
                 "file": "main.tf", "line": 1, "code": "resource x {}"})
    assert a["assessment"]["reachability"]["verdict"] == "unknown"
    assert a["assessment"]["exploitability"]["verdict"] == "possible"


# ------------------------------------------------------------------------------------------------- SI-S4
def test_a_partial_tree_never_proves_unreachable():
    texts = {"app.py": APP}
    lines = APP.splitlines()
    line = next(i for i, ln in enumerate(lines, 1) if "% term" in ln)
    dead = rule_finding("sql-python-format", "sqli", code=lines[line - 1].strip(), line=line, fingerprint="dead")
    full = assess_findings([dead], texts)[0]["assessment"]
    part = assess_findings([dead], texts, complete=False)[0]["assessment"]
    assert full["reachability"]["verdict"] == "unreachable"
    assert part["reachability"]["verdict"] == "unknown" and "part of the repository" in part["reachability"]["reasons"][0]
    assert part["exploitability"]["verdict"] != "theoretical"
    assert full["inputs_hash"] != part["inputs_hash"]


def test_local_scan_traces_and_assesses_and_sarif_carries_the_verdicts(tmp_path):
    from cataphract_engine import local, sarif
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    res = local.scan(tmp_path)
    taint = [f for f in res["findings"] if "taint" in f["engines"]]
    assert taint and res["engines"]["taint"] and res["engines"]["assessment"]
    a = taint[0]["assessment"]
    assert a["exploitability"]["verdict"] == "likely" and a["reachability"]["verdict"] == "reachable_public"
    props = {r["partialFingerprints"]["cataphract/v1"]: r["properties"] for r in json.loads(sarif.code_sarif(res["findings"]))["runs"][0]["results"]}
    p = props[taint[0]["fingerprint"]]
    assert p["exploitability"] == "likely" and p["reachability"] == "reachable_public"
    assert "tier" not in p                           # priority is the server's (threat feeds); absent rather than null
    partial = local.scan(tmp_path, complete=False)
    assert all((f.get("assessment") or {}).get("reachability", {}).get("verdict") != "unreachable" for f in partial["findings"])
    off = local.scan(tmp_path, assess=False)
    assert not off["engines"]["taint"] and all("assessment" not in f for f in off["findings"])
