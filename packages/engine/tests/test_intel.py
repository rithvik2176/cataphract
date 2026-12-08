"""Security-intelligence foundations in the engine (SI-S0): the record schema, the evidence adapters for every finding
shape, locator verification, and the taint tracer now living in the engine. No server needed."""
import json

import pytest

from cataphract_engine import code_findings, evidence, intel_schema as s
from cataphract_engine.pyindex import PyIndex

APP = '''from flask import Flask, request
import sqlite3

app = Flask(__name__)
db = sqlite3.connect("x.db")


def run(sql):
    return db.execute(sql).fetchall()


@app.route("/items")
def items():
    q = request.args.get("q", "")
    return {"rows": run(f"SELECT * FROM items WHERE name = '{q}'")}
'''


def taint_finding(texts):
    hits = PyIndex(texts).trace_all()
    out = code_findings.merge([code_findings.from_taint(hits)])
    assert out, "the fixture must produce a taint finding"
    return out[0]


# ------------------------------------------------------------------------------------------------ schema
def test_locator_requires_its_kind_fields():
    with pytest.raises(ValueError):
        s.Locator("code", file="a.py")
    with pytest.raises(ValueError):
        s.Locator("code", file="a.py", start=5, end=3)
    with pytest.raises(ValueError):
        s.Locator("http")
    with pytest.raises(ValueError):
        s.Locator("external", source="osv")
    with pytest.raises(ValueError):
        s.Locator("telepathy", file="a.py", start=1)


def test_evidence_validation_and_round_trip():
    loc = s.Locator("code", file="a.py", start=3, end=3, excerpt_sha256=s.excerpt_sha256("x = 1"))
    e = s.Evidence("sink", "  Reaches   a sink ", loc, "deterministic", "taint", finding_ref="fp1", excerpt="x = 1")
    assert e.claim == "Reaches a sink" and e.id.startswith("ev_")
    assert s.Evidence.from_dict(json.loads(json.dumps(e.to_dict()))).to_dict() == e.to_dict()
    assert s.Evidence("sink", "Reaches a sink", loc, "deterministic", "taint", finding_ref="fp1").id == e.id  # content identity
    with pytest.raises(ValueError):
        s.Evidence("hunch", "x", loc, "deterministic", "taint")
    with pytest.raises(ValueError):
        s.Evidence("sink", "x", loc, "oracle", "taint")
    with pytest.raises(ValueError):
        s.Evidence("sink", "   ", loc, "deterministic", "taint")
    with pytest.raises(ValueError):
        s.Evidence("credential", "a key", loc, "deterministic", "secrets", excerpt="KEY=abc")
    long = s.Evidence("sink", "y" * 400, loc, "deterministic", "taint")
    assert len(long.claim) == s.MAX_CLAIM
    many = s.Evidence("sink", "z", loc, "deterministic", "taint", excerpt="\n".join(str(i) for i in range(40)))
    assert len(many.excerpt.split("\n")) == s.MAX_EXCERPT_LINES


def test_excerpt_hash_ignores_line_endings_and_trailing_space():
    assert s.excerpt_sha256("a = 1  \r\nb = 2\r\n") == s.excerpt_sha256("a = 1\nb = 2")
    assert s.excerpt_sha256("a = 1") != s.excerpt_sha256("a = 2")


def test_demoting_verdicts_need_positive_evidence():
    s.Reachability("unknown")
    with pytest.raises(ValueError):
        s.Reachability("unreachable")
    with pytest.raises(ValueError):
        s.Reachability("test_only")
    assert s.Reachability("unreachable", witness=["ev_1"]).verdict == "unreachable"
    with pytest.raises(ValueError):
        s.Exploitability("likely")          # a verdict names the decision-table row that produced it
    s.Exploitability("likely", rule="exploit-table@v1#2")


def test_graph_edges_carry_evidence_or_a_reason_never_both_never_neither():
    s.GraphEdge("a", "b", "reaches", evidence=["ev_1"])
    s.GraphEdge("a", "b", "enables", inferred={"reason": "victim must click", "produced_by": "rule"})
    for bad in (dict(), dict(evidence=["ev_1"], inferred={"reason": "x"}), dict(inferred={"produced_by": "llm"})):
        with pytest.raises(ValueError):
            s.GraphEdge("a", "b", "reaches", **bad)
    with pytest.raises(ValueError):
        s.AttackPath("p1", "t", [], [], "probably", "high", 0.5)


def test_confidence_bands_and_legacy_mapping():
    c = s.Confidence(90, 40).to_dict()
    assert (c["detection_band"], c["assessment_band"], c["legacy"]) == ("high", "low", "certain")
    assert s.legacy_confidence(70) == "firm" and s.legacy_confidence(10) == "tentative"
    with pytest.raises(ValueError):
        s.Confidence(101, 0)
    with pytest.raises(ValueError):
        s.Priority(120, "P1")
    with pytest.raises(ValueError):
        s.Priority(50, "P0")


# ------------------------------------------------------------------------------------------------ code evidence
def test_taint_trace_becomes_a_linked_verified_chain():
    texts = {"app.py": APP}
    f = taint_finding(texts)
    b = evidence.for_finding(f, texts=texts)
    kinds = [e.kind for e in b.evidence]
    assert kinds[0] == "source" and kinds[-1] == "sink" and "call_edge" in kinds
    assert all(e.verified and e.produced_by == "deterministic" for e in b.evidence)
    for prev, cur in zip(b.evidence, b.evidence[1:]):   # each step derives from the one before it
        assert cur.derived_from == [prev.id]
    sink = b.evidence[-1]
    assert sink.locator.file == "app.py" and "db.execute" in sink.excerpt
    assert evidence.verify_code(sink, texts)
    assert not evidence.verify_code(sink, {"app.py": APP.replace("return db.execute(sql)", "return db.execute(sql, ())")})
    assert any(m.what == "Runtime proof" for m in b.missing)


def test_same_input_same_evidence_ids():
    texts = {"app.py": APP}
    a = evidence.for_finding(taint_finding(texts), texts=texts).to_dict()
    b = evidence.for_finding(taint_finding(texts), texts=texts).to_dict()
    assert a == b


def test_without_the_tree_nothing_is_verified():
    texts = {"app.py": APP}
    b = evidence.for_finding(taint_finding(texts))
    assert b.evidence and not any(e.verified for e in b.evidence)


def test_rule_match_records_what_is_missing():
    from cataphract_engine import sast
    texts = {"db.py": 'cur.execute("SELECT * FROM t WHERE id = %s" % uid)\n'}
    f = code_findings.merge([sast.scan(texts)])[0]
    b = evidence.for_finding(f, texts=texts)
    assert [e.kind for e in b.evidence] == ["pattern_match"] and b.evidence[0].verified
    assert {m.what for m in b.missing} >= {"A data flow from attacker-controlled input to this line", "Runtime proof"}


def test_structural_rule_locations_verify():
    from cataphract_engine import sast
    text = ('from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n'
            '@app.route("/a")\n@login_required\ndef a():\n    return 1\n\n'
            '@app.route("/b")\n@login_required\ndef b():\n    return 1\n\n'
            '@app.route("/admin/export")\ndef export():\n    return 1\n')
    texts = {"app.py": text}
    f = next(x for x in sast.scan(texts) if x["rule"] == "route-missing-auth")
    f = code_findings.merge([[f]])[0]
    assert all(e.verified for e in evidence.for_finding(f, texts=texts).evidence)


def test_secrets_never_leave_the_line():
    from cataphract_engine import secrets_scan
    key = "AKIA" + "QWERTYUIOPASDFGH"
    texts = {"settings.py": f'AWS_KEY = "{key}"\n'}
    f = code_findings.merge([secrets_scan.scan_text(texts["settings.py"], "settings.py")])[0]
    b = evidence.for_finding(f, texts=texts)
    [e] = b.evidence
    assert e.kind == "credential" and e.excerpt is None and e.locator.excerpt_sha256 is None and e.verified
    assert key not in json.dumps(b.to_dict())
    assert any("still valid" in m.what for m in b.missing)


def test_excerpts_are_redacted():
    from cataphract_engine import sast
    key = "AKIA" + "ZXCVBNMASDFGHJKL"
    texts = {"auth.py": f'SESSION_SECRET = "acme-shop-dev-signing-key-2024"  # old key {key}\n'}
    f = code_findings.merge([sast.scan(texts)])[0]
    b = evidence.for_finding(f, texts=texts)
    assert key not in json.dumps(b.to_dict())


# ------------------------------------------------------------------------------------------------ other shapes
DEP = {"check_id": "SCA-VULN-DEP", "fingerprint": "sca|PyPI|jinja2|requirements.txt", "parameter": "jinja2@2.10",
       "status": "confirmed", "severity": "high", "intel": {"reachable": True},
       "evidence": {"file": "requirements.txt", "line": 2, "direct": True,
                    "advisories": [{"id": "GHSA-462w-v97r-4m45", "summary": "Sandbox escape"}, {"id": "PYSEC-2019-217"}]}}
WEB = {"check_id": "A05-SQLI-ERROR", "fingerprint": "abc", "status": "confirmed", "title": "SQL injection",
       "url": "https://shop.example/product?id=1",
       "evidence": {"url": "https://shop.example/product?id=1%27", "request": "GET /product?id=1%27 HTTP/1.1\nHost: shop.example",
                    "response": "HTTP/1.1 500\n\n", "match": "sqlite3.OperationalError near AKIA" + "QWERTYUIOPASDFGH",
                    "reproduced": True}}
SIM = {"check_id": "SIM-IDOR-CONFIRMED", "fingerprint": "sim1", "status": "confirmed", "url": "https://shop.example/orders/2",
       "evidence": {"detail": "bob read alice's order", "probes": [
           {"label": "owner", "method": "GET", "url": "https://shop.example/orders/2", "identity": "alice", "status": 200, "length": 900},
           {"label": "other user", "method": "GET", "url": "https://shop.example/orders/2", "identity": "bob", "status": 200, "length": 900}]}}
CLOUD = {"check_id": "AWS-S3-PUBLIC", "fingerprint": "c1", "service": "s3", "resource": "arn:aws:s3:::backups",
         "title": "Bucket is public", "status": "confirmed", "evidence": {"api": "s3:GetBucketPolicyStatus"}}


def test_every_finding_shape_produces_evidence():
    assert [evidence.shape_of(x) for x in (DEP, WEB, SIM, CLOUD)] == ["dep", "web", "simulation", "cloud"]
    for f in (DEP, WEB, SIM, CLOUD):
        b = evidence.for_finding(f, texts={"requirements.txt": "flask==2.0\njinja2==2.10\n"}, scan_id="scan1", assessment_id="a1")
        assert b.evidence, f["check_id"]
        assert all(e.locator for e in b.evidence)


def test_dependency_evidence():
    b = evidence.for_finding(DEP, texts={"requirements.txt": "flask==2.0\njinja2==2.10\n"})
    decl, *advs = b.evidence
    assert decl.kind == "config" and decl.verified and decl.locator.start == 2
    assert [a.locator.ref for a in advs] == ["GHSA-462w-v97r-4m45", "PYSEC-2019-217"]
    assert all(a.produced_by == "external" and a.derived_from == [decl.id] for a in advs)
    assert any("vulnerable functions" in m.what for m in b.missing)


def test_web_evidence_hashes_the_exchange_and_redacts():
    b = evidence.for_finding(WEB, scan_id="scan1")
    [e] = b.evidence
    assert e.locator.kind == "http" and e.locator.method == "GET" and len(e.locator.request_sha256) == 64 and e.verified
    assert "QWERTYUIOPASDFGH" not in json.dumps(b.to_dict())
    assert any(a.effect == "raises" for a in b.assumptions)        # reproduced on replay


def test_simulation_probes_chain_in_order():
    b = evidence.for_finding(SIM, scan_id="scan1")
    assert [e.engine for e in b.evidence] == ["simulation", "simulation"]
    assert b.evidence[1].derived_from == [b.evidence[0].id] and "as bob" in b.evidence[1].claim


def test_path_steps_not_attempted_are_not_evidence_and_llm_notes_are_never_verified():
    assert evidence.for_path_step({"title": "Forge token", "attempted": False, "proven": False}, "pt1", "https://x") is None
    st = evidence.for_path_step({"title": "Read config", "attempted": True, "proven": True,
                                 "evidence": {"url": "https://x/download?file=../config.py"}}, "pt1")
    assert st.verified and st.engine == "pentest"
    texts = {"app.py": APP}
    code_ev = evidence.for_finding(taint_finding(texts), texts=texts).evidence
    note = evidence.llm_note("The helper run() executes whatever SQL it is given.", code_ev[-1:], "fp", "claude")
    assert note.produced_by == "llm" and not note.verified and note.derived_from == [code_ev[-1].id]
    with pytest.raises(ValueError):
        evidence.llm_note("Trust me.", [], "fp", "claude")
