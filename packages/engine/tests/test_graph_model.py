"""Attack graph (SI-S5, design section 7 C8): every edge has evidence or an inferred reason; no path is proven unless
every step is; the chain_lab canonical path (traversal -> committed signing secret -> forged admin token -> admin) is one
path, a hypothesis before attack-path validation and proven after it; root-cause groups reference, never merge; path
search stays within 2 s on 5 000 nodes."""
import time

from cataphract_engine import graph_model as g

TRAVERSAL = g.weakness("web1", "path", "Path traversal", "high", domain="web", entry={"route": "lab/download", "access": "public"},
                       proven=True, detection=95)
SIGNING = g.weakness("c33", "session", "Hard-coded signing key", "high", code='JWT_SECRET = "lab-chain"', detection=80,
                     location={"file": "chain_lab.py", "line": 33})
SQLI = g.weakness("c103", "sqli", "SQL injection", "high", entry={"route": "/items", "access": "public"}, exploitability="likely",
                  detection=92, location={"file": "chain_lab.py", "line": 103})
PENTEST = [{"id": "path1", "entry": {"finding_id": "web1"}, "steps": [
    {"technique": "T1190", "proven": True, "title": "entry"},
    {"technique": "T1083", "proven": True, "title": "Read 2 application file(s)"},
    {"technique": "T1552.001", "proven": True, "title": "Harvested 3 secret(s)",
     "evidence": {"secrets": [{"name": "JWT_SECRET", "kind": "jwt", "masked": "lab-****"}]}},
    {"technique": "T1606.001", "proven": True, "title": "Forged an administrator token"},
    {"technique": "T1078", "proven": True, "title": "Accessed 1 privileged endpoint(s) as administrator"}]}]


def admin_path(doc):
    return [p for p in doc["paths"] if p["asset"] == "admin_function"]


def test_canonical_chain_is_one_path_hypothesis_before_and_proven_after_validation():
    before = g.build([TRAVERSAL, SIGNING, SQLI])
    [p] = admin_path(before)
    assert p["status"] == "hypothesis" and p["severity"] == "high"          # a hypothesis is never critical
    assert [s["kind"] for s in p["steps"]] == ["entry", "weakness", "capability", "weakness", "capability", "capability", "asset"]
    assert p["findings"] == ["c33", "web1"] or sorted(p["findings"]) == ["c33", "web1"]
    after = g.build([TRAVERSAL, SIGNING, SQLI], proofs=g.proofs_from_pentest(PENTEST))
    [q] = admin_path(after)
    assert q["status"] == "proven" and q["severity"] == "critical" and q["inferred_steps"] == 0


def test_every_edge_has_evidence_or_an_inferred_reason():
    for doc in (g.build([TRAVERSAL, SIGNING, SQLI]), g.build([TRAVERSAL, SIGNING, SQLI], [("web1", "c103")],
                                                               g.proofs_from_pentest(PENTEST))):
        for e in doc["edges"]:
            assert e.get("evidence") or (e.get("inferred") and e.get("reason")), e
            assert not (e["proven"] and e.get("inferred")), e


def test_no_path_is_proven_unless_every_step_is():
    partial = [dict(PENTEST[0], steps=PENTEST[0]["steps"][:3])]          # no forged token: the last steps stay inferred
    doc = g.build([TRAVERSAL, SIGNING, SQLI], proofs=g.proofs_from_pentest(partial))
    for p in doc["paths"]:
        assert (p["status"] == "proven") == (p["inferred_steps"] == 0)
    [p] = admin_path(doc)
    assert p["status"] == "hypothesis"


def test_a_committed_secret_is_never_reached_from_an_entry_directly():
    doc = g.build([g.weakness("s", "secrets", "AWS key", "high", entry={"route": "/x", "access": "public"}, code="AWS_KEY = 'x'")])
    assert not any(e["kind"] == "reaches" for e in doc["edges"]) and doc["paths"] == []


def test_unreached_weaknesses_make_no_path():
    doc = g.build([g.weakness("dead", "sqli", "SQLi in unused code", "high")])
    assert doc["paths"] == [] and any(n["kind"] == "weakness" for n in doc["nodes"])


def test_corroboration_adds_the_code_finding_to_the_web_path():
    doc = g.build([TRAVERSAL, SIGNING, g.weakness("c91", "path", "Traversal in code", "high", entry={"route": "/download", "access": "public"})],
                  [("web1", "c91")])
    assert any(e["kind"] == "corroborates" and e["proven"] for e in doc["edges"])
    [p] = [p for p in admin_path(doc) if "web1" in p["findings"]]
    assert "c91" in p["findings"]
    assert "c91" in g.memberships(doc["paths"])


def test_root_cause_groups_reference_and_never_merge():
    a = g.weakness("f1", "sqli", "a", "high", location={"file": "db.py", "line": 10})
    b = g.weakness("f2", "sqli", "b", "high", location={"file": "db.py", "line": 10})
    c = g.weakness("f3", "xss", "c", "medium", location={"file": "db.py", "line": 11})
    doc = g.build([a, b, c])
    assert doc["groups"] == [{"id": doc["groups"][0]["id"], "file": "db.py", "line": 10, "findings": ["f1", "f2"]}]
    assert len([n for n in doc["nodes"] if n["kind"] == "weakness"]) == 3


def test_deterministic():
    a = g.build([SQLI, SIGNING, TRAVERSAL], proofs=g.proofs_from_pentest(PENTEST))
    b = g.build([TRAVERSAL, SQLI, SIGNING], proofs=g.proofs_from_pentest(PENTEST))
    assert a == b


def test_path_search_on_5000_nodes_within_two_seconds():
    fams = ["sqli", "path", "cmdi", "ssrf", "authz", "xss", "secrets", "session"]
    ws = []
    for i in range(4980):
        fam = fams[i % len(fams)]
        ws.append(g.weakness(f"w{i:05d}", fam, f"w{i}", "high", entry={"route": f"/r{i % 400}", "access": "public"},
                             code=f"KEY_{i} = 'x'" if fam in ("secrets", "session") else "", detection=50 + i % 50))
    t0 = time.perf_counter()
    doc = g.build(ws)
    took = time.perf_counter() - t0
    assert doc["stats"]["nodes"] >= 5000 and doc["paths"]
    assert took <= 2.0, took
