"""Engine agreement as evidence: when several engines report the same weakness on the same line, each other engine's
match is a cited, verified pattern_match evidence item, not only an assumption."""
from cataphract_engine import local

APP = '''from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''


def test_corroborating_engines_become_verified_evidence(tmp_path):
    (tmp_path / "app.py").write_text(APP)
    res = local.scan(tmp_path)
    f = next(x for x in res["findings"] if "taint" in (x.get("engines") or []) and len(x.get("engines") or []) > 1)
    others = [c["engine"] for c in f["corroborated_by"]]
    assert others and "taint" not in others
    from cataphract_engine.assessment import assess_findings
    from cataphract_engine.pyindex import PyIndex
    texts = {"app.py": APP}
    a = next(x for x in assess_findings([f], texts, PyIndex(texts)) if x.get("evidence"))
    ev = a["evidence"]
    corro = [e for e in ev if e["kind"] == "pattern_match" and "independently matches" in e["claim"]]
    assert len(corro) == len(others) and all(e["verified"] for e in corro)


def test_single_engine_findings_have_no_corroboration(tmp_path):
    (tmp_path / "a.py").write_text('TOKEN = "ghp_' + "a" * 36 + '"\n')
    res = local.scan(tmp_path)
    assert res["findings"] and not any(f.get("corroborated_by") for f in res["findings"])
