"""CI gate pull-request comment: new-vs-baseline findings and Markdown that scanned sites can't abuse."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import api_keys, db, store  # noqa: E402


def f(fid, sev, fp, title="Issue", status="confirmed"):
    return {"id": fid, "severity": sev, "fingerprint": fp, "title": title, "url": "https://shop.test/x", "status": status,
            "owasp": "A05"}


def test_new_findings_are_compared_with_the_previous_scan_of_the_same_asset():
    store.init()
    org, asset = store.new_id("org"), store.new_id("ast")
    t = time.time()
    old = {"id": store.new_id("scn"), "org_id": org, "asset_id": asset, "status": "completed", "created": t - 100, "target": "https://shop.test/",
           "findings": [f("a", "high", "fp-a"), f("b", "medium", "fp-b")], "summary": {},
           "modules": [{"id": "A05", "name": "Injection", "status": "completed"}]}
    retest = {**old, "id": store.new_id("scn"), "created": t - 50, "findings": []}   # a single-finding retest is never the baseline
    cur = {**old, "id": store.new_id("scn"), "created": t, "findings": [f("a2", "high", "fp-a"), f("c", "critical", "fp-c"), f("d", "low", "fp-d")]}
    for d in (old, retest, cur):
        db.save(d)
    store.x("""INSERT INTO finding_verifications (id, org_id, scan_id, finding_id, fingerprint, retest_scan_id, status, created)
               VALUES (?,?,?,?,?,?,?,?)""", (store.new_id("ver"), org, old["id"], "a", "fp-a", retest["id"], "completed", t))
    base = api_keys.baseline(org, cur)
    assert base["id"] == old["id"]
    r = api_keys.evaluate(cur, "high", base)
    assert [x["id"] for x in r["new"]] == ["c", "d"] and r["resolved"] == 1 and r["passed"] is False
    md = api_keys.comment_markdown(r, "https://app.test/#/scan/x")
    assert md.startswith(api_keys.COMMENT_MARKER) and "2 new · 1 no longer found" in md and "❌" in md


def test_comment_escapes_hostile_finding_text():
    r = api_keys.evaluate({"id": "s1", "status": "completed", "findings": [
        f("x", "critical", "fp", title="Reflected XSS <img src=x onerror=alert(1)> | @everyone [click](https://evil.test) `code`")]}, "high")
    md = api_keys.comment_markdown(r, "https://app.test/#/scan/s1")
    row = [line for line in md.splitlines() if line.startswith("| critical")][0]
    assert "<img" not in row and "&lt;img" in row
    assert "@everyone" not in row and "@​everyone" in row
    assert "](https://evil.test)" not in row and row.count(" | ") == 2    # the pipe in the title can't add a column
    assert "\\`code\\`" in row


def test_passing_and_running_states():
    ok = api_keys.evaluate({"id": "s", "status": "completed", "findings": [f("l", "low", "fp")]}, "high")
    assert "✅" in api_keys.comment_markdown(ok, "u") and "1 low" in api_keys.comment_markdown(ok, "u")
    run = api_keys.evaluate({"id": "s", "status": "running", "findings": []}, "high")
    assert "Still running" in api_keys.comment_markdown(run, "u")
