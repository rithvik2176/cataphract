"""Nuclei integration: safe command line, JSONL normalization, scope filtering, plan gating (with a stand-in binary)."""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config  # noqa: E402
from app.tools import nuclei  # noqa: E402

FAKE = r'''
import json, sys
open(sys.argv[1], "w").write(json.dumps(sys.argv[2:]))
target = sys.argv[sys.argv.index("-u") + 1]
host = target.split("//")[1].split("/")[0]
rows = [
  {"template-id": "git-config", "info": {"name": "Git Config File Exposure", "severity": "medium", "tags": ["exposure", "config", "git"],
   "classification": {"cwe-id": ["cwe-200"]}, "reference": ["https://example.test/git"]}, "matched-at": target + ".git/config",
   "request": "GET /.git/config HTTP/1.1", "response": "[core]"},
  {"template-id": "CVE-2021-41773", "info": {"name": "Apache 2.4.49 Path Traversal", "severity": "high", "tags": "cve,cve2021,apache,lfi",
   "classification": {"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"]}}, "matched-at": target + "cgi-bin/x"},
  {"template-id": "tech-detect", "info": {"name": "Wappalyzer Technology Detection", "severity": "info", "tags": ["tech"]},
   "matched-at": target, "matcher-name": "nginx"},
  {"template-id": "other-host", "info": {"name": "Off-scope", "severity": "high", "tags": ["exposure"]}, "matched-at": "http://evil.test/x"},
]
print("[INF] banner line that is not JSON")
for r in rows: print(json.dumps(r))
'''


def test_command_line_is_scoped_and_non_intrusive(tmp_path, monkeypatch):
    fake, argfile = tmp_path / "fake_nuclei.py", tmp_path / "args.json"
    fake.write_text(FAKE)
    monkeypatch.setattr(config, "NUCLEI_BIN", f'"{sys.executable}" "{fake}" "{argfile}"')
    res, problem = asyncio.run(nuclei.run("http://shop.example.test/", timeout_s=60))
    assert problem is None
    args = json.loads(argfile.read_text())
    for flag in ("-no-interactsh", "-duc", "-disable-redirects", "-jsonl"):
        assert flag in args
    et = args[args.index("-etags") + 1].split(",")
    assert {"intrusive", "dos", "fuzz", "bruteforce", "oast"} <= set(et)
    assert args[args.index("-u") + 1] == "http://shop.example.test/"
    assert len(res) == 4                                   # non-JSON banner lines are ignored
    f = nuclei.to_findings(res, "shop.example.test")
    by = {x["check_id"]: x for x in f}
    assert "NUCLEI-other-host" not in by                  # matches outside the scanned host are dropped
    cve = by["NUCLEI-CVE-2021-41773"]
    assert cve["status"] == "potential" and cve["owasp"] == "A03" and "CVE-2021-41773" in cve["title"] and cve["cwe"] == "CWE-22"
    assert "not independently verified" in cve["description"]
    assert by["NUCLEI-git-config"]["owasp"] == "A02" and by["NUCLEI-git-config"]["evidence"]["request"].startswith("GET /.git/config")
    assert by["NUCLEI-tech-detect"]["status"] == "informational"


def test_missing_binary_is_harmless(monkeypatch):
    monkeypatch.setattr(config, "NUCLEI_BIN", "definitely-not-installed-nuclei")
    logs = []
    assert asyncio.run(nuclei.run("http://x.test/", 5, log=lambda m, lvl="info": logs.append(m))) == ([], "Nuclei could not start")
    assert logs and "could not start" in logs[0]


def test_gate_adds_nuclei_only_when_installed_and_entitled(monkeypatch):
    import time
    from app import entitlements, store
    from app.models import ScanConfig
    from app.scan_gate import plan_scan
    monkeypatch.setattr(config, "BILLING", True)
    store.init()

    def org(plan=None):
        o = store.new_id("org")
        store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (o, "N", time.time(), "{}"))
        if plan:
            entitlements.set_subscription(o, plan, "active", provider="manual")
        return o
    monkeypatch.setattr(config, "NUCLEI_BIN", "")
    assert plan_scan(org("web:essential"), ScanConfig(), "advanced")["tools"] == []
    monkeypatch.setattr(config, "NUCLEI_BIN", "nuclei")
    assert plan_scan(org("web:essential"), ScanConfig(), "advanced")["tools"] == ["nuclei"]
    assert plan_scan(org(), ScanConfig(), "basic")["tools"] == []          # Free / Basic never runs third-party templates
