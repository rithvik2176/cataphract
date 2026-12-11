"""A check that did not finish is reported as such, and never makes a finding look fixed or an asset look gone."""
import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import api_keys, config, coverage, findings_index, report, store, verify  # noqa: E402
from app.asm import discovery  # noqa: E402
from app.asm.service import AsmRunner  # noqa: E402
from app.intel import nvd, sca  # noqa: E402
from app.models import ScanConfig  # noqa: E402
from app.monitoring import diff  # noqa: E402
from app.orchestrator import Scan  # noqa: E402
from app.tools import nuclei  # noqa: E402


def finding(cid, owasp="A03", fp=None):
    return {"id": cid, "check_id": cid, "owasp": owasp, "fingerprint": fp or cid.lower(), "status": "confirmed", "severity": "high",
            "title": cid, "url": "https://shop.test/"}


def doc(findings=(), extra=None, modules=None, status="completed"):
    return {"id": "s", "target": "https://shop.test/", "status": status, "findings": list(findings), "extra": extra or {},
            "modules": modules or [{"id": m, "name": m, "status": "completed"} for m in ("A03", "A05")]}


# ------------------------------------------------------------------ Nuclei process
def fake(tmp_path, monkeypatch, body):
    p = tmp_path / "fake.py"
    p.write_text("import json, sys, time\nprint(json.dumps({'template-id': 'x', 'info': {}}), flush=True)\n" + body)
    monkeypatch.setattr(config, "NUCLEI_BIN", f'"{sys.executable}" "{p}"')


@pytest.mark.parametrize("body,timeout,problem", [
    ("sys.exit(2)", 30, "exit code 2"), ("time.sleep(60)", 3, "stopped after 3 seconds"), ("", 30, None)])
def test_nuclei_keeps_matches_and_says_what_went_wrong(tmp_path, monkeypatch, body, timeout, problem):
    fake(tmp_path, monkeypatch, body)
    res, p = asyncio.run(nuclei.run("http://shop.test/", timeout))
    assert [r["template-id"] for r in res] == ["x"]
    assert (problem in p) if problem else p is None


def test_stopping_the_scan_ends_the_nuclei_process(tmp_path, monkeypatch):
    marker = tmp_path / "alive"
    fake(tmp_path, monkeypatch, f"time.sleep(3); open(r'{marker}', 'w').close()")

    async def main():
        t = asyncio.create_task(nuclei.run("http://shop.test/", 60))
        await asyncio.sleep(1.5)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
        await asyncio.sleep(3)
    asyncio.run(main())
    assert not marker.exists()


def test_a_failed_tool_is_on_the_scan(monkeypatch):
    async def failing(*a, **k):
        return [], "Nuclei ended with an error (exit code 2)"
    monkeypatch.setattr(nuclei, "run", failing)
    scan = Scan("https://shop.test/", ScanConfig())
    asyncio.run(scan._nuclei(None))
    d = scan.snapshot()
    assert {"part": "Nuclei", "reason": "Nuclei ended with an error (exit code 2)"} in d["incomplete"]
    assert coverage.tools_completed(d) == set()


# ------------------------------------------------------------------ fixed, only when the check finished
@pytest.mark.parametrize("extra,fixed", [
    ({}, 0), ({"nuclei": {"matches": 0, "complete": False}}, 0), ({"nuclei": {"matches": 0, "complete": True}}, 1), ({"nuclei": {"matches": 0}}, 1)])
def test_a_monitor_closes_nuclei_findings_only_after_a_full_nuclei_run(extra, fixed):
    old = finding("NUCLEI-CVE-2021-41773")
    prev = {u["fingerprint"]: u for u in diff.compute({}, [old], True, {"A03"}, 1.0, "s1")["updates"]}
    r = diff.compute(prev, [], True, {"A03"}, 2.0, "s2", coverage.tools_completed(doc(extra=extra)))
    assert r["counts"]["fixed"] == fixed and r["counts"]["unverified"] == 1 - fixed


@pytest.mark.parametrize("cid,owasp", [("NUCLEI-git-config", "A02"), ("A05-DOM-XSS", "A05"), ("A07-TOKEN-IN-STORAGE", "A07")])
def test_supplementary_findings_are_not_retested_in_isolation(cid, owasp):
    with pytest.raises(HTTPException) as e:
        verify.retest_config({"kind": "web", "config": {}}, finding(cid, owasp))
    assert e.value.status_code == 400 and "new scan" in e.value.detail


def test_browser_check_ids_match_the_browser_module():
    import re
    src = (Path(coverage.__file__).parent / "browser.py").read_text(encoding="utf-8")
    assert set(re.findall(r'"((?:A\d\d|RECON)-[A-Z-]+)"', src)) == coverage.BROWSER_CHECKS


# ------------------------------------------------------------------ gate and reports
def test_the_gate_lists_incomplete_checks_and_counts_only_real_fixes():
    base = doc([finding("A03-X"), finding("A05-Y", "A05"), finding("NUCLEI-z")])
    now = doc(extra={"incomplete": [{"part": "Nuclei", "reason": "Nuclei could not start"}]},
              modules=[{"id": "A03", "name": "Supply chain", "status": "completed"},
                       {"id": "A05", "name": "Injection", "status": "partial", "error": "Request budget exhausted"}])
    r = api_keys.evaluate(now, "high", base)
    assert r["passed"] and r["resolved"] == 1
    assert [i["part"] for i in r["incomplete"]] == ["A05 Injection", "Nuclei"]
    md = api_keys.comment_markdown(r, "https://x/#/scan/s")
    assert "Not completed" in md and "Nuclei could not start" in md
    run = json.loads(report.to_sarif(now))["runs"][0]
    assert len(run["invocations"][0]["toolExecutionNotifications"]) == 2
    assert "Not completed" not in api_keys.comment_markdown(api_keys.evaluate(doc(), "high"), "x")


def test_the_html_report_lists_incomplete_checks():
    scan = Scan("https://shop.test/", ScanConfig())
    scan.status = "completed"
    assert "Not completed." not in report.to_html(scan.snapshot())
    coverage.note(scan.extra, "Nuclei", "<b>broke</b>")
    html = report.to_html(scan.snapshot())
    assert "Not completed." in html and "&lt;b&gt;broke" in html


# ------------------------------------------------------------------ feeds
def test_nvd_outage_is_not_an_empty_answer():
    store.init()
    failed = []

    async def main():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as c:
            return await nvd.suspected_for({"server": "Apache/2.4.48 (Unix)"}, c, failed=failed)
    assert asyncio.run(main()) == [] and len(failed) == 1 and "2.4.48" in failed[0]


def test_missing_advisory_details_are_stated():
    dep = {"ecosystem": "PyPI", "name": "x", "version": "1.0", "file": "requirements.txt", "line": 1, "direct": True}
    f = sca.build_findings([dep], [["GHSA-1", "GHSA-2"]], {"GHSA-1": {"id": "GHSA-1"}}, {"py": "", "js": ""})[0]
    assert "Details of 1 of them could not be loaded" in f["description"]
    assert sca.missing_advisories([["GHSA-1", "GHSA-2"]], {"GHSA-1": {}})[0]["reason"].startswith("1 could not")
    assert sca.missing_advisories([["GHSA-1"]], {"GHSA-1": {}}) == []


def test_a_partial_dependency_scan_closes_nothing():
    store.init()
    org, repo = store.new_id("org"), store.new_id("rep")
    f = {**finding("SCA-VULN-DEP"), "parameter": "x@1.0", "evidence": {}}
    open_n = lambda: store.q("SELECT COUNT(*) AS n FROM findings WHERE org_id=? AND status='open'", (org,), one=True)["n"]  # noqa: E731
    findings_index.ingest_deps(org, repo, [f], "d1", "dep_scan")
    findings_index.ingest_deps(org, repo, [], "d2", "dep_scan", complete=False)
    assert open_n() == 1
    findings_index.ingest_deps(org, repo, [], "d3", "dep_scan")
    assert open_n() == 0


# ------------------------------------------------------------------ discovery
def test_a_failed_source_does_not_make_assets_gone(monkeypatch):
    store.init()
    org, did = store.new_id("org"), store.new_id("dom")
    dom = {"id": did, "org_id": org, "domain": "example.com"}

    class Resolver:
        def cname(self, n):
            return []

        def addresses(self, n):
            if n in ("example.com", "api.example.com"):
                return ["93.184.215.14"]
            raise LookupError("nxdomain")

    async def up(domain):
        return ["api.example.com"]

    async def down(domain):
        raise discovery.SourceUnavailable("crt.sh answered HTTP 502")

    async def empty(domain):
        return []

    async def closed(ip, port):
        return False

    def run(ct):
        d = discovery.Discovery("example.com", {"use_ct": True, "use_wordlist": False}, lambda m: None, resolver=Resolver(), ct=ct,
                                port_probe=closed, fingerprint=None, cert_fetch=lambda *a: None)
        return AsmRunner()._persist(dom, asyncio.run(d.run()), lambda m: None)[0]
    state = lambda: store.q("SELECT status FROM asm_assets WHERE domain_id=? AND value='api.example.com'", (did,), one=True)["status"]  # noqa: E731
    assert run(up)["incomplete"] == [] and state() == "active"
    s = run(down)
    assert s["gone_assets"] == 0 and "502" in s["incomplete"][0]["reason"] and state() == "active"
    assert run(empty)["gone_assets"] == 1 and state() == "gone"


@pytest.mark.parametrize("resp", [httpx.Response(502), httpx.Response(200, text="<html>busy</html>")])
def test_crtsh_failures_are_raised(monkeypatch, resp):
    real = httpx.AsyncClient
    monkeypatch.setattr(discovery.httpx, "AsyncClient", lambda **k: real(transport=httpx.MockTransport(lambda r: resp)))
    with pytest.raises(discovery.SourceUnavailable):
        asyncio.run(discovery.ct_names("example.com"))
