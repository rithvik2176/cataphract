"""Unit tests for vulnerability intelligence: manifest parsing, prioritization, feeds and KEV alerts."""
import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import intel, store  # noqa: E402
from app.intel import feeds, sca, service  # noqa: E402
from app.intel.priority import prioritize  # noqa: E402


def run(c):
    return asyncio.run(c)


# ------------------------------------------------------------------ parsers
def test_requirements_pins_and_unpinned():
    deps, unpinned = sca.parse_requirements("Jinja2==2.10\nrequests[socks] == 2.19.0  # c\n# x\n-r other.txt\nflask>=2\n", "requirements.txt")
    assert [(d["name"], d["version"], d["line"]) for d in deps] == [("jinja2", "2.10", 1), ("requests", "2.19.0", 2)]
    assert unpinned[0]["name"] == "flask" and unpinned[0]["line"] == 5


def test_package_lock_v3_and_v1():
    v3 = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/lodash": {"version": "4.17.15"},
                                                        "node_modules/a/node_modules/@scope/b": {"version": "1.0.0"}}}, indent=1)
    deps = sca.parse_package_lock(v3, "package-lock.json")
    assert {(d["name"], d["version"]) for d in deps} == {("lodash", "4.17.15"), ("@scope/b", "1.0.0")}
    assert all(d["line"] > 0 for d in deps)
    v1 = json.dumps({"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert {(d["name"], d["version"]) for d in sca.parse_package_lock(v1, "p")} == {("a", "1.0.0"), ("b", "2.0.0")}


def test_other_ecosystems():
    yarn = '# yarn\n\n"lodash@^4.17.0", lodash@^4.17.15:\n  version "4.17.15"\n  resolved "x"\n\n"@babel/core@^7.0.0":\n  version "7.1.0"\n'
    assert {(d["name"], d["version"]) for d in sca.parse_yarn_lock(yarn, "yarn.lock")} == {("lodash", "4.17.15"), ("@babel/core", "7.1.0")}
    gomod = "module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n\tgolang.org/x/net v0.0.1 // indirect\n)\nrequire github.com/a/b v2.0.0+incompatible\n"
    g = sca.parse_go_mod(gomod, "go.mod")
    assert [(d["name"], d["version"], d["direct"]) for d in g] == [("github.com/gin-gonic/gin", "1.6.0", True),
                                                                   ("golang.org/x/net", "0.0.1", False), ("github.com/a/b", "2.0.0", True)]
    gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n      actionpack (= 6.0.0)\n    nokogiri (1.10.4-x86_64-linux)\n\nPLATFORMS\n"
    assert [(d["name"], d["version"]) for d in sca.parse_gemfile_lock(gem, "Gemfile.lock")] == [("rails", "6.0.0"), ("nokogiri", "1.10.4")]
    cargo = '[[package]]\nname = "serde"\nversion = "1.0.100"\n\n[[package]]\nname = "tokio"\nversion = "0.2.0"\n'
    assert [(d["name"], d["version"], d["line"]) for d in sca._toml_packages(cargo, "Cargo.lock", "crates.io")] == [("serde", "1.0.100", 2), ("tokio", "0.2.0", 6)]
    comp = json.dumps({"packages": [{"name": "laravel/framework", "version": "v8.0.0"}]})
    assert sca.parse_composer_lock(comp, "composer.lock")[0]["version"] == "8.0.0"


def test_collect_and_reachability(tmp_path):
    (tmp_path / "requirements.txt").write_text("jinja2==2.10\nrequests==2.19.0\n")
    (tmp_path / "app.py").write_text("from jinja2 import Template\n")
    web = tmp_path / "web"
    web.mkdir()
    (web / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4"}}))
    (web / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/lodash": {"version": "4.17.15"}, "node_modules/minimist": {"version": "1.2.0"}}}))
    (web / "index.js").write_text("const _ = require('lodash')\n")
    nm = tmp_path / "node_modules" / "evil"
    nm.mkdir(parents=True)
    (nm / "requirements.txt").write_text("ignored==1.0\n")
    inv = sca.collect(tmp_path)
    names = {d["name"]: d for d in inv["deps"]}
    assert set(names) == {"jinja2", "requests", "lodash", "minimist"}  # node_modules skipped
    code = sca._code_index(tmp_path)
    assert sca.reachable(names["jinja2"], code) is True
    assert sca.reachable(names["requests"], code) is False
    assert sca.reachable(names["lodash"], code) is True
    assert sca.reachable(names["minimist"], code) is None  # transitive: no claim either way


def test_fixed_version_selection():
    adv = {"affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"},
                         "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.10.1"}, {"introduced": "3.0"}, {"fixed": "3.1.4"}]}]}]}
    dep = {"ecosystem": "PyPI", "name": "jinja2", "version": "2.10"}
    fixes = sca._fixed_versions(adv, dep)
    assert fixes == ["2.10.1", "3.1.4"]
    assert sca._best_fix(fixes, "2.10") == "2.10.1"
    assert sca._best_fix(fixes, "3.0.1") == "3.1.4"


def test_upgrade_target_clears_every_advisory():
    def adv(vid, fixed):
        return {"id": vid, "aliases": [f"CVE-2020-{vid[-4:]}"], "affected": [{"package": {"ecosystem": "npm", "name": "minimist"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}
    dep = {"ecosystem": "npm", "name": "minimist", "version": "1.2.0", "file": "package-lock.json", "line": 9, "direct": False}
    details = {"GHSA-0001": adv("GHSA-0001", "1.2.3"), "GHSA-0002": adv("GHSA-0002", "1.2.6"), "GHSA-0003": {"id": "GHSA-0003"}}
    (f,) = sca.build_findings([dep], [["GHSA-0001", "GHSA-0002", "GHSA-0003"]], details, {"py": "", "js": ""})
    assert f["evidence"]["fixed_version"] == "1.2.6"  # not 1.2.3, which would leave GHSA-0002 open
    assert "1 of the advisories have no published fix" in f["remediation"]
    assert f["evidence"]["file"] == "package-lock.json" and f["evidence"]["line"] == 9


# ------------------------------------------------------------------ prioritization
def _f(**kw):
    base = {"severity": "high", "status": "confirmed", "confidence": "firm", "cvss_score": 7.5, "cwe": "CWE-1395",
            "evidence": {"cves": ["CVE-2020-0001"]}, "references": [], "title": "t", "description": ""}
    base.update(kw)
    return base


def test_kev_forces_p1_and_reasons_explain():
    kev = {"CVE-2020-0001": {"cve": "CVE-2020-0001", "name": "x", "date_added": "2024-01-01", "due_date": "2024-01-22", "ransomware": True, "action": "patch"}}
    epss = {"CVE-2020-0001": {"cve": "CVE-2020-0001", "epss": 0.5, "percentile": 0.98}}
    p = prioritize(_f(severity="medium", cvss_score=5.0), kev, epss)
    assert p["tier"] == "P1" and p["kev"][0]["cve"] == "CVE-2020-0001"
    assert any("CISA KEV" in r for r in p["reasons"]) and any("ransomware" in r for r in p["reasons"]) and any("EPSS" in r for r in p["reasons"])
    plain = prioritize(_f(severity="medium", cvss_score=5.0), {}, {})
    assert plain["tier"] in ("P3", "P4") and plain["score"] < p["score"]


def test_evidence_weight_and_reachability_and_informational():
    confirmed = prioritize(_f(), {}, {})
    potential = prioritize(_f(status="potential"), {}, {})
    assert potential["score"] < confirmed["score"]
    unreached = prioritize(_f(), {}, {}, reachable=False)
    assert unreached["score"] == pytest.approx(confirmed["score"] * 0.75, abs=0.11)
    info = prioritize(_f(status="informational"), {}, {})
    assert info["tier"] is None and info["score"] == 0
    proven = prioritize(_f(confidence="certain", cwe="CWE-89", evidence={}), {}, {})
    assert any("proven" in r for r in proven["reasons"]) and any("Top 25" in r for r in proven["reasons"])


def test_cves_from_references_and_text():
    p = prioritize(_f(evidence={}, references=["https://nvd.nist.gov/vuln/detail/CVE-2019-10906"], description="also CVE-2018-18074"), {}, {})
    assert p["cves"] == ["CVE-2019-10906", "CVE-2018-18074"]


# ------------------------------------------------------------------ feeds, exposures and alerts
@pytest.fixture()
def db_ready():
    store.init()
    intel.init()
    store.x("DELETE FROM intel_kev")
    store.x("DELETE FROM intel_feeds")


def test_kev_refresh_first_load_then_additions_alert(db_ready, monkeypatch):
    catalog = {"catalogVersion": "1", "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Log4Shell",
         "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "not-a-cve"}]}

    async def fake_get(url, params=None, timeout=30):
        return catalog
    monkeypatch.setattr(feeds, "_get_json", fake_get)
    r = run(feeds.refresh_kev())
    assert r["ok"] and r["first_load"] and r["added"] == [] and r["records"] == 1  # invalid IDs dropped, no alert storm
    assert feeds.kev_lookup(["CVE-2021-44228"])["CVE-2021-44228"]["ransomware"] is True

    org = store.new_id("org")
    feeds.record_exposures(org, "repository", "repo1", [{"cve": "CVE-2099-0001", "title": "Vulnerable dependency: x 1.0", "ref": "deps1", "severity": "high"}])
    sent = []

    async def fake_deliver(org_id, cid, payload, *a):
        sent.append((org_id, cid, payload))
        return {"ok": True}
    from app.monitoring import alerts
    monkeypatch.setattr(alerts, "deliver", fake_deliver)
    monkeypatch.setattr(alerts, "list_channels", lambda o: [{"id": "ch1", "enabled": 1, "events": ["exploited"]},
                                                            {"id": "ch2", "enabled": 1, "events": ["new"]}] if o == org else [])
    catalog["vulnerabilities"].append({"cveID": "CVE-2099-0001", "vendorProject": "X", "product": "x", "vulnerabilityName": "X RCE",
                                       "dateAdded": "2026-11-29", "dueDate": "2026-12-20", "knownRansomwareCampaignUse": "Unknown"})
    r = run(service.refresh(force=True))
    assert r["added"] == ["CVE-2099-0001"] and r["alerts"] == 1
    (o, cid, payload), = sent
    assert o == org and cid == "ch1" and payload["event"] == "intel.kev_added"
    assert payload["cves"][0]["affected"][0]["id"] == "repo1"
    slack = alerts.slack_message(payload) if hasattr(alerts, "slack_message") else None
    assert slack is None or "CVE-2099-0001" in slack["text"]


def test_kev_refresh_failure_keeps_cache(db_ready, monkeypatch):
    async def boom(url, params=None, timeout=30):
        raise ValueError("unexpected KEV format")
    monkeypatch.setattr(feeds, "_get_json", boom)
    r = run(feeds.refresh_kev())
    assert not r["ok"]
    st = feeds.feed_status()["kev"]
    assert st["ok"] is False and "unexpected" in st["error"]


def test_epss_cache_including_misses(db_ready, monkeypatch):
    calls = []

    async def fake_get(url, params=None, timeout=30):
        calls.append(params["cve"])
        return {"data": [{"cve": "CVE-2000-0001", "epss": "0.12", "percentile": "0.9", "date": "2026-11-29"}]}
    monkeypatch.setattr(feeds, "_get_json", fake_get)
    cves = ["CVE-2000-0001", f"CVE-2000-{int(time.time()) % 100000:05d}"]
    store.x("DELETE FROM intel_epss WHERE cve IN (?,?)", cves)
    got = run(feeds.epss_lookup(cves))
    assert set(got) == {"CVE-2000-0001"} and got["CVE-2000-0001"]["epss"] == pytest.approx(0.12)
    run(feeds.epss_lookup(cves))
    assert len(calls) == 1  # both the hit and the miss are cached


def test_rescore_picks_up_new_kev(db_ready):
    f = _f(severity="low", cvss_score=3.0, evidence={"cves": ["CVE-2098-0002"]})
    intel.rescore([f])
    assert f["intel"]["tier"] != "P1"
    store.x("""INSERT INTO intel_kev (cve, vendor, product, name, date_added, due_date, ransomware, action, first_seen)
               VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT (cve) DO NOTHING""",
            ("CVE-2098-0002", "v", "p", "n", "2026-11-29", "2026-12-20", 0, "", time.time()))
    intel.rescore([f])
    assert f["intel"]["tier"] == "P1"
