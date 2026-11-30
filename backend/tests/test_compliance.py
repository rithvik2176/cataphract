"""Compliance evidence: control status from latest assessments; never claims certification."""
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import compliance, db, store  # noqa: E402


def setup():
    store.init()
    org = store.new_id("org")
    db.save({"id": store.new_id("scn"), "target": "https://shop.test/", "status": "completed", "created": time.time(), "org_id": org,
             "asset_id": store.new_id("ast"), "kind": "web", "summary": {},
             "modules": [{"id": m, "status": "completed"} for m in ("A01", "A02", "A05", "A07")],
             "findings": [{"id": "1", "owasp": "A05", "severity": "critical", "status": "confirmed", "title": "SQL injection"},
                          {"id": "2", "owasp": "A02", "severity": "low", "status": "informational", "title": "info only"}]})
    store.x("INSERT INTO cloud_assessments (id, org_id, asset_id, status, categories, created, finished, doc) VALUES (?,?,?,?,?,?,?,?)",
            (store.new_id("cla"), org, store.new_id("ast"), "completed", "[]", time.time(), time.time(),
             json.dumps({"findings": [{"check_id": "AWS-CT-NO-MULTIREGION", "service": "cloudtrail", "severity": "high", "title": "No trail"}]})))
    return org


def test_statuses_per_framework():
    org = setup()
    pci = {c["control"]: c for c in compliance.report(org, "pci")["controls"]}
    assert pci["6.2.4"]["status"] == "issues_found" and pci["6.2.4"]["examples"][0]["title"] == "SQL injection"
    assert pci["8"]["status"] == "tested_no_open_issues"            # A07 ran clean
    assert pci["10"]["status"] == "issues_found"                     # cloud logging finding
    assert pci["6.4.3"]["status"] == "not_assessed"                  # A08 never ran: never shown as passing
    r = compliance.report(org, "soc2")
    assert "does not certify" in r["disclaimer"] and sum(r["summary"].values()) == len(r["controls"])
    html = compliance.to_html(r, "Acme <script>")
    assert "does not certify" in html and "<script>" not in html     # escaped
    with pytest.raises(KeyError):
        compliance.report(org, "hipaa")


def test_every_mapped_control_exists_in_its_framework():
    for cat, fws in compliance.MAP.items():
        for fw, ids in fws.items():
            for cid in ids:
                assert cid in compliance.FRAMEWORKS[fw][1], (cat, fw, cid)


def test_check_level_refinements_and_dedup():
    store.init()
    org = store.new_id("org")
    for _ in range(2):
        db.save({"id": store.new_id("scn"), "target": "https://a.test/", "status": "completed", "created": time.time(), "org_id": org,
                 "asset_id": store.new_id("ast"), "kind": "web", "summary": {}, "modules": [{"id": "A04", "status": "completed"}, {"id": "A08", "status": "completed"}],
                 "findings": [{"id": "s", "owasp": "A04", "check_id": "A04-SECRET", "severity": "high", "status": "confirmed", "title": "Exposed secret"},
                              {"id": "c", "owasp": "A08", "check_id": "A08-DESERIAL", "severity": "high", "status": "confirmed", "title": "Serialized cookie"}]})
    pci = {c["control"]: c for c in compliance.report(org, "pci")["controls"]}
    assert pci["4.2.1"]["status"] == "tested_no_open_issues"          # a leaked key is not a transport-encryption failure
    assert pci["8"]["examples"][0]["title"] == "Exposed secret" and pci["8"]["open_issues"] == 2 and pci["8"]["distinct_issues"] == 1
    assert pci["6.4.3"]["status"] == "tested_no_open_issues"          # SRI ran clean; cookie issue is not a payment-script issue
