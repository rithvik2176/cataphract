"""Unified attack graph: evidence on every edge, cross-domain links only on hard facts."""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import assets, db, graph, store  # noqa: E402


def setup(web_ip, inst_ip):
    store.init()
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "G", time.time(), "{}"))
    web = assets.register(org, "u", "website", "Shop", "https://shop.example.test/")
    sid = store.new_id("scn")
    db.save({"id": sid, "target": "https://shop.example.test/", "status": "completed", "created": time.time(), "org_id": org,
             "asset_id": web["id"], "division": "web", "kind": "web", "target_info": {"host": "shop.example.test", "ips": [web_ip]},
             "summary": {}, "findings": [
                 {"id": "f_ssrf", "check_id": "A01-SSRF", "title": "Server-side request forgery", "severity": "high", "status": "confirmed",
                  "url": "https://shop.example.test/preview", "parameter": "url"},
                 {"id": "f_hdr", "check_id": "A02-HSTS", "title": "Missing HSTS", "severity": "low", "status": "confirmed"}]})
    cloud = assets.register(org, "u", "cloud_account", "Prod", "aws:123456789012", meta={"account_id": "123456789012"})
    iarn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
    doc = {"findings": [{"id": "c1", "fingerprint": "c1", "check_id": "AWS-EC2-IMDSV1", "severity": "high", "status": "confirmed"}],
           "inventory": {"instances": [{"id": "i-0abc", "public_ip": inst_ip, "imds_tokens": "optional"}]},
           "paths": [{"id": "p1", "title": "Internet-facing instance i-0abc can read S3 bucket customer-data", "severity": "high",
                      "inferred_steps": 1, "fix_first": "Require IMDSv2 on the instance",
                      "steps": [{"node": "internet", "kind": "internet", "label": "Internet", "evidence": {}, "inferred": False},
                                {"node": iarn, "kind": "ec2_instance", "label": "EC2 i-0abc", "evidence": {"api": "x"}, "inferred": False},
                                {"node": iarn + "#foothold", "kind": "precondition", "label": "foothold", "evidence": {}, "inferred": True},
                                {"node": "arn:aws:iam::123456789012:role/web", "kind": "iam_role", "label": "Instance role web",
                                 "evidence": {"api": "y"}, "inferred": False},
                                {"node": "arn:aws:s3:::customer-data", "kind": "s3_bucket", "label": "S3 bucket customer-data",
                                 "evidence": {"policy": "inline:web/data"}, "inferred": False}]}]}
    store.x("INSERT INTO cloud_assessments (id, org_id, asset_id, status, categories, created, finished, doc) VALUES (?,?,?,?,?,?,?,?)",
            (store.new_id("cla"), org, cloud["id"], "completed", "[]", time.time(), time.time(), json.dumps(doc)))
    return org


def test_cross_domain_path_on_ip_match():
    g = graph.build(setup("54.1.2.3", "54.1.2.3"))
    hosted = [e for e in g["edges"] if e["kind"] == "hosted_on"]
    assert len(hosted) == 1 and hosted[0]["evidence"]["ec2_public_ip"] == "54.1.2.3"
    cross = g["paths"][0]
    assert cross["domains"] == ["web", "cloud"] and "customer-data" in cross["title"]
    labels = [s["label"] for s in cross["steps"]]
    assert labels[0].startswith("SSRF in Shop") and "i-0abc" in labels[1] and labels[-1] == "S3 bucket customer-data"
    meta = cross["steps"][2]
    assert meta["inferred"] and not meta["proven"] and cross["status"] == "partially inferred"
    for e in g["edges"]:                                   # every edge is evidenced or explicitly inferred
        assert e.get("evidence") or e.get("inferred")
    web = next(n for n in g["nodes"] if n["kind"] == "website")
    assert 0 < web["risk"] <= 100 and web["open_findings"] == 2


def test_no_link_without_hard_evidence_and_plan_gate():
    g = graph.build(setup("54.1.2.3", "3.3.3.3"))
    assert not [e for e in g["edges"] if e["kind"] == "hosted_on"] and g["cross_domain_paths"] == 0
    g2 = graph.build(setup("54.1.2.3", "54.1.2.3"), cross_domain=False)
    assert g2["cross_domain_paths"] == 0 and not [e for e in g2["edges"] if e["kind"] == "hosted_on"]
    assert any(p["domains"] == ["cloud"] for p in g2["paths"])     # per-division paths still shown


def test_risk_cannot_be_inflated_by_repetition():
    one = [{"severity": "high", "status": "confirmed"}]
    many = one * 50
    assert graph.risk(many) - graph.risk(one) < 19 and graph.risk(many) <= 100        # breadth term is capped
    assert graph.risk([{"severity": "high", "status": "potential"}]) < graph.risk(one)
