"""Cloud attack paths: combinations of individually-modest AWS weaknesses that reach data or control of the account.

Every edge carries the API evidence that establishes it. A step that depends on something Cataphract did not observe
(for example "an attacker gets code execution or SSRF on the instance") is included only as an explicitly labelled
*inferred* precondition, never as a fact, and the path says so. Policies are evaluated conservatively: conditions on
Allow statements are not evaluated (such edges are marked conditional) and NotAction/NotResource are not expanded.
"""
from __future__ import annotations

import hashlib
from typing import Dict, List

from .checks import _open_ports, bucket_public, principal_values, statements

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _step(node: str, kind: str, label: str, evidence: Dict, inferred: bool = False) -> Dict:
    return {"node": node, "kind": kind, "label": label, "evidence": evidence, "inferred": inferred}


def _path(title: str, severity: str, steps: List[Dict], impact: str, fix_first: str, finding_fps: List[str]) -> Dict:
    pid = hashlib.sha1(("|".join(s["node"] for s in steps)).encode()).hexdigest()[:12]
    return {"id": pid, "title": title, "severity": severity, "steps": steps, "impact": impact, "fix_first": fix_first,
            "findings": sorted(set(finding_fps)), "inferred_steps": sum(1 for s in steps if s["inferred"])}


def _data_reach(grants, inv: Dict) -> List[Dict]:
    """Data stores a principal can read, with the granting policy statement as evidence."""
    reach = []
    for b in inv.get("buckets", []):
        ev = grants.can("s3:GetObject", f"{b['arn']}/*") or grants.can("s3:GetObject", b["arn"])
        if ev:
            reach.append({"node": b["arn"], "kind": "s3_bucket", "label": f"S3 bucket {b['name']}",
                          "evidence": {"action": "s3:GetObject", "policy": ev["policy"], "statement": ev["statement"],
                                       "conditional": ev["conditional"]}})
    for d in inv.get("rds", []):
        ev = grants.can("rds-db:connect", "*") if d.get("arn") else None
        if ev:
            reach.append({"node": d["arn"], "kind": "rds", "label": f"RDS {d['id']} (IAM database auth)",
                          "evidence": {"action": "rds-db:connect", "policy": ev["policy"], "conditional": ev["conditional"]}})
    return reach


def _fp(findings: List[Dict], check_id: str, resource_contains: str) -> List[str]:
    return [f["fingerprint"] for f in findings if f["check_id"] == check_id and resource_contains in (f["resource"] or "")]


def build(inv: Dict, findings: List[Dict]) -> List[Dict]:
    acct = inv.get("account_id", "")
    paths: List[Dict] = []
    sgs = {g["id"]: g for g in inv.get("security_groups", [])}
    roles_by_arn = {r["arn"]: r for r in inv.get("roles", [])}
    profiles = inv.get("instance_profiles") or {}

    # 1. Internet → public instance → instance role → data / admin
    for i in inv.get("instances", []):
        if not i["public_ip"]:
            continue
        open_rules = [(sid, r) for sid in i["sgs"] if sid in sgs for r in _open_ports(sgs[sid])]
        if not open_rules:
            continue
        iarn = f"arn:aws:ec2:{i['region']}:{acct}:instance/{i['id']}"
        entry = _step(iarn, "ec2_instance", f"EC2 instance {i['id']} reachable from the internet",
                      {"api": "ec2:DescribeInstances + DescribeSecurityGroups", "public_ip": True,
                       "open_rules": [{"security_group": s, **r} for s, r in open_rules[:5]]})
        for role_arn in profiles.get(i["profile"], []) if i["profile"] else []:
            role = roles_by_arn.get(role_arn)
            if not role:
                continue
            imdsv1 = i["imds_enabled"] and i["imds_tokens"] != "required"
            foothold = _step(f"{iarn}#foothold", "precondition",
                             "Attacker obtains the instance role's credentials" + (
                                 " through any SSRF in software on the instance (IMDSv1 answers plain GET requests)" if imdsv1
                                 else " after gaining code execution on the instance (IMDSv2 blocks simple SSRF)"),
                             {"api": "ec2:DescribeInstances", "HttpTokens": i["imds_tokens"],
                              "note": "Requires a vulnerability in the workload; not observed by this assessment."}, inferred=True)
            rstep = _step(role_arn, "iam_role", f"Instance role {role['name']}",
                          {"api": "ec2:DescribeInstances (IamInstanceProfile) + iam:ListInstanceProfiles", "instance_profile": i["profile"]})
            fps = _fp(findings, "AWS-EC2-IMDSV1", i["id"]) + [fp for sid, _ in open_rules for fp in
                                                              _fp(findings, "AWS-EC2-SG-OPEN-ADMIN", sid) + _fp(findings, "AWS-EC2-SG-OPEN-DB", sid)
                                                              + _fp(findings, "AWS-EC2-SG-OPEN-ALL", sid)]
            adm = role["grants"].is_admin()
            if adm:
                paths.append(_path(f"Internet-facing instance {i['id']} runs with an administrator role", "critical",
                                   [_step("internet", "internet", "Internet", {}), entry, foothold, rstep,
                                    _step(f"arn:aws:iam::{acct}:root#admin", "account_admin", "Full control of the AWS account",
                                          {"policy": adm["policy"], "statement": adm["statement"]})],
                                   "One workload vulnerability on this instance gives full control of the account.",
                                   "Replace the instance role's administrator policy with least privilege" + (" and require IMDSv2" if imdsv1 else "") + ".",
                                   fps + _fp(findings, "AWS-IAM-ADMIN-PRINCIPAL", role["name"])))
                continue
            for d in _data_reach(role["grants"], inv):
                sev = "high" if imdsv1 else "medium"
                paths.append(_path(f"Internet-facing instance {i['id']} can read {d['label']}", sev,
                                   [_step("internet", "internet", "Internet", {}), entry, foothold, rstep,
                                    _step(d["node"], d["kind"], d["label"], d["evidence"], inferred=d["evidence"].get("conditional", False))],
                                   f"A single SSRF or RCE on this instance exposes {d['label']}.",
                                   ("Require IMDSv2 on the instance, then " if imdsv1 else "") + "scope the role's data access to what the workload needs.",
                                   fps))

    # 2. Internet → public bucket (direct)
    for b in inv.get("buckets", []):
        pub = bucket_public(b, inv.get("account_bpa"))
        if pub:
            paths.append(_path(f"S3 bucket {b['name']} is readable by anyone", "critical",
                               [_step("internet", "internet", "Internet", {}),
                                _step(b["arn"], "s3_bucket", f"S3 bucket {b['name']}", {"api": "s3:GetBucketAcl/GetBucketPolicy", **pub})],
                               "Objects in the bucket can be downloaded without credentials.",
                               "Enable Block Public Access and remove the public grant.", _fp(findings, "AWS-S3-PUBLIC", b["name"])))

    # 3. Any AWS account → publicly assumable role → admin / data
    for r in inv.get("roles", []):
        public_stmt = next((s for s in statements(r["trust"]) if s.get("Effect") == "Allow" and not s.get("Condition")
                            and ("*" in principal_values(s) or "AWS:*" in principal_values(s))), None)
        if not public_stmt:
            continue
        start = [_step("any-aws-account", "external_principal", "Any AWS account", {}),
                 _step(r["arn"], "iam_role", f"Role {r['name']} (trust policy allows any principal)",
                       {"api": "iam:ListRoles", "statement": public_stmt})]
        fps = _fp(findings, "AWS-IAM-TRUST-PUBLIC", r["name"])
        adm = r["grants"].is_admin()
        if adm:
            paths.append(_path(f"Anyone can assume administrator role {r['name']}", "critical",
                               start + [_step(f"arn:aws:iam::{acct}:root#admin", "account_admin", "Full control of the AWS account",
                                              {"policy": adm["policy"]})],
                               "Any AWS user in the world can take over this account.", "Fix the role's trust policy immediately.", fps))
            continue
        for d in _data_reach(r["grants"], inv):
            paths.append(_path(f"Anyone can assume role {r['name']} and read {d['label']}", "critical",
                               start + [_step(d["node"], d["kind"], d["label"], d["evidence"], inferred=d["evidence"].get("conditional", False))],
                               f"{d['label']} is readable by any AWS account.", "Restrict the role's trust policy.", fps))

    # 4. Internet → public database endpoint
    for d in inv.get("rds", []):
        if not d["public"]:
            continue
        open_db = [(sid, r) for sid in d["sgs"] if sid in sgs for r in _open_ports(sgs[sid])]
        if not open_db:
            continue
        paths.append(_path(f"Database {d['id']} is reachable from the internet", "high",
                           [_step("internet", "internet", "Internet", {}),
                            _step(d["arn"] or d["id"], "rds", f"RDS {d['id']} ({d['engine']})",
                                  {"api": "rds:DescribeDBInstances + ec2:DescribeSecurityGroups", "PubliclyAccessible": True,
                                   "open_rules": [{"security_group": s, **r} for s, r in open_db[:5]]}),
                            _step(f"{d['arn'] or d['id']}#login", "precondition", "Attacker guesses, reuses or steals database credentials",
                                  {"note": "Requires valid credentials; not observed by this assessment."}, inferred=True)],
                           "Only the database password stands between the internet and the data.",
                           "Turn off public accessibility and close the security group to the internet.",
                           _fp(findings, "AWS-RDS-PUBLIC", d["id"])))
    paths.sort(key=lambda p: (-SEV_RANK.get(p["severity"], 0), p["inferred_steps"], p["title"]))
    seen, out = set(), []
    for p in paths:
        if p["id"] not in seen:
            seen.add(p["id"])
            out.append(p)
    return out
