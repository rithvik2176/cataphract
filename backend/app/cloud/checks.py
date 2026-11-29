"""AWS posture collection and checks (read-only).

`collect()` builds an inventory with read APIs only (the session is wrapped by aws.read_only_guard). A service or
region the role cannot read is recorded as a coverage gap, never as a failure or as "secure".
`evaluate()` turns the inventory into findings. Every finding cites the API response that proves it (`evidence`)
and carries a *proposed* fix (CLI / policy JSON) for review; nothing is ever applied.

Categories gate depth by plan: "posture" checks (cloud.posture_basic) and "iam" analysis (cloud.iam_analysis:
effective permissions, privilege escalation primitives, trust relationships).
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote

WORLD = ("0.0.0.0/0", "::/0")
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis",
            9200: "Elasticsearch", 5984: "CouchDB", 11211: "Memcached"}
KEY_MAX_AGE_DAYS = 90
SENSITIVE_DATA_ACTIONS = ("s3:GetObject", "s3:ListBucket", "rds-db:connect", "dynamodb:Scan", "dynamodb:GetItem",
                          "secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt")
# Well-known IAM privilege-escalation primitives (each alone lets a principal grant itself more access).
PRIVESC = {
    "iam:CreatePolicyVersion": "create a new default version of a policy it is attached to",
    "iam:SetDefaultPolicyVersion": "switch a policy to a more permissive existing version",
    "iam:AttachUserPolicy": "attach any managed policy (e.g. AdministratorAccess) to a user",
    "iam:AttachRolePolicy": "attach any managed policy to a role",
    "iam:PutUserPolicy": "write an inline admin policy on a user",
    "iam:PutRolePolicy": "write an inline admin policy on a role",
    "iam:UpdateAssumeRolePolicy": "rewrite a role's trust policy to let itself assume it",
    "iam:CreateAccessKey": "mint access keys for other users",
    "iam:CreateLoginProfile": "set a console password for other users",
    "iam:UpdateLoginProfile": "reset other users' console passwords",
}
PASSROLE_COMBOS = (("ec2:RunInstances", "launch an instance with a more privileged role"),
                   ("lambda:CreateFunction", "create a function that runs as a more privileged role"),
                   ("cloudformation:CreateStack", "deploy a stack as a more privileged role"))


# ------------------------------------------------------------------ helpers
def _now() -> float:
    return time.time()


def _age_days(dt) -> Optional[float]:
    if not dt:
        return None
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).total_seconds() / 86400


def _doc(d) -> Dict:
    if isinstance(d, str):
        try:
            return json.loads(unquote(d))
        except ValueError:
            return {}
    return d or {}


def _list(v) -> List:
    return v if isinstance(v, list) else [v] if v is not None else []


def statements(doc) -> List[Dict]:
    return [s for s in _list(_doc(doc).get("Statement")) if isinstance(s, dict)]


def principal_values(stmt: Dict) -> List[str]:
    p = stmt.get("Principal")
    if p == "*":
        return ["*"]
    out = []
    if isinstance(p, dict):
        for k, v in p.items():
            out += [f"{k}:{x}" for x in _list(v)]
    return out


def _match(patterns: Iterable[str], value: str) -> bool:
    return any(fnmatch.fnmatchcase(value.lower(), str(p).lower()) for p in patterns)


class Grants:
    """Allow/Deny statements of one principal, flattened with their source for evidence."""

    def __init__(self):
        self.allow: List[Tuple[List[str], List[str], bool, str, Dict]] = []
        self.deny: List[Tuple[List[str], List[str], str]] = []

    def add(self, doc, source: str):
        for s in statements(doc):
            acts, res = _list(s.get("Action")), _list(s.get("Resource")) or ["*"]
            if not acts or "NotAction" in s or "NotResource" in s:
                continue  # NotAction/NotResource are not expanded: recorded edges stay conservative
            if s.get("Effect") == "Allow":
                self.allow.append((acts, res, bool(s.get("Condition")), source, s))
            elif s.get("Effect") == "Deny" and not s.get("Condition"):
                self.deny.append((acts, res, source))

    def can(self, action: str, resource: str = "*") -> Optional[Dict]:
        """Evidence for an allow of `action` on `resource` (wildcards honoured), or None. Unconditional explicit
        denies win; conditions on allows are not evaluated, so such grants are returned flagged `conditional`."""
        for acts, res, _src in self.deny:
            if _match(acts, action) and _match(res, resource):
                return None
        for acts, res, cond, src, stmt in self.allow:
            if _match(acts, action) and (_match(res, resource) or resource == "*" and any("*" in r for r in res)):
                return {"policy": src, "statement": stmt, "conditional": cond}
        return None

    def is_admin(self) -> Optional[Dict]:
        for acts, res, cond, src, stmt in self.allow:
            if "*" in acts and "*" in res and not cond:
                return {"policy": src, "statement": stmt, "conditional": False}
        return None


# ------------------------------------------------------------------ collection
def _try(cov: Dict, key: str, fn, default=None):
    from botocore.exceptions import BotoCoreError, ClientError
    try:
        v = fn()
        cov.setdefault(key, "ok")
        return v
    except ClientError as e:
        cov[key] = e.response.get("Error", {}).get("Code", "error")
    except BotoCoreError as e:
        cov[key] = type(e).__name__
    return default


def _pages(client, op: str, key: str, **kw) -> List:
    out = []
    for page in client.get_paginator(op).paginate(**kw):
        out += page.get(key, [])
    return out


def collect(session, regions: List[str], log=lambda m: None) -> Dict[str, Any]:
    cov: Dict[str, str] = {}
    inv: Dict[str, Any] = {"regions": regions, "coverage": cov}
    iam = session.client("iam")
    log("IAM: account summary, users, roles and policies")
    inv["account_summary"] = _try(cov, "iam:account", lambda: iam.get_account_summary()["SummaryMap"], {})
    inv["password_policy"] = _try(cov, "iam:password_policy", lambda: iam.get_account_password_policy()["PasswordPolicy"], None)
    if cov.get("iam:password_policy") == "NoSuchEntity":
        cov["iam:password_policy"] = "ok"
    managed_docs: Dict[str, Dict] = {}

    def policy_doc(arn: str) -> Dict:
        if arn not in managed_docs:
            def fetch():
                p = iam.get_policy(PolicyArn=arn)["Policy"]
                return _doc(iam.get_policy_version(PolicyArn=arn, VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"])
            managed_docs[arn] = _try(cov, "iam:policies", fetch, {}) or {}
            if not managed_docs[arn] and arn.endswith("/AdministratorAccess"):
                managed_docs[arn] = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        return managed_docs[arn]

    users = []
    for u in _try(cov, "iam:users", lambda: _pages(iam, "list_users", "Users"), []) or []:
        name = u["UserName"]
        ent = {"name": name, "arn": u["Arn"], "created": str(u.get("CreateDate", ""))}
        ent["console"] = _try(cov, "iam:login_profile", lambda: bool(iam.get_login_profile(UserName=name)), False)
        if cov.get("iam:login_profile") == "NoSuchEntity":
            cov["iam:login_profile"], ent["console"] = "ok", False
        ent["mfa"] = bool(_try(cov, "iam:mfa", lambda: iam.list_mfa_devices(UserName=name)["MFADevices"], []))
        ent["keys"] = [{"id": k["AccessKeyId"], "status": k["Status"], "age_days": _age_days(k.get("CreateDate"))}
                       for k in _try(cov, "iam:keys", lambda: iam.list_access_keys(UserName=name)["AccessKeyMetadata"], []) or []]
        g = Grants()
        for p in _try(cov, "iam:user_policies", lambda: iam.list_attached_user_policies(UserName=name)["AttachedPolicies"], []) or []:
            g.add(policy_doc(p["PolicyArn"]), p["PolicyArn"])
        for pn in _try(cov, "iam:user_policies", lambda: iam.list_user_policies(UserName=name)["PolicyNames"], []) or []:
            g.add(_try(cov, "iam:user_policies", lambda: iam.get_user_policy(UserName=name, PolicyName=pn)["PolicyDocument"], {}),
                  f"inline:{name}/{pn}")
        for grp in _try(cov, "iam:groups", lambda: iam.list_groups_for_user(UserName=name)["Groups"], []) or []:
            gn = grp["GroupName"]
            for p in _try(cov, "iam:groups", lambda: iam.list_attached_group_policies(GroupName=gn)["AttachedPolicies"], []) or []:
                g.add(policy_doc(p["PolicyArn"]), f"{p['PolicyArn']} (via group {gn})")
        ent["grants"] = g
        users.append(ent)
    inv["users"] = users

    roles = []
    for r in _try(cov, "iam:roles", lambda: _pages(iam, "list_roles", "Roles"), []) or []:
        name = r["RoleName"]
        if r.get("Path", "").startswith("/aws-service-role/"):
            continue  # AWS-managed service-linked roles: not customer-controlled
        g = Grants()
        for p in _try(cov, "iam:role_policies", lambda: iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"], []) or []:
            g.add(policy_doc(p["PolicyArn"]), p["PolicyArn"])
        for pn in _try(cov, "iam:role_policies", lambda: iam.list_role_policies(RoleName=name)["PolicyNames"], []) or []:
            g.add(_try(cov, "iam:role_policies", lambda: iam.get_role_policy(RoleName=name, PolicyName=pn)["PolicyDocument"], {}),
                  f"inline:{name}/{pn}")
        roles.append({"name": name, "arn": r["Arn"], "trust": _doc(r.get("AssumeRolePolicyDocument")), "grants": g})
    inv["roles"] = roles
    inv["instance_profiles"] = {p["Arn"]: [x["Arn"] for x in p.get("Roles", [])]
                                for p in _try(cov, "iam:instance_profiles", lambda: _pages(iam, "list_instance_profiles", "InstanceProfiles"), []) or []}
    inv["customer_policies"] = []
    for p in _try(cov, "iam:policies", lambda: _pages(iam, "list_policies", "Policies", Scope="Local"), []) or []:
        inv["customer_policies"].append({"arn": p["Arn"], "name": p["PolicyName"], "doc": policy_doc(p["Arn"]),
                                         "attachments": p.get("AttachmentCount", 0)})

    log("S3: buckets, public access, policies, encryption")
    s3 = session.client("s3")
    acct_id = (session.client("sts").get_caller_identity() or {}).get("Account", "")
    inv["account_id"] = acct_id
    s3c = session.client("s3control", region_name=regions[0])
    inv["account_bpa"] = _try(cov, "s3:account_bpa", lambda: s3c.get_public_access_block(AccountId=acct_id)["PublicAccessBlockConfiguration"], None)
    if cov.get("s3:account_bpa") == "NoSuchPublicAccessBlockConfiguration":
        cov["s3:account_bpa"] = "ok"
    buckets = []
    for b in _try(cov, "s3:buckets", lambda: s3.list_buckets()["Buckets"], []) or []:
        name = b["Name"]
        ent = {"name": name, "arn": f"arn:aws:s3:::{name}"}
        ent["bpa"] = _try(cov, "s3:bucket_bpa", lambda: s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"], None)
        if cov.get("s3:bucket_bpa") == "NoSuchPublicAccessBlockConfiguration":
            cov["s3:bucket_bpa"] = "ok"
        ent["acl_grants"] = [gr for gr in (_try(cov, "s3:acl", lambda: s3.get_bucket_acl(Bucket=name)["Grants"], []) or [])
                             if (gr.get("Grantee") or {}).get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers"))]
        pol = _try(cov, "s3:policy", lambda: s3.get_bucket_policy(Bucket=name)["Policy"], None)
        if cov.get("s3:policy") == "NoSuchBucketPolicy":
            cov["s3:policy"] = "ok"
        ent["policy"] = _doc(pol) if pol else None
        enc = _try(cov, "s3:encryption", lambda: s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"], None)
        if cov.get("s3:encryption") == "ServerSideEncryptionConfigurationNotFoundError":
            cov["s3:encryption"] = "ok"
        ent["encrypted"] = bool(enc)
        buckets.append(ent)
    inv["buckets"] = buckets

    inv["security_groups"], inv["instances"], inv["volumes"], inv["rds"], inv["kms"] = [], [], [], [], []
    inv["ebs_default_encryption"] = {}
    for region in regions:
        log(f"EC2, RDS and KMS in {region}")
        ec2 = session.client("ec2", region_name=region)
        for sg in _try(cov, f"ec2:{region}", lambda: _pages(ec2, "describe_security_groups", "SecurityGroups"), []) or []:
            inv["security_groups"].append({"id": sg["GroupId"], "name": sg.get("GroupName"), "region": region, "vpc": sg.get("VpcId"),
                                           "ingress": sg.get("IpPermissions", [])})
        for res in _try(cov, f"ec2:{region}", lambda: _pages(ec2, "describe_instances", "Reservations"), []) or []:
            for i in res.get("Instances", []):
                if (i.get("State") or {}).get("Name") in ("terminated", "shutting-down"):
                    continue
                inv["instances"].append({"id": i["InstanceId"], "region": region, "public_ip": i.get("PublicIpAddress"),
                                         "sgs": sorted({g["GroupId"] for g in i.get("SecurityGroups", [])} |
                                                       {g["GroupId"] for ni in i.get("NetworkInterfaces", []) for g in ni.get("Groups", [])}),
                                         "profile": (i.get("IamInstanceProfile") or {}).get("Arn"),
                                         "imds_tokens": (i.get("MetadataOptions") or {}).get("HttpTokens", "optional"),
                                         "imds_enabled": (i.get("MetadataOptions") or {}).get("HttpEndpoint", "enabled") == "enabled"})
        for v in _try(cov, f"ec2:{region}", lambda: _pages(ec2, "describe_volumes", "Volumes"), []) or []:
            inv["volumes"].append({"id": v["VolumeId"], "region": region, "encrypted": bool(v.get("Encrypted"))})
        inv["ebs_default_encryption"][region] = _try(cov, f"ec2:{region}", lambda: ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"], None)
        rds = session.client("rds", region_name=region)
        for d in _try(cov, f"rds:{region}", lambda: _pages(rds, "describe_db_instances", "DBInstances"), []) or []:
            inv["rds"].append({"id": d["DBInstanceIdentifier"], "arn": d.get("DBInstanceArn"), "region": region, "engine": d.get("Engine"),
                               "public": bool(d.get("PubliclyAccessible")), "encrypted": bool(d.get("StorageEncrypted")),
                               "sgs": [g["VpcSecurityGroupId"] for g in d.get("VpcSecurityGroups", [])]})
        kms = session.client("kms", region_name=region)
        for k in _try(cov, f"kms:{region}", lambda: _pages(kms, "list_keys", "Keys"), []) or []:
            meta = _try(cov, f"kms:{region}", lambda: kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"], {}) or {}
            if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled" or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                continue
            rot = _try(cov, f"kms:{region}", lambda: kms.get_key_rotation_status(KeyId=k["KeyId"])["KeyRotationEnabled"], None)
            inv["kms"].append({"id": k["KeyId"], "arn": meta.get("Arn"), "region": region, "rotation": rot})

    log("CloudTrail: trails and logging status")
    ct = session.client("cloudtrail", region_name=regions[0])
    trails = []
    for t in _try(cov, "cloudtrail", lambda: ct.describe_trails(includeShadowTrails=True)["trailList"], []) or []:
        st = _try(cov, "cloudtrail", lambda: ct.get_trail_status(Name=t["TrailARN"]), {}) or {}
        trails.append({"name": t["Name"], "arn": t["TrailARN"], "multi_region": bool(t.get("IsMultiRegionTrail")),
                       "validation": bool(t.get("LogFileValidationEnabled")), "logging": bool(st.get("IsLogging"))})
    inv["trails"] = trails
    return inv


# ------------------------------------------------------------------ evaluation
def _f(check_id, title, severity, category, service, resource, evidence, description, remediation, fix=None, region=None,
       compliance=None, **extra) -> Dict:
    fp = hashlib.sha1(f"{check_id}|{resource}".encode()).hexdigest()[:16]
    return {"id": fp, "fingerprint": fp, "check_id": check_id, "title": title, "severity": severity, "category": category,
            "service": service, "resource": resource, "region": region, "status": "confirmed", "confidence": "certain",
            "evidence": evidence, "description": description, "remediation": remediation, "fix": fix or {},
            "compliance": compliance or [], **extra}


def _open_ports(sg: Dict) -> List[Dict]:
    """World-open ingress rules: [{from, to, proto, cidr}]."""
    out = []
    for perm in sg["ingress"]:
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])] + [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
        for c in cidrs:
            if c in WORLD:
                proto = perm.get("IpProtocol")
                lo, hi = (0, 65535) if proto == "-1" else (perm.get("FromPort", 0), perm.get("ToPort", 65535))
                out.append({"from": lo, "to": hi, "proto": "all" if proto == "-1" else proto, "cidr": c})
    return out


def _ports_hit(rules: List[Dict], ports: Dict[int, str]) -> List[str]:
    return sorted({f"{name} ({p})" for r in rules for p, name in ports.items() if r["from"] <= p <= r["to"]})


def bucket_public(b: Dict, account_bpa: Optional[Dict]) -> Optional[Dict]:
    """Evidence that a bucket is publicly readable through its ACL or policy, unless public access block neutralises it."""
    bpa = {k: bool((b.get("bpa") or {}).get(k) or (account_bpa or {}).get(k))
           for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
    if b["acl_grants"] and not bpa["IgnorePublicAcls"]:
        return {"via": "acl", "grants": b["acl_grants"]}
    if b.get("policy") and not bpa["RestrictPublicBuckets"]:
        for s in statements(b["policy"]):
            if s.get("Effect") == "Allow" and "*" in [p.split(":", 1)[-1] for p in principal_values(s)] and not s.get("Condition"):
                return {"via": "policy", "statement": s}
    return None


def evaluate(inv: Dict, categories: Iterable[str]) -> List[Dict]:
    cats = set(categories)
    out: List[Dict] = []
    acct = inv.get("account_id", "")
    summ = inv.get("account_summary") or {}
    if "posture" in cats:
        if summ and not summ.get("AccountMFAEnabled"):
            out.append(_f("AWS-IAM-ROOT-MFA", "Root account has no MFA", "critical", "posture", "iam", f"arn:aws:iam::{acct}:root",
                          {"api": "iam:GetAccountSummary", "AccountMFAEnabled": summ.get("AccountMFAEnabled")},
                          "The root user can do anything in the account, including closing it, and is protected only by a password.",
                          "Enable a hardware or virtual MFA device for the root user and store it securely.",
                          compliance=["CIS AWS Foundations 1.5"]))
        if summ.get("AccountAccessKeysPresent"):
            out.append(_f("AWS-IAM-ROOT-KEYS", "Root account has access keys", "critical", "posture", "iam", f"arn:aws:iam::{acct}:root",
                          {"api": "iam:GetAccountSummary", "AccountAccessKeysPresent": summ.get("AccountAccessKeysPresent")},
                          "Long-lived root access keys give unrestricted programmatic access to the whole account.",
                          "Delete the root access keys; use IAM roles for automation.", compliance=["CIS AWS Foundations 1.4"]))
        for u in inv.get("users", []):
            if u["console"] and not u["mfa"]:
                out.append(_f("AWS-IAM-USER-NO-MFA", f"Console user {u['name']} has no MFA", "high", "posture", "iam", u["arn"],
                              {"api": "iam:GetLoginProfile + iam:ListMFADevices", "console_password": True, "mfa_devices": 0},
                              "A phished or reused password alone gives console access as this user.",
                              "Require MFA for every console user (and deny actions without aws:MultiFactorAuthPresent).",
                              compliance=["CIS AWS Foundations 1.10"]))
            for k in u["keys"]:
                if k["status"] == "Active" and (k["age_days"] or 0) > KEY_MAX_AGE_DAYS:
                    out.append(_f("AWS-IAM-OLD-KEY", f"Access key for {u['name']} is {int(k['age_days'])} days old", "medium", "posture",
                                  "iam", f"{u['arn']}/key/{k['id']}", {"api": "iam:ListAccessKeys", "age_days": int(k["age_days"])},
                                  "Old long-lived keys accumulate exposure in laptops, CI systems and logs.",
                                  "Rotate the key, or replace it with a role (IAM Identity Center, OIDC federation for CI).",
                                  fix={"cli": f"aws iam update-access-key --user-name {u['name']} --access-key-id {k['id']} --status Inactive"},
                                  compliance=["CIS AWS Foundations 1.14"]))
        pp = inv.get("password_policy")
        if inv.get("coverage", {}).get("iam:password_policy") == "ok" and (not pp or (pp.get("MinimumPasswordLength") or 0) < 14):
            out.append(_f("AWS-IAM-PASSWORD-POLICY", "Weak or missing IAM password policy", "low", "posture", "iam", f"arn:aws:iam::{acct}:password-policy",
                          {"api": "iam:GetAccountPasswordPolicy", "policy": pp},
                          "Console passwords can be short and are never forced to change.",
                          "Set a minimum length of 14 and prevent reuse.",
                          fix={"cli": "aws iam update-account-password-policy --minimum-password-length 14 --password-reuse-prevention 24"},
                          compliance=["CIS AWS Foundations 1.8"]))
        for b in inv.get("buckets", []):
            pub = bucket_public(b, inv.get("account_bpa"))
            if pub:
                out.append(_f("AWS-S3-PUBLIC", f"S3 bucket {b['name']} is publicly readable", "critical", "posture", "s3", b["arn"],
                              {"api": "s3:GetBucketAcl" if pub["via"] == "acl" else "s3:GetBucketPolicy", **pub},
                              "Anyone on the internet can list or read objects in this bucket.",
                              "Remove the public grant and enable S3 Block Public Access on the bucket and account.",
                              fix={"cli": f"aws s3api put-public-access-block --bucket {b['name']} --public-access-block-configuration "
                                          "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"},
                              compliance=["CIS AWS Foundations 2.1.4"], public=True))
            elif not b.get("bpa") and not inv.get("account_bpa"):
                out.append(_f("AWS-S3-NO-BPA", f"S3 bucket {b['name']} has no Block Public Access", "medium", "posture", "s3", b["arn"],
                              {"api": "s3:GetPublicAccessBlock", "bucket_setting": None, "account_setting": None},
                              "Nothing prevents a future ACL or policy change from making this bucket public.",
                              "Enable Block Public Access at the account level (or on the bucket).",
                              fix={"cli": f"aws s3control put-public-access-block --account-id {acct} --public-access-block-configuration "
                                          "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"},
                              compliance=["CIS AWS Foundations 2.1.4"]))
        sgs = {g["id"]: g for g in inv.get("security_groups", [])}
        for g in sgs.values():
            rules = _open_ports(g)
            if not rules:
                continue
            arn = f"arn:aws:ec2:{g['region']}:{acct}:security-group/{g['id']}"
            if any(r["proto"] == "all" or (r["from"] == 0 and r["to"] == 65535) for r in rules):
                out.append(_f("AWS-EC2-SG-OPEN-ALL", f"Security group {g['id']} allows all traffic from the internet", "critical", "posture",
                              "ec2", arn, {"api": "ec2:DescribeSecurityGroups", "rules": rules},
                              "Every port on attached resources is reachable from anywhere.",
                              "Replace the 0.0.0.0/0 all-traffic rule with the specific ports and sources needed.",
                              fix={"cli": f"aws ec2 revoke-security-group-ingress --group-id {g['id']} --ip-permissions IpProtocol=-1,IpRanges=[{{CidrIp=0.0.0.0/0}}]"},
                              region=g["region"]))
                continue
            for cid, ports, sev, what in (("AWS-EC2-SG-OPEN-ADMIN", ADMIN_PORTS, "high", "remote administration"),
                                          ("AWS-EC2-SG-OPEN-DB", DB_PORTS, "high", "database")):
                hit = _ports_hit(rules, ports)
                if hit:
                    out.append(_f(cid, f"Security group {g['id']} exposes {what} ports to the internet: {', '.join(hit)}", sev, "posture",
                                  "ec2", arn, {"api": "ec2:DescribeSecurityGroups", "rules": rules, "ports": hit},
                                  f"{what.capitalize()} services on attached resources accept connections from any address.",
                                  "Restrict the source to known ranges, or use SSM Session Manager / a bastion / private networking.",
                                  region=g["region"], compliance=["CIS AWS Foundations 5.2"] if cid.endswith("ADMIN") else []))
        for i in inv.get("instances", []):
            if i["imds_enabled"] and i["imds_tokens"] != "required":
                exposed = bool(i["public_ip"]) and any(_open_ports(sgs[s]) for s in i["sgs"] if s in sgs)
                sev = "high" if (exposed and i["profile"]) else "medium"
                out.append(_f("AWS-EC2-IMDSV1", f"Instance {i['id']} allows IMDSv1", sev, "posture", "ec2",
                              f"arn:aws:ec2:{i['region']}:{acct}:instance/{i['id']}",
                              {"api": "ec2:DescribeInstances", "HttpTokens": i["imds_tokens"], "public_ip": bool(i["public_ip"]),
                               "instance_profile": i["profile"]},
                              "IMDSv1 answers simple GET requests, so any SSRF in software on this instance can read the instance role's "
                              "temporary credentials.",
                              "Require IMDSv2 (session tokens).",
                              fix={"cli": f"aws ec2 modify-instance-metadata-options --instance-id {i['id']} --http-tokens required --region {i['region']}"},
                              region=i["region"], compliance=["CIS AWS Foundations 5.6"]))
        for v in inv.get("volumes", []):
            if not v["encrypted"]:
                out.append(_f("AWS-EBS-UNENCRYPTED", f"EBS volume {v['id']} is not encrypted", "medium", "posture", "ec2",
                              f"arn:aws:ec2:{v['region']}:{acct}:volume/{v['id']}", {"api": "ec2:DescribeVolumes", "Encrypted": False},
                              "Snapshots and copies of this volume are unencrypted.", "Re-create the volume from an encrypted snapshot.",
                              region=v["region"]))
        for region, on in (inv.get("ebs_default_encryption") or {}).items():
            if on is False:
                out.append(_f("AWS-EBS-DEFAULT-OFF", f"EBS encryption by default is off in {region}", "low", "posture", "ec2",
                              f"arn:aws:ec2:{region}:{acct}:ebs-default-encryption", {"api": "ec2:GetEbsEncryptionByDefault", "value": False},
                              "New volumes in this region are unencrypted unless every launch specifies encryption.",
                              "Turn on EBS encryption by default.", fix={"cli": f"aws ec2 enable-ebs-encryption-by-default --region {region}"},
                              region=region, compliance=["CIS AWS Foundations 2.2.1"]))
        for d in inv.get("rds", []):
            if d["public"]:
                out.append(_f("AWS-RDS-PUBLIC", f"RDS instance {d['id']} is publicly accessible", "high", "posture", "rds", d["arn"] or d["id"],
                              {"api": "rds:DescribeDBInstances", "PubliclyAccessible": True},
                              "The database endpoint resolves to a public address; only its security group stands between it and the internet.",
                              "Disable public accessibility and reach the database from private subnets.",
                              fix={"cli": f"aws rds modify-db-instance --db-instance-identifier {d['id']} --no-publicly-accessible --region {d['region']}"},
                              region=d["region"], compliance=["CIS AWS Foundations 2.3.3"]))
            if not d["encrypted"]:
                out.append(_f("AWS-RDS-UNENCRYPTED", f"RDS instance {d['id']} storage is not encrypted", "medium", "posture", "rds",
                              d["arn"] or d["id"], {"api": "rds:DescribeDBInstances", "StorageEncrypted": False},
                              "Data at rest, snapshots and read replicas are unencrypted.",
                              "Restore from an encrypted snapshot copy.", region=d["region"]))
        for k in inv.get("kms", []):
            if k["rotation"] is False:
                out.append(_f("AWS-KMS-NO-ROTATION", f"KMS key {k['id']} has automatic rotation off", "low", "posture", "kms", k["arn"],
                              {"api": "kms:GetKeyRotationStatus", "KeyRotationEnabled": False}, "The key material never changes.",
                              "Enable automatic key rotation.", fix={"cli": f"aws kms enable-key-rotation --key-id {k['id']} --region {k['region']}"},
                              region=k["region"]))
        if inv.get("coverage", {}).get("cloudtrail") == "ok" or "cloudtrail" not in inv.get("coverage", {}):
            trails = inv.get("trails", [])
            if not any(t["multi_region"] and t["logging"] for t in trails):
                out.append(_f("AWS-CT-NO-MULTIREGION", "No active multi-region CloudTrail trail", "high", "posture", "cloudtrail",
                              f"arn:aws:cloudtrail::{acct}:account", {"api": "cloudtrail:DescribeTrails + GetTrailStatus",
                                                                       "trails": [{k: t[k] for k in ("name", "multi_region", "logging")} for t in trails]},
                              "API activity in some regions is not recorded, so an intrusion there leaves no audit trail.",
                              "Create one multi-region trail with log file validation, delivered to a locked-down bucket.",
                              compliance=["CIS AWS Foundations 3.1"]))
            for t in trails:
                if not t["validation"]:
                    out.append(_f("AWS-CT-NO-VALIDATION", f"CloudTrail trail {t['name']} has log file validation off", "low", "posture",
                                  "cloudtrail", t["arn"], {"api": "cloudtrail:DescribeTrails", "LogFileValidationEnabled": False},
                                  "Deleted or modified log files cannot be detected.", "Enable log file validation.",
                                  fix={"cli": f"aws cloudtrail update-trail --name {t['name']} --enable-log-file-validation"},
                                  compliance=["CIS AWS Foundations 3.2"]))
    if "iam" in cats:
        out += iam_findings(inv)
    return out


def iam_findings(inv: Dict) -> List[Dict]:
    out = []
    acct = inv.get("account_id", "")
    principals = [("user", u["name"], u["arn"], u["grants"]) for u in inv.get("users", [])] + \
                 [("role", r["name"], r["arn"], r["grants"]) for r in inv.get("roles", [])]
    for kind, name, arn, g in principals:
        adm = g.is_admin()
        if adm:
            out.append(_f("AWS-IAM-ADMIN-PRINCIPAL", f"{kind.capitalize()} {name} has full administrator access", "high", "iam", "iam", arn,
                          {"api": "iam policy evaluation", "policy": adm["policy"], "statement": adm["statement"]},
                          f"Compromise of this {kind} compromises the whole account.",
                          "Replace the admin grant with the specific actions and resources this principal needs (use IAM Access Analyzer "
                          "policy generation from CloudTrail activity)."))
            continue
        prims = []
        for action, why in PRIVESC.items():
            ev = g.can(action)
            if ev:
                prims.append({"action": action, "why": why, "policy": ev["policy"], "conditional": ev["conditional"]})
        pr = g.can("iam:PassRole")
        if pr:
            for action, why in PASSROLE_COMBOS:
                ev = g.can(action)
                if ev:
                    prims.append({"action": f"iam:PassRole + {action}", "why": why, "policy": f"{pr['policy']}; {ev['policy']}",
                                  "conditional": pr["conditional"] or ev["conditional"]})
        if prims:
            sure = any(not p["conditional"] for p in prims)
            out.append(_f("AWS-IAM-PRIVESC", f"{kind.capitalize()} {name} can escalate its own privileges", "high" if sure else "medium",
                          "iam", "iam", arn, {"api": "iam policy evaluation", "primitives": prims},
                          f"This {kind} holds IAM permissions that let it grant itself (or a principal it controls) more access: "
                          + "; ".join(f"{p['action']} ({p['why']})" for p in prims[:4]) + ".",
                          "Remove the listed actions or scope them to specific resources with conditions; use permission boundaries.",
                          confidence="certain" if sure else "firm"))
    for r in inv.get("roles", []):
        for s in statements(r["trust"]):
            if s.get("Effect") != "Allow":
                continue
            pv = principal_values(s)
            cond = s.get("Condition") or {}
            if "*" in pv or "AWS:*" in pv:
                if not cond:
                    out.append(_f("AWS-IAM-TRUST-PUBLIC", f"Role {r['name']} can be assumed by any AWS principal", "critical", "iam", "iam", r["arn"],
                                  {"api": "iam:ListRoles (AssumeRolePolicyDocument)", "statement": s},
                                  "Anyone with any AWS account can assume this role and act with its permissions.",
                                  "Restrict the trust policy Principal to the specific accounts or services that need it.",
                                  fix={"policy": _tightened_trust(r["trust"])}, public=True))
                continue
            for p in pv:
                if not p.startswith("AWS:"):
                    continue  # Service and Federated principals are out of scope for this check
                other = p.split(":")[5] if p.count(":") >= 5 else p.split(":", 1)[1]
                if other.isdigit() and other != acct and not any("sts:ExternalId" in json.dumps(v) for v in cond.values()):
                    out.append(_f("AWS-IAM-TRUST-EXTERNAL", f"Role {r['name']} trusts account {other} without an external ID", "medium", "iam",
                                  "iam", r["arn"], {"api": "iam:ListRoles (AssumeRolePolicyDocument)", "statement": s},
                                  "A third party that serves several customers can be tricked into using this role on another "
                                  "customer's behalf (confused deputy).",
                                  "Require an sts:ExternalId condition agreed with the third party."))
    for p in inv.get("customer_policies", []):
        for s in statements(p["doc"]):
            acts, res = _list(s.get("Action")), _list(s.get("Resource"))
            if s.get("Effect") == "Allow" and "*" in res and any(a == "*" or a.endswith(":*") for a in acts) and p["attachments"]:
                out.append(_f("AWS-IAM-WILDCARD-POLICY", f"Policy {p['name']} grants wildcard actions on all resources", "medium", "iam",
                              "iam", p["arn"], {"api": "iam:GetPolicyVersion", "statement": s, "attachments": p["attachments"]},
                              "Wildcard grants silently include every future action of the service, including destructive ones.",
                              "List the specific actions and resources needed."))
                break
    return out


def _tightened_trust(doc: Dict) -> Dict:
    d = json.loads(json.dumps(doc))
    for s in statements(d):
        if principal_values(s) and ("*" in principal_values(s) or "AWS:*" in principal_values(s)):
            s["Principal"] = {"AWS": "arn:aws:iam::<TRUSTED_ACCOUNT_ID>:root"}
    return d


def strip_inventory(inv: Dict) -> Dict:
    """Inventory as persisted: no Grants objects, no policy documents beyond what findings already cite."""
    out = {k: v for k, v in inv.items() if k not in ("users", "roles", "customer_policies")}
    out["users"] = [{k: u[k] for k in ("name", "arn", "console", "mfa")} | {"keys": len(u["keys"])} for u in inv.get("users", [])]
    out["roles"] = [{"name": r["name"], "arn": r["arn"]} for r in inv.get("roles", [])]
    out["customer_policies"] = [{"name": p["name"], "arn": p["arn"], "attachments": p["attachments"]} for p in inv.get("customer_policies", [])]
    return out


def counts(inv: Dict) -> Dict[str, int]:
    return {k: len(inv.get(k) or []) for k in ("users", "roles", "buckets", "security_groups", "instances", "volumes", "rds", "kms", "trails")}
