"""Cloud Security division: read-only guard, posture checks, IAM analysis and attack paths against a moto AWS account."""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

boto3 = pytest.importorskip("boto3")
moto = pytest.importorskip("moto")

from app import assets, config, entitlements, store  # noqa: E402
from app.cloud import aws, checks, graph, service  # noqa: E402

ACCT = "123456789012"
ROLE = f"arn:aws:iam::{ACCT}:role/CataphractAudit"
S3_READ = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                                                    "Resource": ["arn:aws:s3:::customer-data", "arn:aws:s3:::customer-data/*"]}]}


@pytest.fixture()
def aws_account(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
                 "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)
    with moto.mock_aws():
        iam = boto3.client("iam")
        trust_ec2 = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
        iam.create_role(RoleName="CataphractAudit", AssumeRolePolicyDocument=json.dumps(trust_ec2))
        # console user without MFA, with an access key
        iam.create_user(UserName="alice")
        iam.create_login_profile(UserName="alice", Password="Lab-Passw0rd!x")
        iam.create_access_key(UserName="alice")
        # administrator user
        iam.create_user(UserName="ops-admin")
        iam.put_user_policy(UserName="ops-admin", PolicyName="admin", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
        # privilege escalation primitive
        iam.create_user(UserName="ci-deployer")
        iam.put_user_policy(UserName="ci-deployer", PolicyName="deploy", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["iam:AttachUserPolicy", "s3:PutObject"], "Resource": "*"}]}))
        # web role on an internet-facing instance that can read customer data
        iam.create_role(RoleName="web-app", AssumeRolePolicyDocument=json.dumps(trust_ec2))
        iam.put_role_policy(RoleName="web-app", PolicyName="data", PolicyDocument=json.dumps(S3_READ))
        prof = iam.create_instance_profile(InstanceProfileName="web-app")["InstanceProfile"]
        iam.add_role_to_instance_profile(InstanceProfileName="web-app", RoleName="web-app")
        # role anyone can assume
        iam.create_role(RoleName="shared-reader", AssumeRolePolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}))
        iam.put_role_policy(RoleName="shared-reader", PolicyName="data", PolicyDocument=json.dumps(S3_READ))
        # vendor role without external id
        iam.create_role(RoleName="vendor", AssumeRolePolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole"}]}))
        # wildcard customer-managed policy, attached
        pol = iam.create_policy(PolicyName="s3-everything", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))["Policy"]
        iam.attach_user_policy(UserName="alice", PolicyArn=pol["Arn"])
        s3 = boto3.client("s3")
        s3.create_bucket(Bucket="customer-data")
        s3.create_bucket(Bucket="public-assets")
        s3.put_bucket_acl(Bucket="public-assets", ACL="public-read")
        ec2 = boto3.client("ec2")
        vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
        subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"][0]["SubnetId"]
        inst = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                                 NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg], "AssociatePublicIpAddress": True}],
                                 IamInstanceProfile={"Arn": prof["Arn"]})["Instances"][0]
        ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
        rds = boto3.client("rds")
        rds.create_db_instance(DBInstanceIdentifier="orders", Engine="postgres", DBInstanceClass="db.t3.micro", AllocatedStorage=20,
                               MasterUsername="app", MasterUserPassword="Lab-Passw0rd-123", PubliclyAccessible=True,
                               StorageEncrypted=False, VpcSecurityGroupIds=[sg])
        boto3.client("kms").create_key(Description="app")
        yield SimpleNamespace(sg=sg, instance=inst["InstanceId"])


def run_assessment(cats=("posture", "iam")):
    sess = aws.assume(ROLE, "ctph-test")
    inv = checks.collect(sess, ["us-east-1"])
    findings = checks.evaluate(inv, cats)
    return inv, findings


def ids(findings):
    return {f["check_id"] for f in findings}


# ------------------------------------------------------------------ safety
def test_read_only_guard_blocks_writes_and_secret_reads(aws_account):
    sess = aws.assume(ROLE, "ctph-test")
    with pytest.raises(aws.WriteBlocked):
        sess.client("s3").create_bucket(Bucket="should-not-exist")
    with pytest.raises(aws.WriteBlocked):
        sess.client("ec2").revoke_security_group_ingress(GroupId=aws_account.sg, IpPermissions=[])
    with pytest.raises(aws.WriteBlocked):
        sess.client("s3").get_object(Bucket="customer-data", Key="x")          # object contents are never read
    with pytest.raises(aws.WriteBlocked):
        sess.client("secretsmanager").get_secret_value(SecretId="x")
    assert "should-not-exist" not in [b["Name"] for b in boto3.client("s3").list_buckets()["Buckets"]]
    sess.client("s3").list_buckets()                                         # reads still work


def test_external_id_survives_key_rotation_and_migration(monkeypatch):
    from cryptography.fernet import Fernet
    from app import db, migrations
    store.init()
    old, kept = new_org(), new_org()
    shown = aws.derived_external_id(old)                     # what an existing customer put in their role
    migrations._m17_aws_external_ids(db.database())
    assert aws.external_id(old) == shown
    migrations._m17_aws_external_ids(db.database())          # running it again changes nothing
    before = {o: aws.external_id(o) for o in (old, kept)}
    monkeypatch.setattr(config, "MASTER_KEY", Fernet.generate_key().decode())
    assert aws.derived_external_id(old) != shown             # the defect: the derived value moves with the key
    assert {o: aws.external_id(o) for o in (old, kept)} == before
    with pytest.raises(aws.CloudError):
        aws.external_id("org_missing")


def test_input_validation_and_external_id():
    assert aws.validate_role_arn(ROLE) == ACCT
    for bad in ("arn:aws:iam::123:role/x", "arn:aws:iam::123456789012:user/x", "arn:aws:iam::123456789012:role/x\ny"):
        with pytest.raises(aws.CloudError):
            aws.validate_role_arn(bad)
    assert aws.validate_regions(["ap-south-1", "us-east-1"]) == ["ap-south-1", "us-east-1"]
    for bad in (["https://evil.test"], ["us-east-1.evil"], [f"r{i}" for i in range(30)]):
        with pytest.raises(aws.CloudError):
            aws.validate_regions(bad)
    store.init()
    oa, ob = new_org(), new_org()
    a, b = aws.external_id(oa), aws.external_id(ob)
    assert a != b and a == aws.external_id(oa) and a.startswith("ctph-") and oa not in a
    tp = aws.trust_policy(oa)["Statement"][0]
    assert tp["Condition"]["StringEquals"]["sts:ExternalId"] == a


# ------------------------------------------------------------------ checks
def test_posture_checks_find_seeded_misconfigurations(aws_account):
    inv, f = run_assessment(("posture",))
    got = ids(f)
    for expected in ("AWS-IAM-ROOT-MFA", "AWS-IAM-USER-NO-MFA", "AWS-S3-PUBLIC", "AWS-S3-NO-BPA", "AWS-EC2-SG-OPEN-ADMIN",
                     "AWS-EC2-SG-OPEN-DB", "AWS-EC2-IMDSV1", "AWS-EBS-UNENCRYPTED", "AWS-RDS-PUBLIC", "AWS-RDS-UNENCRYPTED",
                     "AWS-CT-NO-MULTIREGION", "AWS-KMS-NO-ROTATION"):
        assert expected in got, expected
    assert not any(x.startswith("AWS-IAM-ADMIN") or x.startswith("AWS-IAM-PRIVESC") for x in got)  # IAM analysis is a separate tier
    pub = next(x for x in f if x["check_id"] == "AWS-S3-PUBLIC")
    assert "public-assets" in pub["resource"] and pub["evidence"]["via"] == "acl" and "put-public-access-block" in pub["fix"]["cli"]
    assert not any(x["check_id"] == "AWS-S3-PUBLIC" and "customer-data" in x["resource"] for x in f)  # private bucket not flagged
    imds = next(x for x in f if x["check_id"] == "AWS-EC2-IMDSV1")
    assert imds["severity"] == "high"  # public, open SG, has a role
    assert all(x["evidence"].get("api") for x in f)                      # every finding cites the API that proves it


def test_iam_analysis(aws_account):
    inv, f = run_assessment(("iam",))
    by = {}
    for x in f:
        by.setdefault(x["check_id"], []).append(x)
    assert any("ops-admin" in x["resource"] for x in by["AWS-IAM-ADMIN-PRINCIPAL"])
    esc = next(x for x in by["AWS-IAM-PRIVESC"] if "ci-deployer" in x["resource"])
    assert esc["evidence"]["primitives"][0]["action"] == "iam:AttachUserPolicy" and esc["severity"] == "high"
    assert any("shared-reader" in x["resource"] for x in by["AWS-IAM-TRUST-PUBLIC"])
    assert any("vendor" in x["resource"] for x in by["AWS-IAM-TRUST-EXTERNAL"])
    assert any("s3-everything" in x["resource"] for x in by["AWS-IAM-WILDCARD-POLICY"])
    assert not any("web-app" in x["resource"] for x in by.get("AWS-IAM-ADMIN-PRINCIPAL", []))


def test_attack_paths_are_evidence_backed(aws_account):
    inv, f = run_assessment(("posture", "iam"))
    paths = graph.build(inv, f)
    titles = [p["title"] for p in paths]
    inst_path = next(p for p in paths if aws_account.instance in p["title"] and "customer-data" in p["title"])
    kinds = [s["kind"] for s in inst_path["steps"]]
    assert kinds == ["internet", "ec2_instance", "precondition", "iam_role", "s3_bucket"]
    assert inst_path["inferred_steps"] == 1 and inst_path["steps"][2]["inferred"]       # foothold is explicitly inferred
    assert inst_path["steps"][4]["evidence"]["action"] == "s3:GetObject" and "inline:web-app/data" in inst_path["steps"][4]["evidence"]["policy"]
    assert inst_path["findings"]                                                          # linked to the IMDSv1 / SG findings
    assert any("public-assets" in t and "anyone" in t for t in titles)
    assert any("shared-reader" in t and "customer-data" in t for t in titles)
    assert any("orders" in t for t in titles)
    assert not any("public-assets" in p["title"] and p["inferred_steps"] for p in paths)  # direct exposure needs no assumption
    for p in paths:
        for s in p["steps"]:
            assert s["inferred"] or s["kind"] == "internet" or s["kind"] == "external_principal" or s["evidence"], (p["title"], s)


# ------------------------------------------------------------------ service + API + tiers
@pytest.fixture()
def billing_on(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()


def new_org(plan=None):
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "C", time.time(), "{}"))
    if plan:
        entitlements.set_subscription(oid, plan, "active", provider="manual")
    return oid


def test_service_run_persists_and_diffs(aws_account, billing_on):
    org = new_org("cloud:professional")
    a = assets.register(org, "u", "cloud_account", "Prod", f"aws:{ACCT}", meta={"role_arn": ROLE, "regions": ["us-east-1"], "account_id": ACCT})
    for _ in range(2):
        aid = store.new_id("cla")
        store.x("INSERT INTO cloud_assessments (id, org_id, asset_id, status, categories, created) VALUES (?,?,?,?,?,?)",
                (aid, org, a["id"], "queued", json.dumps(["posture", "iam", "attack_paths"]), time.time()))
        asyncio.run(service.run(org, aid))
    r = service.get(org, aid)
    assert r["status"] == "completed", r.get("error")
    assert r["summary"]["findings"] >= 12 and r["summary"]["attack_paths"] >= 3
    assert r["summary"]["changes"] == {"new": 0, "fixed": 0}
    assert all("grants" not in u for u in r["doc"]["inventory"]["users"])
    assert service.get(new_org(), aid) is None                                 # tenant isolation


def test_free_tier_gets_posture_but_not_iam_or_paths(billing_on, monkeypatch):
    from fastapi.testclient import TestClient
    from app import security
    from app.main import app
    started = []
    monkeypatch.setattr(service, "start", lambda org, asset, cats, uid: started.append(cats) or "cla_x")
    monkeypatch.setattr(aws, "verify", lambda arn, ext: {"account_id": ACCT, "arn": arn})

    def client(org):
        uid = store.new_id("usr")
        store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
        store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "owner", time.time()))
        tc = TestClient(app)
        tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
        tc.headers[security.CSRF_HEADER] = "1"
        return tc
    free = client(new_org())
    assert free.get("/api/cloud/setup").json()["external_id"].startswith("ctph-")
    assert free.post("/api/cloud/accounts", json={"role_arn": ROLE, "authorized": False}).status_code == 400
    assert free.post("/api/cloud/accounts", json={"role_arn": "not-an-arn", "authorized": True}).status_code == 400
    a = free.post("/api/cloud/accounts", json={"role_arn": ROLE, "authorized": True, "regions": ["us-east-1"]})
    assert a.status_code == 201
    r = free.post(f"/api/cloud/accounts/{a.json()['id']}/assess")
    assert r.status_code == 202 and r.json()["categories"] == ["posture"] and r.json()["credits_charged"] == 5
    pro = client(new_org("cloud:professional"))
    a2 = pro.post("/api/cloud/accounts", json={"role_arn": ROLE, "authorized": True}).json()
    assert pro.post(f"/api/cloud/accounts/{a2['id']}/assess").json()["categories"] == ["posture", "iam", "attack_paths"]
    assert free.post(f"/api/cloud/accounts/{a2['id']}/assess").status_code == 404       # cross-tenant


# ------------------------------------------------------------------ scheduled monitoring
def _channel(org, events=("new", "failed")):
    cid = store.new_id("ch")
    store.x("""INSERT INTO alert_channels (id, org_id, kind, name, credential_id, min_severity, events, enabled, created)
               VALUES (?,?,?,?,?,?,?,1,?)""", (cid, org, "webhook", "ops", "cred_x", "medium", json.dumps(list(events)), time.time()))
    return cid


def test_schedule_tick_gates_by_plan(billing_on, monkeypatch):
    started, sent = [], []
    monkeypatch.setattr(service, "start", lambda org, asset, cats, uid: started.append((org, cats)) or "cla_s")

    async def deliver(org, cid, payload, mid, rid):
        sent.append((org, payload["event"], payload["run"]["summary"]))
        return {"ok": True}
    from app.monitoring import alerts
    monkeypatch.setattr(alerts, "deliver", deliver)
    pro, free = new_org("cloud:professional"), new_org()
    for org in (pro, free):
        a = assets.register(org, "u", "cloud_account", "Prod", f"aws:{ACCT}", meta={"role_arn": ROLE, "regions": ["us-east-1"], "account_id": ACCT})
        service.set_schedule(org, a, 360, [_channel(org)], "high")
    asyncio.run(service.tick(now=time.time() + 120))
    started = [x for x in started if x[0] in (pro, free)]          # the shared test DB may hold other schedules
    sent[:] = [x for x in sent if x[0] in (pro, free)]
    assert [o for o, _ in started] == [pro] and started[0][1] == ["posture", "iam", "attack_paths"]
    assert entitlements.credits(pro)["used"] == 5
    assert sent and sent[0][0] == free and sent[0][1] == "monitor.scan_failed" and "not included" in sent[0][2]["error"]
    assert "cloud.schedule_skipped" in [x["action"] for x in store.audit_list(free)]
    mine = []
    monkeypatch.setattr(service, "start", lambda org, asset, cats, uid: mine.append(org) or "cla_s")
    asyncio.run(service.tick(now=time.time() + 180))        # next_run moved forward: not due again
    assert pro not in mine


def test_run_alerts_only_on_new_findings(aws_account, billing_on, monkeypatch):
    sent = []

    async def deliver(org, cid, payload, mid, rid):
        sent.append(payload)
        return {"ok": True}
    from app.monitoring import alerts
    monkeypatch.setattr(alerts, "deliver", deliver)
    org = new_org("cloud:professional")
    a = assets.register(org, "u", "cloud_account", "Prod", f"aws:{ACCT}", meta={"role_arn": ROLE, "regions": ["us-east-1"], "account_id": ACCT})
    service.set_schedule(org, a, 360, [_channel(org)], "high")

    def one_run():
        aid = store.new_id("cla")
        store.x("INSERT INTO cloud_assessments (id, org_id, asset_id, status, categories, created) VALUES (?,?,?,?,?,?)",
                (aid, org, a["id"], "queued", json.dumps(["posture"]), time.time()))
        asyncio.run(service.run(org, aid))
    one_run()                       # baseline: nothing is "new" without a previous run
    assert sent == []
    boto3.client("s3").create_bucket(Bucket="leaky-exports")
    boto3.client("s3").put_bucket_acl(Bucket="leaky-exports", ACL="public-read")
    one_run()
    assert len(sent) == 1 and sent[0]["event"] == "cloud.findings_changed"
    titles = [f["title"] for f in sent[0]["findings"]["new"]]
    assert any("leaky-exports" in t and "publicly readable" in t for t in titles)
    assert all(f["severity"] in ("critical", "high") for f in sent[0]["findings"]["new"])   # min_severity honoured
    assert "/#/cloud/assessment/" in sent[0]["dashboard_url"]


def test_changeset_is_reviewable_and_never_executable(aws_account, billing_on):
    from fastapi.testclient import TestClient
    from app import security
    from app.main import app
    org = new_org("cloud:professional")
    a = assets.register(org, "u", "cloud_account", "Prod", f"aws:{ACCT}", meta={"role_arn": ROLE, "regions": ["us-east-1"], "account_id": ACCT})
    aid = store.new_id("cla")
    store.x("INSERT INTO cloud_assessments (id, org_id, asset_id, status, categories, created) VALUES (?,?,?,?,?,?)",
            (aid, org, a["id"], "queued", json.dumps(["posture", "iam"]), time.time()))
    asyncio.run(service.run(org, aid))
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "viewer", time.time()))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
    r = tc.get(f"/api/cloud/assessments/{aid}/changeset.sh")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    body = r.text.splitlines()
    executable = [ln for ln in body[1:] if ln.strip() and not ln.startswith("#") and ln.strip() != "set -euo pipefail"]
    assert executable == []                                            # nothing runs unless a human uncomments it
    assert any("put-public-access-block" in ln for ln in body) and any("modify-instance-metadata-options" in ln for ln in body)
    other = new_org("cloud:professional")
    uid2 = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid2, f"{uid2}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (other, uid2, "owner", time.time()))
    tc2 = TestClient(app)
    tc2.cookies.set(security.SESSION_COOKIE, security.create_session(uid2, other, "127.0.0.1", "pytest"))
    assert tc2.get(f"/api/cloud/assessments/{aid}/changeset.sh").status_code == 404     # other tenants cannot read it
