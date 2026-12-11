"""AWS access for cloud posture assessments: cross-account role assumption and a hard read-only guard.

Connection model (no customer secrets are ever stored):
  * The customer creates an IAM role in their account that trusts Cataphract's AWS principal
    (CATAPHRACT_AWS_PRINCIPAL_ARN), with the AWS-managed SecurityAudit and ViewOnlyAccess policies, and the condition
    sts:ExternalId == the org's external ID (shown on the setup page). The external ID stops another Cataphract
    customer from pointing us at this role (the confused-deputy problem).
  * For each assessment Cataphract calls sts:AssumeRole with its own base credentials (the standard boto3 chain: env,
    instance or task role) and gets 1-hour temporary credentials that live only in memory.
  * Every AWS API call goes through READ_ONLY_GUARD: any operation that is not a Describe/Get/List-style read is
    refused before it is signed, so even a misconfigured over-privileged role can never be used to change anything.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Dict, List, Optional

from .. import config, store

ROLE_ARN_RX = re.compile(r"^arn:aws(-us-gov|-cn)?:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
REGION_RX = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
DEFAULT_REGIONS = ["us-east-1"]
SESSION_SECONDS = 3600

# Read-only allow-list. STS calls are needed to establish the session; everything else must be a read.
_READ_PREFIXES = ("Describe", "Get", "List", "Lookup", "Search", "Head")
_ALLOWED_EXTRA = {("iam", "GenerateCredentialReport"), ("sts", "AssumeRole"), ("sts", "GetCallerIdentity")}
# Reads that would return secret material: refused even though they are reads.
_SECRET_READS = {("secretsmanager", "GetSecretValue"), ("ssm", "GetParameter"), ("ssm", "GetParameters"),
                 ("ssm", "GetParametersByPath"), ("kms", "Decrypt"), ("s3", "GetObject"), ("lambda", "GetFunction"),
                 ("ecr", "GetAuthorizationToken"), ("sts", "GetSessionToken"), ("sts", "GetFederationToken")}


class CloudError(Exception):
    pass


class WriteBlocked(CloudError):
    pass


def _service(model) -> str:
    return (model.service_model.endpoint_prefix or model.service_model.service_name).lower()


def read_only_guard(model, **kwargs):
    """botocore `before-call` hook: refuse anything that is not an allow-listed read."""
    svc, op = _service(model), model.name
    if (svc, op) in _SECRET_READS:
        raise WriteBlocked(f"{svc}:{op} is refused: Cataphract never reads secret values")
    if (svc, op) in _ALLOWED_EXTRA or op.startswith(_READ_PREFIXES):
        return None
    raise WriteBlocked(f"{svc}:{op} is refused: cloud assessments are read-only")


def external_id(org_id: str) -> str:
    """The organization's external ID: random, stored once, and never changed, because the customer writes it into the
    trust policy of a role in their own account. (Until migration 17 it was derived from the master key, so rotating
    that key would have broken every connected account.)"""
    for _ in range(2):
        r = store.q("SELECT aws_external_id AS v FROM orgs WHERE id=?", (org_id,), one=True)
        if not r:
            raise CloudError("Unknown organization")
        if r["v"]:
            return r["v"]
        store.x("UPDATE orgs SET aws_external_id=? WHERE id=? AND aws_external_id IS NULL", (f"ctph-{secrets.token_hex(16)}", org_id))
    raise CloudError("The external ID could not be stored")


def derived_external_id(org_id: str) -> str:
    """The ID as it was derived before it was stored. Only migration 17 uses it, to keep the IDs customers already have."""
    from ..security import fernet
    fernet()  # creates the master key file on first use
    key = (config.MASTER_KEY or _key_file()).encode()
    return "ctph-" + hmac.new(key, f"aws-external-id:{org_id}".encode(), hashlib.sha256).hexdigest()[:32]


def _key_file() -> str:
    p = config.DATA_DIR / "master.key"
    return p.read_text().strip() if p.exists() else ""


def validate_role_arn(arn: str) -> str:
    arn = (arn or "").strip()
    m = ROLE_ARN_RX.match(arn)
    if not m:
        raise CloudError("Role ARN must look like arn:aws:iam::123456789012:role/CataphractAudit")
    return m.group(2)


def validate_regions(regions: Optional[List[str]]) -> List[str]:
    regions = [r.strip().lower() for r in (regions or DEFAULT_REGIONS) if r and r.strip()]
    if not regions or len(regions) > 20 or any(not REGION_RX.match(r) for r in regions):
        raise CloudError("Regions must be 1-20 AWS region names such as us-east-1, ap-south-1")
    return sorted(set(regions))


def _guarded(session):
    session.events.register("before-call", read_only_guard)
    return session


def base_session():
    import boto3
    return _guarded(boto3.Session())


def assume(role_arn: str, ext_id: str, region: str = "us-east-1"):
    """Temporary, guarded session in the customer's account. Raises CloudError with a customer-safe message."""
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
    try:
        sts = base_session().client("sts", region_name=region)
        r = sts.assume_role(RoleArn=role_arn, RoleSessionName="cataphract-assessment", ExternalId=ext_id,
                            DurationSeconds=SESSION_SECONDS)
    except NoCredentialsError:
        raise CloudError("This Cataphract instance has no AWS credentials to assume roles with "
                         "(set CATAPHRACT_AWS_PRINCIPAL_ARN and provide credentials to the server).")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        raise CloudError(f"AssumeRole failed ({code}). Check the role's trust policy, the external ID and the account ID.")
    except BotoCoreError as e:
        raise CloudError(f"AWS connection failed: {type(e).__name__}")
    c = r["Credentials"]
    return _guarded(boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                  aws_session_token=c["SessionToken"], region_name=region))


def verify(role_arn: str, ext_id: str) -> Dict:
    """Assume the role and confirm the session really is in the account the ARN names."""
    account = validate_role_arn(role_arn)
    sess = assume(role_arn, ext_id)
    ident = sess.client("sts").get_caller_identity()
    if ident.get("Account") != account:
        raise CloudError("The assumed session belongs to a different account than the role ARN")
    return {"account_id": account, "arn": ident.get("Arn")}


def trust_policy(org_id: str) -> Dict:
    principal = config.AWS_PRINCIPAL_ARN or "arn:aws:iam::<CATAPHRACT_ACCOUNT_ID>:root"
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": external_id(org_id)}}}]}


def cloudformation_template(org_id: str) -> Dict:
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Read-only role for Cataphract cloud security assessments (SecurityAudit + ViewOnlyAccess).",
        "Resources": {"CataphractAuditRole": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": "CataphractAudit", "MaxSessionDuration": SESSION_SECONDS,
            "AssumeRolePolicyDocument": trust_policy(org_id),
            "ManagedPolicyArns": ["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"]}}},
        "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["CataphractAuditRole", "Arn"]}}},
    }
