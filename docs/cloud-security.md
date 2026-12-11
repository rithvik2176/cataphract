# Cloud security (AWS)

The Cloud division assesses AWS accounts **read-only**: configuration checks, IAM privilege analysis and
evidence-backed attack paths. Cataphract never stores your AWS credentials and never changes anything in your account;
every fix is a proposal you review and run yourself.

> **Beta.** The Cloud division has been tested against a simulated AWS, not yet a real account. Start with a
> non-production account.

## How access works

1. **Settings come from Cataphract:** open **Cloud security** (or `GET /api/cloud/setup`). It shows your organization's
   **external ID**, the trust policy and a ready-made **CloudFormation template**.
2. **You create a role** in your AWS account using that template. The role:
   - trusts Cataphract's AWS principal (the operator's `CATAPHRACT_AWS_PRINCIPAL_ARN`);
   - requires `sts:ExternalId` to equal your organization's external ID, which stops another Cataphract customer from
     pointing Cataphract at your role (the confused-deputy problem);
   - has only the AWS-managed `SecurityAudit` and `ViewOnlyAccess` policies.
3. **You connect the account** with the role ARN and the regions to assess (`POST /api/cloud/accounts`, admin, with
   `"authorized": true`).
4. **Each assessment** calls `sts:AssumeRole` and gets 1-hour temporary credentials that live only in memory.

### The read-only guard

Every AWS API call goes through a guard before it is signed:

- only `Describe*`, `Get*`, `List*`, `Lookup*`, `Search*` and `Head*` operations (plus the STS calls needed to start the
  session and the IAM credential report) are allowed;
- reads that would return secret material are refused even though they're reads: `s3:GetObject`,
  `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, `lambda:GetFunction`,
  `ecr:GetAuthorizationToken`, `sts:GetSessionToken` and `sts:GetFederationToken`.

So even a role you accidentally over-privileged can't be used to change or read the contents of anything.

## Checks

| Check | Finds |
|---|---|
| `AWS-IAM-ROOT-MFA` | Root account without MFA |
| `AWS-IAM-ROOT-KEYS` | Root account with access keys |
| `AWS-IAM-PASSWORD-POLICY` | Weak or missing IAM password policy |
| `AWS-IAM-USER-NO-MFA` | Console users without MFA |
| `AWS-IAM-OLD-KEY` | Access keys older than the rotation limit |
| `AWS-IAM-ADMIN-PRINCIPAL` | Principals with administrator access |
| `AWS-IAM-WILDCARD-POLICY` | Policies granting `*` actions on `*` resources |
| `AWS-IAM-PRIVESC` | Permission combinations that allow privilege escalation (for example `iam:PassRole` with a compute service) |
| `AWS-IAM-TRUST-PUBLIC` | Roles anyone can assume |
| `AWS-IAM-TRUST-EXTERNAL` | Roles trusting external accounts without an external ID |
| `AWS-S3-PUBLIC` | Publicly readable buckets |
| `AWS-S3-NO-BPA` | Buckets without Block Public Access |
| `AWS-EC2-SG-OPEN-ALL` | Security groups open to the internet on all ports |
| `AWS-EC2-SG-OPEN-ADMIN` | SSH, RDP and other admin ports open to the internet |
| `AWS-EC2-SG-OPEN-DB` | Database ports open to the internet |
| `AWS-EC2-IMDSV1` | Instances still allowing IMDSv1 (SSRF-reachable credentials) |
| `AWS-EBS-UNENCRYPTED`, `AWS-EBS-DEFAULT-OFF` | Unencrypted volumes; default encryption off |
| `AWS-RDS-PUBLIC`, `AWS-RDS-UNENCRYPTED` | Publicly accessible or unencrypted databases |
| `AWS-KMS-NO-ROTATION` | Customer keys without rotation |
| `AWS-CT-NO-MULTIREGION`, `AWS-CT-NO-VALIDATION` | No multi-region CloudTrail; log file validation off |

Each finding names the resource, carries the API evidence that established it, and proposes a fix as an AWS CLI
command or policy JSON.

## Cloud attack paths

Individually modest weaknesses often combine into a path to data or control of the account. Cataphract builds those
paths from what it observed, for example:

- an internet-facing instance running with an administrator role;
- an internet-facing instance whose role can read a sensitive data store;
- an S3 bucket readable by anyone;
- a role anyone can assume that has administrator access, or can read data.

Every edge carries its evidence. A step Cataphract didn't observe (such as "an attacker gets code execution on the
instance") is included only as a labelled **inferred** precondition. Policies are evaluated conservatively: conditions
on Allow statements aren't evaluated (those edges are marked conditional), and `NotAction`/`NotResource` aren't
expanded. Each path names the step to **fix first** to break it.

Cloud paths join web and AI findings in the [unified attack graph](intelligence-posture-compliance.md#the-attack-graph).
For example, an SSRF on a web app hosted on one of your instances connects to that instance's role and what it can
reach.

## Running assessments

| Action | Endpoint |
|---|---|
| Start an assessment (5 credits) | `POST /api/cloud/accounts/{asset_id}/assess` |
| List / view assessments | `GET /api/cloud/assessments`, `GET /api/cloud/assessments/{id}` |
| Every proposed fix as one script | `GET /api/cloud/assessments/{id}/changeset.sh`. Every command is commented out; uncomment what you accept after review |
| Schedule | `PUT /api/cloud/accounts/{asset_id}/schedule` with `interval_minutes` (15–43200, at least your plan's minimum; `null` turns it off), alert `channel_ids` and `min_severity` |

Scheduled assessments compare against the previous run and alert on new issues through your
[alert channels](attack-surface-and-monitoring.md#alert-channels).
