"""Licence risk for dependencies, and infrastructure-as-code scanning."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import store, taxonomy  # noqa: E402
from app.codeintel import iac  # noqa: E402
from app.intel import licenses  # noqa: E402


# ================================================================== licences
@pytest.mark.parametrize("expr,cat", [
    ("MIT", "permissive"), ("Apache-2.0", "permissive"), ("BSD-3-Clause", "permissive"), ("ISC", "permissive"),
    ("MIT OR GPL-3.0-only", "permissive"),            # a choice: take the permissive option
    ("MIT AND GPL-2.0", "strong_copyleft"),           # both apply: the strictest wins
    ("(LGPL-2.1+ OR MIT)", "permissive"), ("LGPL-3.0", "weak_copyleft"), ("MPL-2.0", "weak_copyleft"),
    ("GPL-3.0-or-later", "strong_copyleft"), ("AGPL-3.0", "network_copyleft"), ("SSPL-1.0", "network_copyleft"),
    ("CC-BY-NC-4.0", "non_commercial"), ("BUSL-1.1", "non_commercial"), ("Unlicense", "public_domain"),
    ("CC0-1.0", "public_domain"), ("", "unknown"), (None, "unknown"), ("NOASSERTION", "unknown"),
])
def test_categorize(expr, cat):
    assert licenses.categorize(expr) == cat


def test_resolve_prefers_lockfile_then_cache_then_depsdev(monkeypatch):
    store.init()
    calls = []

    async def fake_depsdev(client, dep):
        calls.append(dep["name"])
        return {"left-pad": ["WTFPL"], "evil-lib": ["AGPL-3.0"]}.get(dep["name"], [])
    monkeypatch.setattr(licenses, "_depsdev", fake_depsdev)
    import secrets
    v = "1.0." + secrets.token_hex(3)                 # fresh versions so earlier runs' cache can't answer
    deps = [{"ecosystem": "npm", "name": "react", "version": v, "license": "MIT", "direct": True, "file": "package-lock.json", "line": 9},
            {"ecosystem": "npm", "name": "left-pad", "version": v, "direct": False, "file": "package-lock.json", "line": 20},
            {"ecosystem": "PyPI", "name": "evil-lib", "version": v, "direct": True, "file": "requirements.txt", "line": 3},
            {"ecosystem": "RubyGems", "name": "rack", "version": v, "direct": True, "file": "Gemfile.lock", "line": 4}]
    lic = asyncio.run(licenses.resolve(deps))
    assert calls == ["left-pad", "evil-lib"] or sorted(calls) == ["evil-lib", "left-pad"]   # react from the lockfile; rack unsupported
    assert lic[f"npm|react|{v}"] == ["MIT"] and lic[f"PyPI|evil-lib|{v}"] == ["AGPL-3.0"]
    calls.clear()
    asyncio.run(licenses.resolve(deps))
    assert calls == []                                                                          # second run: all from cache
    report = licenses.assess(deps, lic)
    assert [i["name"] for i in report["issues"]] == ["evil-lib", "rack"]                        # most restrictive first
    assert report["issues"][0]["severity"] == "high" and report["issues"][0]["category"] == "network_copyleft"
    assert report["issues"][1]["category"] == "unknown" and report["needs_review"] == 1
    assert report["counts"]["permissive"] == 1 and report["counts"]["public_domain"] == 1


def test_lookups_off_still_uses_lockfile_licences(monkeypatch):
    from app import config
    monkeypatch.setattr(config, "LICENSES_ENABLED", False)

    async def boom(client, dep):
        raise AssertionError("no network lookups when disabled")
    monkeypatch.setattr(licenses, "_depsdev", boom)
    import secrets
    deps = [{"ecosystem": "npm", "name": "x" + secrets.token_hex(3), "version": "1.0.0", "license": "ISC"}]
    assert list(asyncio.run(licenses.resolve(deps)).values()) == [["ISC"]]


# ================================================================== infrastructure as code
TF_BAD = '''
provider "aws" { region = "us-east-1" }

resource "aws_s3_bucket" "logs" {
  bucket = "acme-logs"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]   # public HTTPS is fine
  }
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  publicly_accessible = true
  password            = "hunter2-prod"
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_instance" "app" {
  ami           = "ami-123"
  instance_type = "t3.micro"
}
'''
TF_GOOD = '''
resource "aws_s3_bucket" "logs" { bucket = "acme-logs" }
resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
resource "aws_db_instance" "main" {
  publicly_accessible = false
  storage_encrypted   = true
  password            = var.db_password
}
resource "aws_instance" "app" {
  ami = "ami-123"
  metadata_options {
    http_tokens = "required"
  }
}
'''
CFN = '''AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Data:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
      BucketName: !Sub "${AWS::StackName}-data"
  DbSg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: db
      VpcId: !Ref Vpc
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIp: 0.0.0.0/0
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      PubliclyAccessible: true
      StorageEncrypted: true
'''
K8S = '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: acme/api:latest
          securityContext:
            privileged: true
          env:
            - name: DB_PASSWORD
              value: supersecret
---
apiVersion: v1
kind: Pod
metadata:
  name: safe
spec:
  securityContext:
    runAsNonRoot: true
  containers:
    - name: app
      image: acme/app@sha256:abc123
      securityContext:
        allowPrivilegeEscalation: false
      resources:
        limits: {cpu: "500m", memory: "256Mi"}
      env:
        - name: DB_PASSWORD
          valueFrom: {secretKeyRef: {name: db, key: password}}
'''
DOCKERFILE_BAD = '''FROM python
ADD https://example.com/tool.tar.gz /opt/
RUN curl -fsSL https://get.example.com/install.sh | sh
ENV API_KEY=sk-live-123
CMD ["python", "app.py"]
'''
DOCKERFILE_GOOD = '''FROM python:3.12-slim AS build
RUN pip install --no-cache-dir flask
FROM python:3.12-slim
COPY --from=build /usr/local /usr/local
RUN useradd -r app
USER app
CMD ["python", "app.py"]
'''
COMPOSE = '''services:
  db:
    image: postgres:16
    privileged: true
    environment:
      POSTGRES_PASSWORD: example
  app:
    image: acme/app:1.2
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
'''


def ids(findings):
    return {f["check_id"] for f in findings}


def test_terraform_misconfigurations_found():
    f = iac.scan_terraform(TF_BAD, "main.tf")
    assert {"IAC-TF-S3-PUBLIC", "IAC-TF-SG-OPEN-ADMIN", "IAC-TF-RDS-PUBLIC", "IAC-TF-RDS-UNENCRYPTED",
            "IAC-TF-HARDCODED-SECRET", "IAC-TF-IAM-WILDCARD", "IAC-TF-EC2-IMDSV1"} <= ids(f)
    ssh = next(x for x in f if x["check_id"] == "IAC-TF-SG-OPEN-ADMIN")
    assert ssh["resource"] == "aws_security_group.web" and ssh["line"] == 9 and "port 22 (SSH)" in ssh["description"]
    assert not any("443" in x["description"] for x in f)                      # public HTTPS is not flagged


def test_terraform_safe_config_is_quiet():
    assert iac.scan_terraform(TF_GOOD, "main.tf") == []


def test_cloudformation_with_short_form_tags():
    docs = iac._yaml_docs(CFN)
    assert docs, "!Ref / !Sub must not break parsing"
    f = iac.scan_cloudformation(docs[0], CFN, "stack.yaml")
    assert ids(f) == {"IAC-CFN-S3-PUBLIC", "IAC-CFN-SG-OPEN-DB", "IAC-CFN-RDS-PUBLIC"}       # StorageEncrypted: true -> no finding
    assert next(x for x in f if x["check_id"] == "IAC-CFN-SG-OPEN-DB")["resource"] == "DbSg"


def test_kubernetes_risky_workload_flagged_and_hardened_pod_quiet():
    docs = iac._yaml_docs(K8S)
    bad = iac.scan_kubernetes(docs[0], K8S, "k8s.yaml")
    assert {"IAC-K8S-HOST-NAMESPACE", "IAC-K8S-PRIVILEGED", "IAC-K8S-IMAGE-LATEST", "IAC-K8S-SECRET-IN-ENV",
            "IAC-K8S-NO-LIMITS", "IAC-K8S-ROOT"} <= ids(bad)
    assert iac.scan_kubernetes(docs[1], K8S, "k8s.yaml") == []


def test_dockerfile_checks():
    bad = iac.scan_dockerfile(DOCKERFILE_BAD, "Dockerfile")
    assert ids(bad) == {"IAC-DOCKER-UNPINNED-BASE", "IAC-DOCKER-ADD-URL", "IAC-DOCKER-CURL-PIPE-SH", "IAC-DOCKER-SECRET", "IAC-DOCKER-ROOT"}
    assert iac.scan_dockerfile(DOCKERFILE_GOOD, "Dockerfile") == []      # multi-stage, pinned, non-root, stage refs ignored


def test_compose_checks():
    f = iac.scan_compose(iac._yaml_docs(COMPOSE)[0], COMPOSE, "docker-compose.yml")
    assert ids(f) == {"IAC-COMPOSE-PRIVILEGED", "IAC-COMPOSE-SECRET"}
    assert all(x["resource"] == "db" for x in f)                        # ${DB_PASSWORD} interpolation is not a literal


def test_scan_walks_a_repository_and_classifies(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").write_text(TF_BAD)
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "api.yaml").write_text(K8S)
    (tmp_path / "Dockerfile").write_text(DOCKERFILE_BAD)
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "stack.yaml").write_text(CFN)
    (tmp_path / "config.yaml").write_text("debug: true\n")                         # not IaC
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.tf").write_text(TF_BAD)                     # skipped directory
    r = iac.scan(tmp_path)
    assert r["by_kind"] == {"terraform": 1, "kubernetes": 1, "dockerfile": 1, "compose": 1, "cloudformation": 1}
    assert r["counts"]["high"] >= 8 and r["findings"][0]["severity"] == "high"
    assert all(taxonomy.classify(f) in {"access", "crypto", "secrets", "components", "logic", "exposure"} for f in r["findings"])


TF_MODULE = """
variable "ports" { default = [22, 443] }

resource "aws_iam_role_policy" "ci" {
  name   = "ci"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
}
EOF
}

resource "aws_security_group" "dyn" {
  name = "dyn-${var.env}"
  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}

resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

data "aws_iam_policy_document" "ok" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::acme/*"]
  }
}

data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
"""


def test_terraform_module_constructs():
    got = sorted((f["check_id"], f["resource"]) for f in iac.scan_terraform(TF_MODULE, "mod.tf"))
    assert got == [("IAC-TF-IAM-WILDCARD", "aws_iam_policy_document.admin"),     # data policy document
                   ("IAC-TF-IAM-WILDCARD", "aws_iam_role_policy.ci"),            # heredoc JSON policy
                   ("IAC-TF-SG-OPEN-ADMIN", "aws_security_group_rule.rdp"),      # standalone rule
                   ("IAC-TF-SG-OPEN-VARIABLE", "aws_security_group.dyn")]        # dynamic block, ports from a variable


def test_requirements_keeps_packages_named_http():
    """httpx, httpcore, httplib2... were dropped as if they were URL requirements, so never checked for advisories."""
    from app.intel.sca import parse_requirements
    deps, unpinned = parse_requirements("httpx==0.27.2\nhttpcore==1.0.5\nhttplib2>=0.22\n"
                                        "https://example.com/pkg-1.0.whl\nhttp://example.com/x.tar.gz\n# comment\n", "requirements.txt")
    assert [(d["name"], d["version"]) for d in deps] == [("httpx", "0.27.2"), ("httpcore", "1.0.5")]
    assert [u["name"] for u in unpinned] == ["httplib2"]
