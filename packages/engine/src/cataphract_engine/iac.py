"""Infrastructure-as-code scanning: Terraform, CloudFormation, Kubernetes manifests, Dockerfiles and docker-compose.

Static only: files are parsed, never applied or executed. Terraform uses a small block parser (resource/data blocks,
nested blocks, attributes; strings, heredocs and comments respected); YAML uses PyYAML's safe loader with
CloudFormation's short-form tags (!Ref, !Sub, ...) accepted as plain values. Each finding carries the file, line,
resource and a concrete fix. Checks mirror the live AWS checks (cloud/checks.py) so a misconfiguration is caught
before it is deployed as well as after.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

MAX_FILES, MAX_BYTES = 400, 1_000_000
SKIP_DIRS = {".git", "node_modules", "vendor", ".terraform", "dist", "build", ".venv", "venv", "__pycache__", "site-packages"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM"}
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis",
            9200: "Elasticsearch", 5984: "CouchDB", 11211: "Memcached"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
SECRET_NAME = re.compile(r"(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)", re.I)
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _f(kind, check_id, severity, title, file, line, resource, description, remediation, cwe):
    return {"kind": kind, "check_id": check_id, "severity": severity, "title": title, "file": file, "line": line,
            "resource": resource, "description": description, "remediation": remediation, "cwe": cwe}


def _ports_cover(lo: int, hi: int, ports: Iterable[int]) -> List[int]:
    return [p for p in ports if lo <= p <= hi]


def _exposure(kind, cid, file, line, res, lo, hi, proto, cidrs) -> List[Dict]:
    """Findings for one ingress rule open to the internet."""
    open_ = sorted(set(cidrs) & OPEN_CIDRS)
    if not open_:
        return []
    src = " and ".join(open_)
    if proto in ("-1", "all") or (lo <= 0 and hi >= 65535):
        return [_f(kind, f"{cid}-SG-OPEN-ALL", "high", "Security group open to the internet on all ports", file, line, res,
                   f"{res} allows every port from {src}.", "Allow only the ports the service needs, from known address ranges.", "CWE-284")]
    out = []
    for p in _ports_cover(lo, hi, ADMIN_PORTS):
        out.append(_f(kind, f"{cid}-SG-OPEN-ADMIN", "high", f"{ADMIN_PORTS[p]} open to the internet", file, line, res,
                      f"{res} allows port {p} ({ADMIN_PORTS[p]}) from {src}.",
                      "Restrict administration ports to a VPN or bastion range, or use SSM Session Manager instead.", "CWE-284"))
    for p in _ports_cover(lo, hi, DB_PORTS):
        out.append(_f(kind, f"{cid}-SG-OPEN-DB", "high", f"{DB_PORTS[p]} open to the internet", file, line, res,
                      f"{res} allows database port {p} ({DB_PORTS[p]}) from {src}.",
                      "Keep databases on private subnets and allow only the application's security group.", "CWE-284"))
    return out


def _wildcard_statements(policy) -> bool:
    """True when a policy document allows Action * on Resource *."""
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return bool(re.search(r'"Action"\s*:\s*"\*"', policy) and re.search(r'"Resource"\s*:\s*"\*"', policy)
                        and not re.search(r'"Effect"\s*:\s*"Deny"', policy))
    stmts = (policy or {}).get("Statement") if isinstance(policy, dict) else None
    stmts = stmts if isinstance(stmts, list) else [stmts] if isinstance(stmts, dict) else []
    for s in stmts:
        if not isinstance(s, dict) or str(s.get("Effect", "Allow")) != "Allow":
            continue
        acts = s.get("Action") if isinstance(s.get("Action"), list) else [s.get("Action")]
        ress = s.get("Resource") if isinstance(s.get("Resource"), list) else [s.get("Resource")]
        if "*" in acts and "*" in ress:
            return True
    return False


# ================================================================== Terraform
_TF_BLOCK = re.compile(r'^[ \t]*(resource|data)[ \t]+"([^"]+)"[ \t]+"([^"]+)"[ \t]*\{', re.M)


def _match_brace(text: str, i: int) -> int:
    """Index of the brace closing the one at text[i]; strings, heredocs and comments are skipped."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c == "#" or text.startswith("//", i):
            i = text.find("\n", i)
            i = n if i < 0 else i
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 1
        elif text.startswith("<<", i):
            m = re.match(r"<<-?([A-Z_]+)\n", text[i:])
            if m:
                end = re.search(rf"^\s*{m.group(1)}\s*$", text[i + m.end():], re.M)
                i = i + m.end() + (end.end() if end else len(text))
                continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n


def _tf_attrs(body: str) -> Tuple[Dict[str, str], List[Tuple[str, str]]]:
    """Top-level attributes (raw values) and nested blocks (name, body) of a block body."""
    attrs, blocks, i = {}, [], 0
    while i < len(body):
        m = re.compile(r'[ \t]*([A-Za-z_][\w-]*)((?:[ \t]+"[^"]*")*)[ \t]*(=)?[ \t]*(\{)?').match(body, i)
        line_end = body.find("\n", i)
        line_end = len(body) if line_end < 0 else line_end
        if m and m.group(4) and not m.group(3):            # nested block:  ingress {   or   dynamic "ingress" {
            close = _match_brace(body, m.end() - 1)
            labels = re.findall(r'"([^"]*)"', m.group(2) or "")
            blocks.append((m.group(1) + (":" + labels[0] if labels else ""), body[m.end():close]))
            i = close + 1
            continue
        if m and m.group(3):                                # attribute:  key = value  (value may span brackets)
            start = m.end() - (1 if m.group(4) else 0)
            if body[start:start + 1] in "[{":
                close = _match_brace(body.replace("[", "{").replace("]", "}"), start)
                attrs[m.group(1)] = body[start:close + 1]
                i = close + 1
                continue
            if body.startswith("<<", start):
                hm = re.match(r"<<-?([A-Z_]+)\n", body[start:])
                if hm:
                    end = re.search(rf"^\s*{hm.group(1)}\s*$", body[start + hm.end():], re.M)
                    stop = start + hm.end() + (end.start() if end else 0)
                    attrs[m.group(1)] = body[start + hm.end():stop]
                    i = start + hm.end() + (end.end() if end else 0)
                    continue
            first = body[start:line_end]
            opened = sum(first.count(c) for c in "([{") - sum(first.count(c) for c in ")]}")
            if opened > 0:                                  # e.g. policy = jsonencode({ ... spanning lines ... })
                depth, j = 0, start
                while j < len(body):
                    ch = body[j]
                    if ch == '"':
                        j += 1
                        while j < len(body) and body[j] != '"':
                            j += 2 if body[j] == "\\" else 1
                    elif ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                attrs[m.group(1)] = body[start:j + 1]
                i = j + 1
                continue
            attrs[m.group(1)] = first.split("#")[0].strip()
        i = line_end + 1
    return attrs, blocks


def _unq(v: Optional[str]) -> str:
    return (v or "").strip().strip('"')


def _tf_list(v: Optional[str]) -> List[str]:
    return re.findall(r'"([^"]*)"', v or "")


def _tf_int(v: Optional[str], default: int) -> int:
    try:
        return int(_unq(v))
    except ValueError:
        return default


def _literal(v: Optional[str]) -> bool:
    s = (v or "").strip()
    return s.startswith('"') and len(s) > 2 and not s.startswith('"${') and "var." not in s and "data." not in s


def scan_terraform(text: str, file: str) -> List[Dict]:
    out = []
    for m in _TF_BLOCK.finditer(text):
        kind_, rtype, name = m.groups()
        close = _match_brace(text, m.end() - 1)
        body, line = text[m.end():close], text.count("\n", 0, m.start()) + 1
        attrs, blocks = _tf_attrs(body)
        res = f"{rtype}.{name}"
        if kind_ == "resource" and rtype in ("aws_s3_bucket", "aws_s3_bucket_acl") and _unq(attrs.get("acl")) in ("public-read", "public-read-write"):
            out.append(_f("terraform", "IAC-TF-S3-PUBLIC", "high", "S3 bucket is publicly readable", file, line, res,
                          f"{res} sets acl = \"{_unq(attrs.get('acl'))}\", so anyone on the internet can list or read objects.",
                          "Remove the public ACL and add an aws_s3_bucket_public_access_block with every setting true.", "CWE-732"))
        if rtype == "aws_s3_bucket_public_access_block":
            off = [k for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
                   if _unq(attrs.get(k)) == "false"]
            if off:
                out.append(_f("terraform", "IAC-TF-S3-BPA-OFF", "medium", "S3 Block Public Access partly disabled", file, line, res,
                              f"{res} turns off {', '.join(off)}.", "Set all four Block Public Access settings to true.", "CWE-732"))
        if rtype in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            rules = [b for n, b in blocks if n == "ingress"] if rtype == "aws_security_group" else (
                [body] if rtype != "aws_security_group_rule" or _unq(attrs.get("type")) == "ingress" else [])
            for n, b in blocks:                              # dynamic "ingress" { content { ... } }
                if n == "dynamic:ingress":
                    rules += [cb for cn, cb in _tf_attrs(b)[1] if cn == "content"]
            for rb in rules:
                ra, _ = _tf_attrs(rb) if rb is not body else (attrs, [])
                cidrs = _tf_list(ra.get("cidr_blocks")) + _tf_list(ra.get("ipv6_cidr_blocks")) + [_unq(ra.get("cidr_ipv4")), _unq(ra.get("cidr_ipv6"))]
                proto = _unq(ra.get("protocol") or ra.get("ip_protocol") or "tcp")
                fp, tp = _unq(ra.get("from_port")), _unq(ra.get("to_port"))
                if (fp and not fp.lstrip("-").isdigit()) or (tp and not tp.lstrip("-").isdigit()):
                    if set(cidrs) & OPEN_CIDRS:              # ports come from a variable: can't be resolved statically
                        out.append(_f("terraform", "IAC-TF-SG-OPEN-VARIABLE", "medium", "Ingress open to the internet on variable ports",
                                      file, line, res, f"{res} opens ports set by {fp or tp} to the whole internet; which ports depends on the variable's value.",
                                      "Make sure the variable never includes administration or database ports, or restrict the source range.", "CWE-284"))
                    continue
                out += _exposure("terraform", "IAC-TF", file, line, res, _tf_int(ra.get("from_port"), 0),
                                 _tf_int(ra.get("to_port"), 65535), proto, cidrs)
        if rtype in ("aws_db_instance", "aws_rds_cluster"):
            if _unq(attrs.get("publicly_accessible")) == "true":
                out.append(_f("terraform", "IAC-TF-RDS-PUBLIC", "high", "Database is publicly accessible", file, line, res,
                              f"{res} sets publicly_accessible = true.", "Set publicly_accessible = false and reach it from inside the VPC.", "CWE-284"))
            if _unq(attrs.get("storage_encrypted")) != "true":
                out.append(_f("terraform", "IAC-TF-RDS-UNENCRYPTED", "medium", "Database storage is not encrypted", file, line, res,
                              f"{res} does not set storage_encrypted = true.", "Set storage_encrypted = true (optionally with kms_key_id).", "CWE-311"))
        if rtype == "aws_ebs_volume" and _unq(attrs.get("encrypted")) != "true":
            out.append(_f("terraform", "IAC-TF-EBS-UNENCRYPTED", "medium", "EBS volume is not encrypted", file, line, res,
                          f"{res} does not set encrypted = true.", "Set encrypted = true, or enable EBS encryption by default for the account.", "CWE-311"))
        if rtype == "aws_instance":
            meta = next((_tf_attrs(b)[0] for n, b in blocks if n == "metadata_options"), {})
            if _unq(meta.get("http_tokens")) != "required":
                out.append(_f("terraform", "IAC-TF-EC2-IMDSV1", "medium", "Instance allows IMDSv1", file, line, res,
                              f"{res} doesn't require IMDSv2 tokens, so an SSRF in an app on it can read the instance role's credentials.",
                              'Add metadata_options { http_tokens = "required" }.', "CWE-1188"))
        if rtype in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
            pol = attrs.get("policy", "")
            if _wildcard_statements(re.sub(r"^jsonencode\(|\)$", "", pol.strip())) or re.search(r'Action\s*=\s*"\*"[\s\S]{0,200}Resource\s*=\s*"\*"', pol):
                out.append(_f("terraform", "IAC-TF-IAM-WILDCARD", "high", "IAM policy allows every action on every resource", file, line, res,
                              f"{res} grants Action \"*\" on Resource \"*\": full administrator access.",
                              "Grant only the actions and resources the principal needs.", "CWE-269"))
        if kind_ == "data" and rtype == "aws_iam_policy_document":
            for n, b in blocks:
                if n == "statement":
                    sa, _ = _tf_attrs(b)
                    if _unq(sa.get("effect") or '"Allow"') == "Allow" and "*" in _tf_list(sa.get("actions")) and "*" in _tf_list(sa.get("resources")):
                        out.append(_f("terraform", "IAC-TF-IAM-WILDCARD", "high", "IAM policy allows every action on every resource", file, line, res,
                                      f"{res} has a statement allowing actions [\"*\"] on resources [\"*\"].",
                                      "Grant only the actions and resources the principal needs.", "CWE-269"))
        for k, v in attrs.items():
            if SECRET_NAME.search(k) and _literal(v) and not k.endswith(("_arn", "_id", "_name", "_length", "_version")):
                out.append(_f("terraform", "IAC-TF-HARDCODED-SECRET", "high", "Credential hard-coded in Terraform", file, line, res,
                              f"{res} sets {k} to a literal value, which ends up in version control and in state files.",
                              "Use a variable marked sensitive, or read it from a secrets manager (aws_secretsmanager_secret_version).", "CWE-798"))
    return out


# ================================================================== YAML: CloudFormation, Kubernetes, compose
def _yaml_docs(text: str) -> List[dict]:
    try:
        import yaml
    except ImportError:  # PyYAML is optional for the engine: without it only YAML-based checks are skipped
        return []

    class Loader(yaml.SafeLoader):
        pass

    def any_tag(loader, suffix, node):  # !Ref, !Sub, !GetAtt ... read as plain values
        if isinstance(node, yaml.ScalarNode):
            return loader.construct_scalar(node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_mapping(node)
    Loader.add_multi_constructor("!", any_tag)
    try:
        return [d for d in yaml.load_all(text, Loader=Loader) if isinstance(d, dict)]
    except yaml.YAMLError:
        return []


def _line(text: str, *needles: str) -> int:
    for n in needles:
        i = text.find(n)
        if i >= 0:
            return text.count("\n", 0, i) + 1
    return 1


def _cfn_ingress(rules, file, line, res) -> List[Dict]:
    out = []
    for r in rules if isinstance(rules, list) else []:
        if isinstance(r, dict):
            out += _exposure("cloudformation", "IAC-CFN", file, line, res, int(r.get("FromPort", 0) or 0),
                             int(r.get("ToPort", 65535) if r.get("ToPort") not in (None, "") else 65535),
                             str(r.get("IpProtocol", "tcp")), [str(r.get("CidrIp", "")), str(r.get("CidrIpv6", ""))])
    return out


def scan_cloudformation(doc: dict, text: str, file: str) -> List[Dict]:
    out = []
    for name, r in (doc.get("Resources") or {}).items():
        if not isinstance(r, dict):
            continue
        t, p, line = r.get("Type", ""), r.get("Properties") or {}, _line(text, f"{name}:", f'"{name}"')
        if t == "AWS::S3::Bucket":
            if p.get("AccessControl") in ("PublicRead", "PublicReadWrite"):
                out.append(_f("cloudformation", "IAC-CFN-S3-PUBLIC", "high", "S3 bucket is publicly readable", file, line, name,
                              f"{name} sets AccessControl: {p['AccessControl']}.", "Remove AccessControl and set PublicAccessBlockConfiguration with all four settings true.", "CWE-732"))
            bpa = p.get("PublicAccessBlockConfiguration") or {}
            off = [k for k, v in bpa.items() if str(v).lower() == "false"]
            if off:
                out.append(_f("cloudformation", "IAC-CFN-S3-BPA-OFF", "medium", "S3 Block Public Access partly disabled", file, line, name,
                              f"{name} turns off {', '.join(off)}.", "Set all four Block Public Access settings to true.", "CWE-732"))
        elif t == "AWS::EC2::SecurityGroup":
            out += _cfn_ingress(p.get("SecurityGroupIngress"), file, line, name)
        elif t == "AWS::EC2::SecurityGroupIngress":
            out += _cfn_ingress([p], file, line, name)
        elif t in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
            if str(p.get("PubliclyAccessible")).lower() == "true":
                out.append(_f("cloudformation", "IAC-CFN-RDS-PUBLIC", "high", "Database is publicly accessible", file, line, name,
                              f"{name} sets PubliclyAccessible: true.", "Set PubliclyAccessible: false.", "CWE-284"))
            if str(p.get("StorageEncrypted")).lower() != "true":
                out.append(_f("cloudformation", "IAC-CFN-RDS-UNENCRYPTED", "medium", "Database storage is not encrypted", file, line, name,
                              f"{name} does not set StorageEncrypted: true.", "Set StorageEncrypted: true.", "CWE-311"))
        elif t == "AWS::EC2::Volume" and str(p.get("Encrypted")).lower() != "true":
            out.append(_f("cloudformation", "IAC-CFN-EBS-UNENCRYPTED", "medium", "EBS volume is not encrypted", file, line, name,
                          f"{name} does not set Encrypted: true.", "Set Encrypted: true.", "CWE-311"))
        elif t in ("AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
            docs = [p.get("PolicyDocument")] + [x.get("PolicyDocument") for x in p.get("Policies") or [] if isinstance(x, dict)]
            if any(_wildcard_statements(d) for d in docs if d):
                out.append(_f("cloudformation", "IAC-CFN-IAM-WILDCARD", "high", "IAM policy allows every action on every resource", file, line, name,
                              f"{name} allows Action \"*\" on Resource \"*\".", "Grant only the actions and resources needed.", "CWE-269"))
    return out


WORKLOADS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "ReplicationController"}


def _pod_spec(doc: dict) -> dict:
    spec = doc.get("spec") or {}
    if doc.get("kind") == "Pod":
        return spec
    if doc.get("kind") == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    return ((spec.get("template") or {}).get("spec") or {})


def scan_kubernetes(doc: dict, text: str, file: str) -> List[Dict]:
    out = []
    if doc.get("kind") not in WORKLOADS:
        return out
    name = f"{doc['kind']}/{(doc.get('metadata') or {}).get('name', '?')}"
    pod = _pod_spec(doc)
    psc = pod.get("securityContext") or {}
    base = _line(text, f"name: {(doc.get('metadata') or {}).get('name', '')}", "kind:")
    for k, label in (("hostNetwork", "host network"), ("hostPID", "host process namespace"), ("hostIPC", "host IPC namespace")):
        if pod.get(k) is True:
            out.append(_f("kubernetes", "IAC-K8S-HOST-NAMESPACE", "high", f"Pod shares the {label}", file, _line(text, f"{k}: true"), name,
                          f"{name} sets {k}: true, so a compromised container can see and reach the node's {label}.", f"Remove {k}.", "CWE-284"))
    for v in pod.get("volumes") or []:
        if isinstance(v, dict) and "hostPath" in v:
            out.append(_f("kubernetes", "IAC-K8S-HOSTPATH", "medium", "Pod mounts a host path", file, _line(text, "hostPath"), name,
                          f"{name} mounts {(v.get('hostPath') or {}).get('path', 'a host directory')} from the node.",
                          "Use a PersistentVolume, ConfigMap or emptyDir instead of hostPath.", "CWE-284"))
    for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
        if not isinstance(c, dict):
            continue
        cn = f"{name} › {c.get('name', '?')}"
        line = _line(text, f"name: {c.get('name', '')}") or base
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            out.append(_f("kubernetes", "IAC-K8S-PRIVILEGED", "high", "Privileged container", file, _line(text, "privileged: true"), cn,
                          f"{cn} runs privileged: it has full access to the node.", "Remove privileged: true; add only the specific capabilities needed.", "CWE-250"))
        caps = [str(x).upper() for x in ((sc.get("capabilities") or {}).get("add") or [])]
        bad = [x for x in caps if x in ("SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE")]
        if bad:
            out.append(_f("kubernetes", "IAC-K8S-CAPABILITIES", "high", "Container adds dangerous capabilities", file, line, cn,
                          f"{cn} adds {', '.join(bad)}.", "Drop ALL capabilities and add back only what the process needs.", "CWE-250"))
        user = sc.get("runAsUser", psc.get("runAsUser"))
        non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        if user == 0 or non_root is False:
            out.append(_f("kubernetes", "IAC-K8S-ROOT", "medium", "Container runs as root", file, line, cn,
                          f"{cn} is configured to run as root.", "Set runAsNonRoot: true and a non-zero runAsUser.", "CWE-250"))
        elif user is None and non_root is None:
            out.append(_f("kubernetes", "IAC-K8S-ROOT", "low", "Container may run as root", file, line, cn,
                          f"{cn} sets neither runAsNonRoot nor runAsUser, so it runs as whatever user the image defaults to (often root).",
                          "Set runAsNonRoot: true in the pod or container securityContext.", "CWE-250"))
        if sc.get("allowPrivilegeEscalation") is not False and sc.get("privileged") is not True:
            out.append(_f("kubernetes", "IAC-K8S-PRIV-ESCALATION", "low", "Privilege escalation not disabled", file, line, cn,
                          f"{cn} doesn't set allowPrivilegeEscalation: false.", "Set allowPrivilegeEscalation: false.", "CWE-250"))
        image = str(c.get("image", ""))
        if image and (image.endswith(":latest") or (":" not in image.rsplit("/", 1)[-1] and "@" not in image)):
            out.append(_f("kubernetes", "IAC-K8S-IMAGE-LATEST", "low", "Image not pinned to a version", file, _line(text, f"image: {image}"), cn,
                          f"{cn} uses {image}, so a different image may run on every pull.", "Pin a version tag, or better, an image digest.", "CWE-1357"))
        if not (c.get("resources") or {}).get("limits"):
            out.append(_f("kubernetes", "IAC-K8S-NO-LIMITS", "low", "No resource limits", file, line, cn,
                          f"{cn} has no CPU or memory limits, so one runaway pod can starve the node.", "Set resources.limits for cpu and memory.", "CWE-770"))
        for e in c.get("env") or []:
            if isinstance(e, dict) and SECRET_NAME.search(str(e.get("name", ""))) and isinstance(e.get("value"), str) and e["value"]:
                out.append(_f("kubernetes", "IAC-K8S-SECRET-IN-ENV", "high", "Secret written into the manifest", file, _line(text, f"name: {e['name']}"), cn,
                              f"{cn} sets {e['name']} to a literal value in the manifest.", "Reference a Secret with valueFrom.secretKeyRef.", "CWE-798"))
    return out


def scan_compose(doc: dict, text: str, file: str) -> List[Dict]:
    out = []
    for name, s in (doc.get("services") or {}).items():
        if not isinstance(s, dict):
            continue
        line = _line(text, f"{name}:")
        if s.get("privileged") is True:
            out.append(_f("compose", "IAC-COMPOSE-PRIVILEGED", "high", "Privileged container", file, line, name,
                          f"Service {name} runs privileged.", "Remove privileged: true.", "CWE-250"))
        if s.get("network_mode") == "host":
            out.append(_f("compose", "IAC-COMPOSE-HOST-NETWORK", "medium", "Container uses the host network", file, line, name,
                          f"Service {name} uses network_mode: host.", "Use a bridge network and publish only the needed ports.", "CWE-284"))
        env = s.get("environment") or {}
        pairs = env.items() if isinstance(env, dict) else [tuple(x.split("=", 1)) for x in env if isinstance(x, str) and "=" in x]
        for k, v in pairs:
            if SECRET_NAME.search(str(k)) and isinstance(v, str) and v and not v.startswith("${"):
                out.append(_f("compose", "IAC-COMPOSE-SECRET", "high", "Secret written into docker-compose", file, _line(text, str(k)), name,
                              f"Service {name} sets {k} to a literal value.", "Use an env_file kept out of version control, or Docker secrets.", "CWE-798"))
    return out


# ================================================================== Dockerfile
def scan_dockerfile(text: str, file: str) -> List[Dict]:
    out, stages, last_user, final_from_line = [], set(), None, 1
    lines = text.splitlines()
    for i, raw in enumerate(lines, 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        ins, _, arg = ln.partition(" ")
        ins = ins.upper()
        if ins == "FROM":
            parts = arg.split()
            image = next((p for p in parts if not p.startswith("--")), "")
            if " as " in arg.lower():
                stages.add(arg.lower().split(" as ")[-1].strip())
            final_from_line, last_user = i, None
            ref = image.rsplit("/", 1)[-1]
            if image.lower() not in stages and image != "scratch" and (image.endswith(":latest") or (":" not in ref and "@" not in image)):
                out.append(_f("dockerfile", "IAC-DOCKER-UNPINNED-BASE", "low", "Base image not pinned", file, i, image,
                              f"FROM {image} may pull a different image on every build.", "Pin a version tag, or an image digest (@sha256:...).", "CWE-1357"))
        elif ins == "USER":
            last_user = arg.strip()
        elif ins == "ADD" and re.search(r"\bhttps?://", arg):
            out.append(_f("dockerfile", "IAC-DOCKER-ADD-URL", "medium", "ADD downloads from a URL", file, i, "ADD",
                          "ADD fetches a remote file without checking its integrity.", "Download with curl or wget and verify a checksum, then COPY.", "CWE-494"))
        elif ins == "RUN" and re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b", arg):
            out.append(_f("dockerfile", "IAC-DOCKER-CURL-PIPE-SH", "medium", "Remote script piped into a shell", file, i, "RUN",
                          "A downloaded script is executed without verification.", "Download the script, verify its checksum or signature, then run it.", "CWE-494"))
        elif ins in ("ENV", "ARG"):
            for k, v in re.findall(r"([A-Za-z_][\w]*)[= ]\"?([^\"\s]+)", arg):
                if SECRET_NAME.search(k) and v and not v.startswith("$"):
                    out.append(_f("dockerfile", "IAC-DOCKER-SECRET", "high", "Secret baked into the image", file, i, k,
                                  f"{ins} {k} stores a literal value in the image layers, readable by anyone who can pull it.",
                                  "Pass secrets at runtime, or use BuildKit secret mounts (RUN --mount=type=secret).", "CWE-798"))
    if lines and (last_user is None or last_user.split(":")[0] in ("root", "0")):
        out.append(_f("dockerfile", "IAC-DOCKER-ROOT", "medium", "Container runs as root", file, final_from_line, "USER",
                      "The final stage never switches to a non-root USER, so the application runs as root.",
                      "Create a user and add USER <name> before the entrypoint.", "CWE-250"))
    return out


# ================================================================== driver
def _kind(rel: str, text: str) -> Optional[str]:
    low = rel.lower().rsplit("/", 1)[-1]
    if low.endswith(".tf"):
        return "terraform"
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "dockerfile"
    if low.endswith((".yml", ".yaml")):
        if low.startswith(("docker-compose", "compose.")):
            return "compose"
        if "AWSTemplateFormatVersion" in text or re.search(r"Type:\s*['\"]?AWS::", text):
            return "cloudformation"
        if re.search(r"^apiVersion:", text, re.M) and re.search(r"^kind:", text, re.M):
            return "kubernetes"
    if low.endswith(".json") and ('"AWSTemplateFormatVersion"' in text or re.search(r'"Type"\s*:\s*"AWS::', text)):
        return "cloudformation"
    return None


def scan(root: Path) -> Dict:
    root = Path(root)
    findings, files, count = [], {}, 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if not re.search(r"(\.tf|\.ya?ml|\.json|dockerfile[\w.]*)$", fn, re.I) and not fn.lower().endswith(".dockerfile"):
                continue
            p = Path(dirpath) / fn
            try:
                if p.is_symlink() or p.stat().st_size > MAX_BYTES:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = p.relative_to(root).as_posix()
            kind = _kind(rel, text)
            if not kind:
                continue
            count += 1
            if count > MAX_FILES:
                break
            files[rel] = kind
            if kind == "terraform":
                findings += scan_terraform(text, rel)
            elif kind == "dockerfile":
                findings += scan_dockerfile(text, rel)
            else:
                for doc in _yaml_docs(text) if kind != "cloudformation" or not rel.endswith(".json") else [json.loads(text)]:
                    findings += {"cloudformation": scan_cloudformation, "kubernetes": scan_kubernetes, "compose": scan_compose}[kind](doc, text, rel)
    uniq, seen = [], set()
    for f in sorted(findings, key=lambda f: (SEV_RANK[f["severity"]], f["file"], f["line"])):
        k = (f["check_id"], f["file"], f["resource"], f["title"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    by_kind: Dict[str, int] = {}
    for k in files.values():
        by_kind[k] = by_kind.get(k, 0) + 1
    return {"files": len(files), "by_kind": by_kind, "findings": uniq[:500],
            "counts": {s: sum(1 for f in uniq if f["severity"] == s) for s in SEV_RANK}}
