"""Risk tiers for remediation (PHASE4_CLI_DESIGN.md, section 9). Server-side and deterministic: the LLM never decides.

The tier is the risk of applying a change without a human, not the finding's severity.
  low     eligible for automatic application where the repository policy is `autonomous`
  medium  a human with the approve scope and the repository's approve role must approve
  high    investigation and written guidance only: no patch, no apply grant, no publication

The classifier runs twice and the final tier is the higher of the two:
  pre_patch()   from the finding and its analysis; a high result means the Engineer never runs
  post_patch()  from the actual diff, tests and reviews; it can only raise the tier

decide() combines the tier with the repository's mode. Nothing anywhere lowers a tier.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

ORDER = {"low": 0, "medium": 1, "high": 2}
# Weakness classes whose fix changes who may do what, or how secrets and sessions work.
HIGH_VCLASS = {"authz", "bola", "auth", "session", "jwt", "crypto", "tls", "csrf", "cors", "cookie", "exposure", "massassign",
               "mass_assignment", "deser", "deserialization", "llm", "ratelimit", "logic", "upload", "xxe", "ssrf", "secret"}
HIGH_OWASP = {"A04", "A06", "A07"}  # cryptographic failures, insecure design / business logic, authentication failures
IAC_HIGH = re.compile(r"IAM|SG-|PUBLIC|HOST-NETWORK|HOST-NAMESPACE|HOSTPATH|PRIVILEGED|PRIV-ESCALATION|CAPABILITIES|SECRET|IMDS", re.I)
IAC_LOW = re.compile(r"UNENCRYPTED|IMAGE-LATEST|UNPINNED|NO-LIMITS|BPA-OFF", re.I)
PLAYBOOK_VCLASS = {"sqli", "redirect", "xss"}  # remediation/playbooks.py has deterministic fixes for these
SENSITIVE_PATH = re.compile(r"(^|/)(auth|login|logout|session|sessions|crypto|security|permissions?|acl|oauth|sso|jwt|passwords?|"
                            r"middleware|policy|policies|rbac|roles?)(/|[._-]|$)", re.I)
INFRA_PATH = re.compile(r"(^|/)(\.github/|\.gitlab-ci|Jenkinsfile|\.circleci/|azure-pipelines|migrations?/|alembic/|Dockerfile|"
                        r"docker-compose|\.cataphract\.toml)", re.I)
MANIFEST = re.compile(r"(^|/)(requirements[\w.-]*\.txt|package(-lock)?\.json|yarn\.lock|poetry\.lock|Pipfile(\.lock)?|pyproject\.toml|"
                      r"go\.(mod|sum)|Cargo\.(toml|lock)|pom\.xml|build\.gradle(\.kts)?|Gemfile(\.lock)?|composer\.(json|lock))$", re.I)
MAX_LOW_FILES, MAX_LOW_LINES = 2, 40


def _res(tier: str, reasons: List[str], **inputs) -> Dict:
    return {"tier": tier, "reasons": reasons, "inputs": inputs}


def higher(a: str, b: str) -> str:
    return a if ORDER[a] >= ORDER[b] else b


def pre_patch(finding: Dict, analysis: Dict, protected_paths: Optional[List[str]] = None) -> Dict:
    """Tier from what is known before any code is written."""
    from ..repos import policy as repo_policy
    vclass = (analysis.get("vclass") or finding.get("vclass") or "").lower()
    cls = analysis.get("classification") or ""
    check = (finding.get("check_id") or "").upper()
    engines = set(finding.get("engines") or ([finding["engine"]] if finding.get("engine") else []))
    prim = analysis.get("primary") or {}
    files = [f for f in [prim.get("file"), finding.get("file")] if f]
    high: List[str] = []
    if cls in ("runtime_only", "unmappable") or not cls:
        high.append("no source-level root cause was found, so there is nothing safe to patch")
    if vclass in HIGH_VCLASS:
        high.append(f"the weakness class ({vclass}) changes authentication, authorization, sessions, secrets or trust boundaries")
    if (finding.get("owasp") or "") in HIGH_OWASP:
        high.append(f"OWASP {finding['owasp']} fixes are design decisions, not mechanical edits")
    if check.startswith(("SIM-", "CHAIN-")):
        high.append("findings from attack simulation or attack chains need a human to judge the fix")
    if "secrets" in engines or finding.get("secret") or check.startswith("SECRET-"):
        high.append("a leaked secret is fixed by rotating it outside the repository, then removing it")
    if "iac" in engines and IAC_HIGH.search(check):
        high.append("network exposure, IAM or privilege changes in infrastructure code")
    hits = repo_policy.protected_hits({"protected_paths": protected_paths or []}, files) if protected_paths else []
    if hits:
        high.append("the finding is in a path the repository policy protects: " + ", ".join(hits))
    if high:
        return _res("high", high, vclass=vclass, classification=cls, check_id=check)
    low: List[str] = []
    if cls == "dependency":
        if analysis.get("same_major"):
            low.append("dependency bump to the advisory's fixed version within the same major version")
        else:
            return _res("medium", ["the fixed version is a new major version or unknown, so the upgrade may break callers"],
                        vclass=vclass, classification=cls, check_id=check)
    elif "iac" in engines and IAC_LOW.search(check):
        low.append("infrastructure hardening attribute with no reachability impact")
    elif cls == "confirmed_source" and vclass in PLAYBOOK_VCLASS:
        low.append(f"a deterministic playbook exists for {vclass} with a traced root cause")
    if low:
        return _res("low", low + ["low is provisional: the patch must still pass the post-patch checks"],
                    vclass=vclass, classification=cls, check_id=check)
    return _res("medium", ["default: a human approves fixes that no deterministic playbook covers"],
                vclass=vclass, classification=cls, check_id=check)


def _diff_stats(diff: str) -> Dict:
    files, added, removed = set(), 0, 0
    mode_change = deleted_defs = False
    for ln in (diff or "").splitlines():
        if ln.startswith("+++ b/"):
            files.add(ln[6:])
        elif ln.startswith("--- a/") and ln[6:] != "/dev/null":
            files.add(ln[6:])
        elif ln.startswith(("old mode", "new mode", "deleted file mode", "new file mode 100755")):
            mode_change = True
        elif ln.startswith("+") and not ln.startswith("+++"):
            added += 1
        elif ln.startswith("-") and not ln.startswith("---"):
            removed += 1
            if re.match(r"^-\s*(?:async\s+)?def \w+|^-\s*function \w+", ln):
                deleted_defs = True
    return {"files": sorted(files), "added": added, "removed": removed, "mode_change": mode_change, "deleted_defs": deleted_defs}


def post_patch(pre: Dict, job: Dict) -> Dict:
    """Tier from the patch as written. Starts at the pre-patch tier and only goes up. A test run counts only when it
    ran on the sandbox runner (testing.sandbox_mode() == "runner"); local Docker or unsandboxed runs never make a fix low."""
    patch = job.get("patch") or {}
    diff = patch.get("diff") or ""
    st = _diff_stats(diff)
    tests = job.get("tests") or {}
    review = job.get("review") or {}
    reg = job.get("regression") or {}
    target = (job.get("analysis") or {}).get("manifest")
    tier, reasons = pre["tier"], []
    high: List[str] = []
    sens = [f for f in st["files"] if SENSITIVE_PATH.search(f)]
    if sens:
        high.append("the patch touches authentication, session, security or policy code: " + ", ".join(sens))
    infra = [f for f in st["files"] if INFRA_PATH.search(f)]
    if infra:
        high.append("the patch touches CI, migrations or deployment files: " + ", ".join(infra))
    manifests = [f for f in st["files"] if MANIFEST.search(f) and f != target]
    if manifests:
        high.append("the patch changes dependency manifests it was not asked to change: " + ", ".join(manifests))
    if st["mode_change"]:
        high.append("the patch changes file permissions")
    if st["deleted_defs"]:
        high.append("the patch deletes functions")
    if review.get("verdict") not in (None, "approve"):
        high.append("the security review rejected the patch")
    if reg.get("rollback_recommended"):
        high.append("the regression analysis recommended a rollback")
    if high:
        return _res("high", high, **{**st, "pre": pre["tier"]})
    medium: List[str] = []
    if patch.get("strategy") != "playbook":
        medium.append("the patch was not produced by a deterministic playbook")
    if len(st["files"]) > MAX_LOW_FILES or st["added"] + st["removed"] > MAX_LOW_LINES:
        medium.append(f"the patch is larger than a low-risk change ({len(st['files'])} files, {st['added'] + st['removed']} lines)")
    post = tests.get("post") or {}
    sandboxed = post.get("mode") == "runner"  # the dedicated runner (P7); Docker on a worker shares the worker's kernel and network
    if not (sandboxed and post.get("ran") and post.get("ok")):
        medium.append("no passing test run in an isolated sandbox" if not sandboxed else "the test suite did not pass after the patch")
    if tests.get("generated") and not tests.get("fix_verified"):
        medium.append("the generated regression test did not prove the fix")
    if medium:
        tier = higher(tier, "medium")
        reasons += medium
    elif tier == "low":
        reasons.append("deterministic playbook, small diff, tests pass in the sandbox")
    return _res(tier, reasons or ["unchanged from the pre-patch assessment"], **{**st, "pre": pre["tier"]})


def decide(mode: str, tier: str) -> str:
    """auto | approval | recommend, from the repository's mode and the tier (section 9.3)."""
    if tier == "high" or mode == "suggestion":
        return "recommend"
    if tier == "low" and mode == "autonomous":
        return "auto"
    return "approval"
