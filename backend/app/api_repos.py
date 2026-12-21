"""Repository integration endpoints (GitHub App, GitLab, local)."""
from __future__ import annotations

import asyncio
import json
import secrets
import shutil
import time

import httpx
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import config, entitlements, security, store
from .net import normalize_target, TargetError
from .repos import gitops, providers
from .repos.providers import ProviderError

router = APIRouter(prefix="/api")
_states = {}  # nonce -> (org_id, user_id, expires)


def _err(e: Exception):
    raise HTTPException(400, str(e))


@router.get("/integrations")
def integrations(request: Request):
    p = security.require(request)
    rows = store.q("SELECT id, provider, external_id, account, meta, created FROM integrations WHERE org_id=?", (p.org_id,))
    for r in rows:
        r["meta"] = {k: v for k, v in store.jload(r["meta"], {}).items() if k in ("repository_selection", "verified_by", "html_url")}
    return {"github": {"configured": providers.github_configured(), "app_slug": config.GITHUB_APP_SLUG or None,
                       "user_verification": bool(config.GITHUB_CLIENT_ID and config.GITHUB_CLIENT_SECRET),
                       "permissions": providers.GH_WRITE},
            "gitlab": {"configured": True, "required_scopes": ["api", "write_repository"], "required_role": "Developer"},
            "local": {"allowed": config.ALLOW_LOCAL_REPOS, "root": config.LOCAL_REPO_ROOT or None},
            "installations": rows}


@router.post("/integrations/github/start")
def github_start(request: Request):
    p = security.require(request, "admin")
    if not providers.github_configured():
        raise HTTPException(400, "GitHub App is not configured on this Cataphract instance (CATAPHRACT_GITHUB_APP_ID / _SLUG / _PRIVATE_KEY_PATH).")
    nonce = secrets.token_urlsafe(16)
    _states[nonce] = (p.org_id, p.user_id, time.time() + 900)
    state = f"{nonce}.{security.sign(nonce + p.org_id)}"
    return {"url": providers.github_install_url(state)}


class GithubComplete(BaseModel):
    installation_id: int
    state: str = Field(max_length=200)
    code: Optional[str] = Field(None, max_length=200)


@router.post("/integrations/github/complete")
async def github_complete(body: GithubComplete, request: Request):
    p = security.require(request, "admin")
    nonce, _, sig = body.state.partition(".")
    st = _states.pop(nonce, None)
    if not st or st[2] < time.time() or st[0] != p.org_id or not secrets.compare_digest(sig, security.sign(nonce + p.org_id)):
        raise HTTPException(400, "Invalid or expired installation state. Start the connection again from Cataphract.")
    try:
        inst = await asyncio.to_thread(providers.github_installation, body.installation_id)
        verified_by = "recent_install"
        if config.GITHUB_CLIENT_ID and config.GITHUB_CLIENT_SECRET:
            if not body.code or not await asyncio.to_thread(providers.github_user_owns_installation, body.code, body.installation_id):
                raise HTTPException(403, "Could not verify that you have access to this GitHub installation.")
            verified_by = "user_oauth"
        else:
            # Without user OAuth, accept only an installation created in the last 15 minutes.
            from datetime import datetime
            created = datetime.fromisoformat(inst["created_at"].replace("Z", "+00:00")).timestamp()
            if time.time() - created > 900:
                raise HTTPException(403, "Installation is not recent; enable user verification (CATAPHRACT_GITHUB_CLIENT_ID/SECRET) to link existing installations.")
    except ProviderError as e:
        _err(e)
    existing = store.q("SELECT org_id FROM integrations WHERE provider='github' AND external_id=?", (str(body.installation_id),), one=True)
    if existing and existing["org_id"] != p.org_id:
        raise HTTPException(409, "This installation is already linked to another organization.")
    if existing:
        return {"ok": True}
    iid = store.new_id("int")
    store.x("INSERT INTO integrations (id, org_id, provider, external_id, account, meta, created) VALUES (?,?,?,?,?,?,?)",
            (iid, p.org_id, "github", str(body.installation_id), inst["account"]["login"],
             json.dumps({"repository_selection": inst.get("repository_selection"), "verified_by": verified_by,
                         "html_url": inst.get("html_url")}), time.time()))
    store.audit(p.org_id, p.user_id, "integration.github_connect", inst["account"]["login"],
                {"installation_id": body.installation_id, "verified_by": verified_by}, security.client_ip(request))
    return {"ok": True, "id": iid}


@router.get("/integrations/{integration_id}/repos")
async def integration_repos(integration_id: str, request: Request):
    p = security.require(request, "admin")
    integ = providers.integration(p.org_id, integration_id)
    if not integ or integ["provider"] != "github":
        raise HTTPException(404, "Integration not found")
    try:
        return await asyncio.to_thread(providers.github_list_repos, int(integ["external_id"]))
    except ProviderError as e:
        _err(e)


@router.delete("/integrations/{integration_id}")
def integration_delete(integration_id: str, request: Request):
    p = security.require(request, "admin")
    integ = providers.integration(p.org_id, integration_id)
    if not integ:
        raise HTTPException(404, "Integration not found")
    for r in store.q("SELECT id FROM repositories WHERE org_id=? AND integration_id=?", (p.org_id, integration_id)):
        _delete_repo(p.org_id, r["id"])
    store.x("DELETE FROM integrations WHERE id=? AND org_id=?", (integration_id, p.org_id))
    store.audit(p.org_id, p.user_id, "integration.disconnect", integ["account"] or integ["provider"], ip=security.client_ip(request))
    return {"ok": True, "note": "Also uninstall the Cataphract GitHub App from your GitHub settings to revoke access completely."
            if integ["provider"] == "github" else ""}


class AddRepo(BaseModel):
    provider: str
    integration_id: Optional[str] = None
    full_name: Optional[str] = Field(None, max_length=300)       # github owner/name
    base_url: Optional[str] = Field(None, max_length=300)        # gitlab instance
    project: Optional[str] = Field(None, max_length=300)         # gitlab group/project
    token: Optional[str] = Field(None, max_length=400)           # gitlab project access token
    path: Optional[str] = Field(None, max_length=1000)           # local
    targets: List[str] = Field(default_factory=list)


def _targets(ts: List[str]) -> List[str]:
    out = []
    for t in ts[:20]:
        t = t.strip()
        if not t:
            continue
        try:
            out.append(providers.host_of(normalize_target(t)))
        except TargetError:
            raise HTTPException(400, f"Invalid target: {t}")
    return sorted(set(out))


@router.post("/repos", status_code=201)
async def add_repo(body: AddRepo, request: Request):
    p = security.require(request, "admin")
    if not (entitlements.has(p.org_id, "web.dependency_scan") or entitlements.has(p.org_id, "web.source_correlation")):
        entitlements.require(p.org_id, "web.dependency_scan")
    entitlements.check_limit(p.org_id, "web", "repositories",
                             store.q("SELECT COUNT(*) AS n FROM repositories WHERE org_id=?", (p.org_id,), one=True)["n"])
    rid, now, meta = store.new_id("repo"), time.time(), {}
    try:
        if body.provider == "github":
            integ = providers.integration(p.org_id, body.integration_id or "")
            if not integ or integ["provider"] != "github":
                raise HTTPException(404, "GitHub integration not found")
            avail = {r["full_name"]: r for r in await asyncio.to_thread(providers.github_list_repos, int(integ["external_id"]))}
            r = avail.get(body.full_name or "")
            if not r:
                raise HTTPException(403, "The Cataphract GitHub App has not been granted access to that repository.")
            full, clone, default = r["full_name"], r["clone_url"], r["default_branch"]
            meta = {"web_url": r["html_url"], "private": r["private"]}
            integration_id = integ["id"]
        elif body.provider == "gitlab":
            if not (body.base_url and body.project and body.token):
                raise HTTPException(400, "GitLab requires base_url, project and token")
            proj = await asyncio.to_thread(providers.gitlab_project, body.base_url, body.project, body.token)
            cred = security.put_secret(p.org_id, "gitlab_token", body.token, {"base_url": body.base_url})
            full, clone, default = proj["path_with_namespace"], proj["http_url_to_repo"], proj.get("default_branch") or "main"
            meta = {"web_url": proj["web_url"], "project_id": proj["id"], "base_url": body.base_url.rstrip("/"), "credential_id": cred}
            integration_id = None
        elif body.provider == "local":
            path = await asyncio.to_thread(providers.validate_local_path, body.path or "")
            cp = gitops.run(["symbolic-ref", "--short", "HEAD"], cwd=path, check=False)
            full, clone, default = path.name, str(path), (cp.stdout.strip() or "main")
            meta = {"web_url": None}
            integration_id = None
        else:
            raise HTTPException(400, "Unknown provider")
    except ProviderError as e:
        _err(e)
    if store.q("SELECT 1 AS x FROM repositories WHERE org_id=? AND clone_url=?", (p.org_id, clone), one=True):
        raise HTTPException(409, "Repository already connected")
    store.x("""INSERT INTO repositories (id, org_id, integration_id, provider, full_name, clone_url, default_branch, branch, targets, meta, created)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (rid, p.org_id, integration_id, body.provider, full, clone, default, default, json.dumps(_targets(body.targets)),
             json.dumps(meta), now))
    store.audit(p.org_id, p.user_id, "repo.connect", full, {"provider": body.provider}, security.client_ip(request))
    return providers.public_repo(store.q("SELECT * FROM repositories WHERE id=?", (rid,), one=True))


@router.get("/repos")
def list_repos(request: Request):
    p = security.require(request)
    return [providers.public_repo(r) for r in store.q("SELECT * FROM repositories WHERE org_id=? ORDER BY created DESC", (p.org_id,))]


@router.get("/repos/{repo_id}")
def get_repo(repo_id: str, request: Request):
    p = security.require(request)
    r = store.q("SELECT * FROM repositories WHERE id=? AND org_id=?", (repo_id, p.org_id), one=True)
    if not r:
        raise HTTPException(404, "Repository not found")
    return providers.public_repo(r)


@router.get("/repos/{repo_id}/access")
async def repo_access(repo_id: str, request: Request):
    """Granted provider permissions (read live from GitHub/GitLab) and the repository's policy."""
    p = security.require(request)
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    from .repos import policy as repo_policy
    try:
        granted = await asyncio.to_thread(providers.granted_access, repo)
    except (ProviderError, httpx.HTTPError) as e:
        granted = {"provider": repo["provider"], "error": str(e)[:300]}
    return {"access": granted, "policy": repo_policy.get(repo), "defaults": repo_policy.DEFAULT}


class PolicyIn(BaseModel):
    run_min_role: Optional[str] = None
    approve_min_role: Optional[str] = None
    allow_llm: Optional[bool] = None
    delivery: Optional[str] = None
    mode: Optional[str] = None
    protected_paths: Optional[List[str]] = None


@router.put("/repos/{repo_id}/policy")
def update_policy(repo_id: str, body: PolicyIn, request: Request):
    p = security.require(request, "admin")
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    from .repos import policy as repo_policy
    try:
        changes = repo_policy.validate(body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(400, str(e))
    if changes.get("mode") == "autonomous":
        from . import entitlements
        entitlements.require(p.org_id, "web.remediation_autonomous")
        if {**repo_policy.get(repo), **changes}["delivery"] != "pull_request":
            raise HTTPException(400, "Autonomous mode opens draft pull requests: set delivery to pull_request")
        if p.role != "owner":
            raise HTTPException(403, "Only an owner can enable autonomous remediation")
    if changes.get("approve_min_role") == "owner" and p.role != "owner":
        raise HTTPException(403, "Only an owner can require owner approval")
    meta = repo["meta"]
    meta["policy"] = {**(meta.get("policy") or {}), **changes}
    store.x("UPDATE repositories SET meta=? WHERE id=? AND org_id=?", (json.dumps(meta), repo_id, p.org_id))
    store.audit(p.org_id, p.user_id, "repo.policy", repo["full_name"], changes, security.client_ip(request))
    return {"policy": repo_policy.get({**repo, "meta": meta})}


@router.get("/repos/{repo_id}/branches")
async def repo_branches(repo_id: str, request: Request):
    p = security.require(request)
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    try:
        return await asyncio.to_thread(providers.branches, repo)
    except (ProviderError, gitops.GitError) as e:
        _err(e)


class UpdateRepo(BaseModel):
    branch: Optional[str] = Field(None, max_length=200)
    targets: Optional[List[str]] = None


@router.put("/repos/{repo_id}")
def update_repo(repo_id: str, body: UpdateRepo, request: Request):
    p = security.require(request, "admin")
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    if body.branch is not None:
        if not body.branch or body.branch.startswith("-") or ".." in body.branch or any(c in body.branch for c in " ~^:?*[\\"):
            raise HTTPException(400, "Invalid branch name")
        store.x("UPDATE repositories SET branch=? WHERE id=?", (body.branch, repo_id))
    if body.targets is not None:
        store.x("UPDATE repositories SET targets=? WHERE id=?", (json.dumps(_targets(body.targets)), repo_id))
    store.audit(p.org_id, p.user_id, "repo.update", repo["full_name"], body.model_dump(exclude_none=True), security.client_ip(request))
    return get_repo(repo_id, request)


def _delete_repo(org_id: str, repo_id: str):
    repo = providers.load_repo(org_id, repo_id)
    if not repo:
        return
    if repo["provider"] == "gitlab" and repo["meta"].get("credential_id"):
        security.delete_secret(org_id, repo["meta"]["credential_id"])
    shutil.rmtree(config.REPO_DIR / org_id / repo_id, ignore_errors=True)
    store.x("DELETE FROM repositories WHERE id=? AND org_id=?", (repo_id, org_id))
    store.x("DELETE FROM dep_scans WHERE repo_id=? AND org_id=?", (repo_id, org_id))
    store.x("DELETE FROM intel_exposures WHERE org_id=? AND source_kind='repository' AND source_id=?", (org_id, repo_id))
    from . import snapshots
    for s in store.q("SELECT * FROM snapshots WHERE org_id=? AND repo_id=? AND deleted IS NULL", (org_id, repo_id)):
        snapshots.delete(s, "project deleted")
    store.x("DELETE FROM snapshots WHERE org_id=? AND repo_id=?", (org_id, repo_id))
    store.x("DELETE FROM code_analyses WHERE org_id=? AND repo_id=?", (org_id, repo_id))
    from .services import assessment_service, graph_service
    assessment_service.delete_for_repo(org_id, repo_id)       # evidence and assessments follow their findings
    graph_service.delete_for_repo(org_id, repo_id)            # attack graphs, links and asset associations
    from .services import reasoning_service
    reasoning_service.delete_for_repo(org_id, repo_id)
    store.x("DELETE FROM findings WHERE org_id=? AND repo_id=?", (org_id, repo_id))


@router.delete("/repos/{repo_id}")
def delete_repo(repo_id: str, request: Request):
    p = security.require(request, "admin")
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    _delete_repo(p.org_id, repo_id)
    store.audit(p.org_id, p.user_id, "repo.disconnect", repo["full_name"], ip=security.client_ip(request))
    return {"ok": True}


@router.post("/repos/{repo_id}/analyze")
async def analyze_repo(repo_id: str, request: Request):
    """Clone/fetch the selected branch and build the code-intelligence inventory."""
    p = security.require(request, "member")
    repo = providers.load_repo(p.org_id, repo_id)
    if not repo:
        raise HTTPException(404, "Repository not found")
    from .codeintel.engine import analyze_branch
    from .services import analysis_service
    options = analysis_service.options_for(p.org_id, analysis_service.previous_intel(p.org_id, repo_id))
    try:
        intel = await asyncio.to_thread(analyze_branch, repo, options)
    except (ProviderError, gitops.GitError) as e:
        _err(e)
    # Indexes the findings, applies the plan gate and stores the result (shared with CLI-started branch analyses).
    intel = await asyncio.to_thread(analysis_service.store_repo_intel, p.org_id, repo, intel, "console")
    store.audit(p.org_id, p.user_id, "repo.analyze", repo["full_name"], ip=security.client_ip(request))
    return intel


# ------------------------------------------------------------------ code security scan (SAST, secrets, IaC)
# Plan gating and the org's custom rules live in the findings service, shared with /api/v1.
from .services.findings_service import code_rules, gate_code_findings  # noqa: E402


class CodeRule(BaseModel):
    id: str = Field(min_length=1, max_length=40)
    title: str = Field(min_length=1, max_length=120)
    pattern: str = Field(min_length=1, max_length=500)
    extensions: List[str] = Field(default_factory=list, max_length=20)
    severity: str = Field("medium", pattern="^(critical|high|medium|low|info)$")
    cwe: str = Field("CWE-710", max_length=12)
    message: str = Field("", max_length=500)
    fix: str = Field("", max_length=500)


class CodeRules(BaseModel):
    rules: List[CodeRule] = Field(default_factory=list, max_length=50)


@router.get("/code-rules")
def get_code_rules(request: Request):
    p = security.require(request)
    from cataphract_engine import authz, pychecks
    from .codeintel import sast
    return {"rules": code_rules(p.org_id), "builtin": [{"id": r.id, "title": r.title, "severity": r.severity, "cwe": r.cwe,
                                                       "languages": sorted({e for e in r.langs}), "ai_pattern": r.ai_pattern}
                                                      for r in sast.RULES + [sast.MISSING_AUTH, sast.BOLA_RULE] + authz.RULES + pychecks.RULES],
            "editable": entitlements.has(p.org_id, "web.sast_deep")}


@router.put("/code-rules")
def put_code_rules(body: CodeRules, request: Request):
    p = security.require(request, "admin")
    entitlements.require(p.org_id, "web.sast_deep")
    from .codeintel import sast
    import re as _re
    for r in body.rules:
        try:
            sast.custom_rule(r.model_dump())
        except (_re.error, ValueError) as e:
            raise HTTPException(400, f"Rule {r.id}: invalid pattern ({e})")
    row = store.q("SELECT settings FROM orgs WHERE id=?", (p.org_id,), one=True)
    settings = store.jload(row["settings"], {}) if row else {}
    settings["code_rules"] = [r.model_dump() for r in body.rules]
    store.x("UPDATE orgs SET settings=? WHERE id=?", (json.dumps(settings), p.org_id))
    store.audit(p.org_id, p.user_id, "code_rules.saved", f"{len(body.rules)} rules", ip=security.client_ip(request))
    return {"rules": settings["code_rules"]}


@router.get("/repos/{repo_id}/code-findings")
def repo_code_findings(repo_id: str, request: Request):
    p = security.require(request)
    r = store.q("SELECT intel FROM repositories WHERE id=? AND org_id=?", (repo_id, p.org_id), one=True)
    if not r:
        raise HTTPException(404, "Repository not found")
    intel = store.jload(r["intel"], {}) if r["intel"] else {}
    if not intel.get("code_findings"):
        return {"findings": [], "summary": {}, "analyzed": False}
    gate_code_findings(p.org_id, intel)  # re-applied on read: a downgrade hides what the plan no longer includes
    cf = intel["code_findings"]
    # The indexed finding behind each row (its ID opens the assessment and reasoning; tier and verdict for the list)
    idx = {r["fingerprint"].split("|", 1)[-1]: r for r in store.q(
        "SELECT id, fingerprint, tier, exploitability FROM findings WHERE org_id=? AND repo_id=? AND source='code'", (p.org_id, repo_id))}
    rows = [f | {"finding_id": i["id"], "tier": i["tier"], "exploitability": i["exploitability"]}
            if (i := idx.get(f.get("fingerprint") or "")) else f for f in cf.get("findings") or []]
    return cf | {"findings": rows, "analyzed": True}


@router.get("/repos/{repo_id}/code-findings.sarif")
def repo_code_sarif(repo_id: str, request: Request):
    from fastapi.responses import Response
    cf = repo_code_findings(repo_id, request)
    from .report import code_sarif
    return Response(code_sarif(cf.get("findings") or []), media_type="application/sarif+json",
                    headers={"Content-Disposition": f'attachment; filename="cataphract-code-{repo_id}.sarif"'})
