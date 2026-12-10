"""/api/v1: the versioned API the Cataphract CLI is built against.

The console keeps its unversioned /api routes. Handlers here only validate input and call services or the auth
module, so both surfaces enforce the same rules. CLI tokens (ctpa_) are accepted only under /api/v1 (main.guard), and
every route that a CLI token can reach checks a scope with `scoped()`.
"""
from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import cli_auth, projects, security, snapshots, store
from .services import analysis_service, assessment_service, findings_service, graph_service

API_VERSION = 1
MIN_CLI_VERSION = "0.1.0"
KEY_SCOPES = ("read", "scan")
router = APIRouter(prefix="/api/v1")
console = APIRouter(prefix="/api")  # console-only device management (session auth)


def scoped(request: Request, scope: str) -> security.Principal:
    """The request's principal, required to hold `scope` and the role that scope needs. Console sessions hold every
    scope their role allows; CLI devices hold what was approved, narrowed to their live role; org API keys hold `read`
    and `scan` (CI can scan and gate; it can never remediate or approve)."""
    p = security.require(request, cli_auth.SCOPES[scope])
    if p.auth_method == "api_key" and scope not in KEY_SCOPES:
        raise HTTPException(403, "Organization API keys cannot do this; sign in with `cataphract auth login`")
    if not p.has_scope(scope):
        raise HTTPException(403, f"This CLI device was not granted the '{scope}' scope. Run `cataphract auth login` again to request it.")
    return p


def session_only(request: Request) -> security.Principal:
    p = security.require(request)
    if p.auth_method in ("cli", "api_key"):
        raise HTTPException(403, "This action needs a signed-in console session")
    return p


# ------------------------------------------------------------------ meta
def _engine_version() -> str:
    import cataphract_engine
    return cataphract_engine.ENGINE_VERSION


def _sandbox() -> bool:
    from .remediation import testing
    return testing.sandbox_mode() == "runner"


@router.get("/meta")
def meta():
    from .main import app
    return {"api_version": API_VERSION, "server_version": app.version, "min_cli_version": MIN_CLI_VERSION,
            "auth": {"device_flow": True, "scopes": list(cli_auth.SCOPES)},
            # What this server implements of the CLI API, so an older server can tell a newer CLI what it lacks.
            "features": {"projects": True, "scanning": True, "findings": True, "remediation": True, "verification": True,
                         "local_engine": True, "assessments": True, "attack_graphs": True,
                         # Without an isolated test sandbox no fix can be low risk, so every fix needs an approval.
                         "sandbox": _sandbox()},
            # The engine this server analyses with. A CLI whose local engine differs may report different findings.
            "engine": {"version": _engine_version()},
            "snapshots": {"format": "tar.gz", "manifest": snapshots.MANIFEST_NAME, "max_compressed": snapshots.MAX_COMPRESSED,
                          "max_uncompressed": snapshots.MAX_UNCOMPRESSED, "max_files": snapshots.MAX_FILES,
                          "max_file": snapshots.MAX_FILE}}


# ------------------------------------------------------------------ device authorization (RFC 8628)
class DeviceStart(BaseModel):
    client: str = Field("cataphract-cli", max_length=40)
    version: str = Field("", max_length=20)
    hostname: str = Field("", max_length=120)
    os: str = Field("", max_length=60)


@router.post("/auth/device")
def device_start(body: DeviceStart, request: Request):
    from . import config
    try:
        out = cli_auth.start(body.client, body.version, body.hostname, body.os, security.client_ip(request))
    except cli_auth.DeviceFlowError as e:
        return JSONResponse({"error": e.code, "error_description": e.description}, status_code=e.status)
    base = config.PUBLIC_URL.rstrip("/")
    return {**out, "verification_uri": f"{base}/#/device",
            "verification_uri_complete": f"{base}/#/device?code={out['user_code']}"}


class TokenIn(BaseModel):
    grant_type: str = Field(max_length=80)
    device_code: Optional[str] = Field(None, max_length=200)
    refresh_token: Optional[str] = Field(None, max_length=200)


@router.post("/auth/token")
def token(body: TokenIn, request: Request):
    try:
        if body.grant_type in ("urn:ietf:params:oauth:grant-type:device_code", "device_code"):
            return cli_auth.exchange_device_code(body.device_code or "")
        if body.grant_type == "refresh_token":
            return cli_auth.refresh(body.refresh_token or "", security.client_ip(request))
        raise cli_auth.DeviceFlowError("unsupported_grant_type", "Use device_code or refresh_token")
    except cli_auth.DeviceFlowError as e:
        return JSONResponse({"error": e.code, "error_description": e.description}, status_code=e.status)


@router.get("/auth/device/{user_code}")
def device_describe(user_code: str, request: Request):
    p = session_only(request)
    d = cli_auth.describe(user_code, p)
    if not d:
        raise HTTPException(404, "This code is unknown, already used or expired. Run `cataphract auth login` again.")
    return d


class DeviceDecision(BaseModel):
    scopes: List[str] = Field(default_factory=lambda: ["read"], max_length=8)


@router.post("/auth/device/{user_code}/approve")
def device_approve(user_code: str, body: DeviceDecision, request: Request):
    p = session_only(request)
    try:
        return cli_auth.decide(user_code, p, True, body.scopes, security.client_ip(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    except LookupError as e:
        raise HTTPException(404, str(e))


@router.post("/auth/device/{user_code}/deny")
def device_deny(user_code: str, request: Request):
    p = session_only(request)
    try:
        return cli_auth.decide(user_code, p, False, [], security.client_ip(request))
    except LookupError as e:
        raise HTTPException(404, str(e))


@router.get("/auth/whoami")
def whoami(request: Request):
    p = security.require(request)
    out = {"user": {"id": p.user_id, "email": p.email, "name": p.name}, "org": {"id": p.org_id, "name": p.org_name},
           "role": p.role, "auth_method": p.auth_method,
           "scopes": sorted(p.scopes) if p.scopes is not None else cli_auth.allowed_scopes(p.role),
           "cli_approvals": (store.org_settings(p.org_id).get("cli_approvals") or "allowed")}
    if p.auth_method == "cli":
        out["device_id"] = p.device_id
    if p.auth_method == "api_key":
        out["user"] = {"id": None, "email": None, "name": p.name}  # an org key is not a person
        out["scopes"] = ["read"]
    return out


class RevokeIn(BaseModel):
    all_devices: bool = False


@router.post("/auth/revoke")
def revoke(body: RevokeIn, request: Request):
    p = security.require(request)
    if p.auth_method != "cli":
        raise HTTPException(400, "Only CLI device tokens can be revoked here; manage devices in the console")
    ip = security.client_ip(request)
    if body.all_devices:
        n = cli_auth.revoke_user(p.user_id, "signed out from the CLI (all devices)", p.org_id)
    else:
        n = int(cli_auth.revoke_device(p.device_id, "signed out from the CLI"))
    store.audit(p.org_id, p.user_id, "cli.device_revoked", "all" if body.all_devices else p.device_id,
                {"devices": n, "via": "cli", "device": p.device_id}, ip)
    return {"revoked": n}


# ------------------------------------------------------------------ projects and consent
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    remote: str = Field("", max_length=500)
    default_branch: str = Field("main", max_length=200)
    consent: str = Field("changed", max_length=10)
    link: Optional[str] = Field(None, max_length=40)


@router.post("/projects", status_code=201)
def create_project(body: ProjectIn, request: Request):
    """Link this checkout to the organization's matching repository, or create a CLI project (admin)."""
    p = scoped(request, "scan")
    if p.auth_method == "api_key":
        raise HTTPException(403, "Organization API keys cannot create projects")
    return projects.create_or_link(p, body.name.strip(), body.remote, body.default_branch, body.consent, body.link,
                                   security.client_ip(request))


@router.get("/projects")
def list_projects(request: Request):
    p = scoped(request, "read")
    from .repos import providers
    return [projects.public(providers.load_repo(p.org_id, r["id"]))
            for r in store.q("SELECT id FROM repositories WHERE org_id=? ORDER BY created DESC LIMIT 500", (p.org_id,))]


@router.get("/projects/{project_id}")
def get_project(project_id: str, request: Request):
    p = scoped(request, "read")
    return projects.public(projects.load(p.org_id, project_id))


class ConsentIn(BaseModel):
    mode: str = Field(max_length=10)


@router.put("/projects/{project_id}/consent")
def put_consent(project_id: str, body: ConsentIn, request: Request):
    p = scoped(request, "scan")
    if p.auth_method == "api_key":
        raise HTTPException(403, "Organization API keys cannot change consent")
    return projects.set_consent(p, projects.load(p.org_id, project_id), body.mode, security.client_ip(request))


@router.get("/consent-text")
def consent_text(request: Request):
    scoped(request, "read")
    from . import config
    return {"version": projects.CONSENT_TEXT_VERSION,
            "modes": {k: v.format(server=config.PUBLIC_URL.rstrip("/")) for k, v in projects.CONSENT_TEXT.items()}}


# ------------------------------------------------------------------ snapshots and analyses
@router.post("/projects/{project_id}/snapshots", status_code=201)
async def upload_snapshot(project_id: str, request: Request, scope: str = "changed", base_commit: str = "", head_commit: str = "",
                          branch: str = ""):
    """Body: the tar.gz itself (see snapshots.py for the format and every check applied)."""
    p = scoped(request, "scan")
    repo = projects.load(p.org_id, project_id)
    return await snapshots.intake(p, repo, request.stream(), scope, request.headers.get("x-content-sha256", ""), base_commit[:64],
                                  head_commit[:64], branch[:200], security.client_ip(request))


class AnalysisIn(BaseModel):
    snapshot_id: Optional[str] = Field(None, max_length=40)
    ref: Optional[str] = Field(None, max_length=20)
    changed_files: Optional[List[str]] = None


@router.post("/projects/{project_id}/analyses", status_code=202)
async def start_analysis(project_id: str, body: AnalysisIn, request: Request):
    import asyncio
    p = scoped(request, "scan")
    repo = projects.load(p.org_id, project_id)
    out = await asyncio.to_thread(analysis_service.start, p, repo, body.snapshot_id, body.ref, body.changed_files,
                                  security.client_ip(request))
    analysis_service.dispatch(p.org_id, out["id"])  # on the event loop (single-process mode starts a task here)
    return out


@router.get("/analyses/{analysis_id}")
def get_analysis(analysis_id: str, request: Request):
    p = scoped(request, "read")
    return analysis_service.load(p.org_id, analysis_id)


# ------------------------------------------------------------------ findings and reports
@router.get("/findings")
def list_findings(request: Request, project: Optional[str] = None, status: str = "open", severity: Optional[str] = None,
                  source: Optional[str] = None, limit: int = 50, cursor: Optional[str] = None,
                  exploitability: Optional[str] = None, sort: str = "severity"):
    p = scoped(request, "read")
    if project:
        projects.load(p.org_id, project)
    return findings_service.list_findings(p.org_id, project, status, severity, source, limit, cursor, exploitability, sort)


@router.get("/findings/{finding_id}")
def get_finding(finding_id: str, request: Request):
    p = scoped(request, "read")
    return findings_service.get(p.org_id, finding_id)


@router.get("/findings/{finding_id}/assessment")
def get_assessment(finding_id: str, request: Request):
    """The latest assessment: reachability with its witness, exploitability with the decision-table row, confidence,
    assumptions, missing information and a cited explanation."""
    p = scoped(request, "read")
    return assessment_service.latest(p.org_id, finding_id)


@router.get("/findings/{finding_id}/assessment/history")
def get_assessment_history(finding_id: str, request: Request):
    p = scoped(request, "read")
    return {"versions": assessment_service.history(p.org_id, finding_id)}


@router.get("/findings/{finding_id}/evidence")
def get_evidence(finding_id: str, request: Request):
    p = scoped(request, "read")
    return assessment_service.evidence(p.org_id, finding_id)


class ReasoningRequest(BaseModel):
    tasks: List[str] = Field(default_factory=lambda: ["explain", "missing"])


@router.post("/findings/{finding_id}/reasoning", status_code=202)
async def post_reasoning(finding_id: str, body: ReasoningRequest, request: Request):
    """Opt-in AI reasoning about a finding's assessment (SI-S7). It never changes the assessment."""
    import asyncio
    p = scoped(request, "scan")
    from .services import reasoning_service
    out = await asyncio.to_thread(reasoning_service.request, p.org_id, p.user_id, finding_id, body.tasks[:4])
    reasoning_service.dispatch(p.org_id, out["reasoning_id"])  # on the event loop (single-process mode starts a task here)
    return out


@router.get("/findings/{finding_id}/reasoning")
def get_reasoning(finding_id: str, request: Request):
    p = scoped(request, "read")
    from .services import reasoning_service
    return reasoning_service.load(p.org_id, finding_id)


class AcceptSanitizer(BaseModel):
    function: str = Field(..., max_length=120)


@router.post("/findings/{finding_id}/reasoning/{reasoning_id}/accept")
def accept_sanitizer(finding_id: str, reasoning_id: str, body: AcceptSanitizer, request: Request):
    """Owner/admin: accept one AI sanitizer proposal. It changes nothing until the next analysis re-runs the engine."""
    p = session_only(request)
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    from .services import reasoning_service
    return reasoning_service.accept(p.org_id, p.user_id, finding_id, reasoning_id, body.function)


@router.get("/model/sanitizers")
def list_sanitizers(request: Request, include_revoked: bool = False):
    p = scoped(request, "read")
    from .services import reasoning_service
    return {"items": reasoning_service.extensions(p.org_id, include_revoked)}


@router.delete("/model/sanitizers/{extension_id}")
def revoke_sanitizer(extension_id: str, request: Request):
    p = session_only(request)
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    from .services import reasoning_service
    return reasoning_service.revoke(p.org_id, p.user_id, extension_id)


# ------------------------------------------------------------------ attack graphs (SI-S5)
@router.get("/projects/{project_id}/attack-graph")
def get_attack_graph(project_id: str, request: Request):
    p = scoped(request, "read")
    repo = projects.load(p.org_id, project_id)
    return graph_service.project_graph(p.org_id, repo["id"])


@router.get("/attack-paths/{path_id}")
def get_attack_path(path_id: str, request: Request):
    p = scoped(request, "read")
    return graph_service.path(p.org_id, path_id[:20])


class AssetRepositories(BaseModel):
    repositories: List[str]


@router.get("/assets/{asset_id}/repositories")
def get_asset_repositories(asset_id: str, request: Request):
    p = scoped(request, "read")
    from . import assets
    if not assets.get(p.org_id, asset_id):
        raise HTTPException(404, "Asset not found")
    return {"repositories": graph_service.asset_repositories(p.org_id, asset_id)}


@router.put("/assets/{asset_id}/repositories")
def put_asset_repositories(asset_id: str, body: AssetRepositories, request: Request):
    """Owner/admin: link a web asset to the repositories that serve it, so its runtime findings correlate with code."""
    p = session_only(request)
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    return {"repositories": graph_service.set_asset_repositories(p.org_id, asset_id, body.repositories[:50], p.user_id)}


@router.get("/projects/{project_id}/report")
def project_report(project_id: str, request: Request, format: str = "json", analysis: Optional[str] = None):
    """The findings of one analysis (default: the project's open code findings) as JSON or SARIF 2.1.0."""
    p = scoped(request, "read")
    repo = projects.load(p.org_id, project_id)
    if format not in ("json", "sarif"):
        raise HTTPException(400, "format must be json or sarif")
    if analysis:
        a = analysis_service.load(p.org_id, analysis)
        if a["project"] != repo["id"]:
            raise HTTPException(404, "Analysis not found")
        if a["status"] != "completed":
            raise HTTPException(409, f"The analysis is {a['status']}")
        findings = a["result"]["findings"]
    else:
        findings = findings_service.open_code_details(p.org_id, repo["id"])
    if format == "sarif" and assessment_service.allowed(p.org_id):
        # SI-S4: exploitability, reachability, priority score and tier as SARIF result properties
        findings = [{**f, "assessment": assessment_service.summary_for(p.org_id, f["id"])} if f.get("id") else f for f in findings]
    if format == "sarif":
        from fastapi.responses import Response
        from .report import code_sarif
        return Response(code_sarif(findings), media_type="application/sarif+json",
                        headers={"Content-Disposition": f'attachment; filename="cataphract-{repo["id"]}.sarif"'})
    from .codeintel.code_findings import summarize
    return {"project": {"id": repo["id"], "name": repo["full_name"]}, "analysis": analysis, "summary": summarize(findings),
            "findings": findings}


# ------------------------------------------------------------------ investigation and remediation
class JobStart(BaseModel):
    snapshot_id: Optional[str] = Field(None, max_length=40)


def _start(request: Request, finding_id: str, body: JobStart, mode: str):
    from .services import remediation_service
    p = scoped(request, "remediate")
    finding = findings_service.get(p.org_id, finding_id)
    doc = remediation_service.start_finding(p, finding, body.snapshot_id, mode, security.client_ip(request))
    return remediation_service.public_v1(doc)


# async: JobManager.create starts single-process jobs on the running event loop.
@router.post("/findings/{finding_id}/investigations", status_code=202)
async def start_investigation(finding_id: str, body: JobStart, request: Request):
    return _start(request, finding_id, body, "investigate")


@router.post("/findings/{finding_id}/remediations", status_code=202)
async def start_remediation(finding_id: str, body: JobStart, request: Request):
    return _start(request, finding_id, body, "fix")


@router.get("/investigations/{job_id}")
@router.get("/remediations/{job_id}")
def get_remediation(job_id: str, request: Request):
    from .services import remediation_service
    p = scoped(request, "read")
    return remediation_service.public_v1(remediation_service.load(p, job_id[:40]))


@router.get("/remediations/{job_id}/patch")
def remediation_patch(job_id: str, request: Request):
    """The diff, for review. Reading it is not applying it: application goes through apply-grant (design 9.4)."""
    from fastapi.responses import PlainTextResponse
    from .services import remediation_service
    p = scoped(request, "read")
    doc = remediation_service.load(p, job_id[:40])
    diff = (doc.get("patch") or {}).get("diff")
    if not diff:
        raise HTTPException(404, "This job has no patch" + (": high-risk findings get a recommendation only" if doc["status"] == "recommendation_only" else ""))
    return PlainTextResponse(diff, media_type="text/x-diff")


class ApproveIn(BaseModel):
    base_commit: Optional[str] = Field(None, max_length=64)
    publish: bool = False  # true: publish per the repository's delivery policy (pull request / branch), as the console does


@router.post("/remediations/{job_id}/approve")
async def approve_remediation(job_id: str, body: ApproveIn, request: Request):
    import asyncio
    from .services import remediation_service
    p = scoped(request, "approve")
    doc = await asyncio.to_thread(remediation_service.approve, p, job_id[:40], True, security.client_ip(request),
                                  body.publish, body.base_commit)
    return remediation_service.public_v1(doc)


@router.post("/remediations/{job_id}/apply-grant")
def apply_grant(job_id: str, request: Request):
    from .services import remediation_service
    p = scoped(request, "remediate")
    return remediation_service.apply_grant(p, job_id[:40], security.client_ip(request))


class AppliedIn(BaseModel):
    grant_id: str = Field(max_length=40)
    result: str = Field(max_length=10)
    head_commit: Optional[str] = Field(None, max_length=64)


@router.post("/remediations/{job_id}/applied")
def report_applied(job_id: str, body: AppliedIn, request: Request):
    from .services import remediation_service
    p = scoped(request, "remediate")
    return remediation_service.report_applied(p, job_id[:40], body.grant_id, body.result, body.head_commit, security.client_ip(request))


@router.post("/remediations/{job_id}/discard")
async def discard_remediation(job_id: str, request: Request):
    import asyncio
    from .services import remediation_service
    p = scoped(request, "remediate")
    return remediation_service.public_v1(await asyncio.to_thread(remediation_service.discard, p, job_id[:40], security.client_ip(request)))


# ------------------------------------------------------------------ verification
@router.post("/findings/{finding_id}/verifications", status_code=202)
async def start_verification(finding_id: str, body: JobStart, request: Request):
    """Code and dependency findings: re-analysis of the uploaded code (and the fix's regression test on the sandbox
    runner). Web findings: a live retest. Async: both start their work on the running event loop."""
    from .services import verification_service
    p = scoped(request, "remediate")
    finding = findings_service.get(p.org_id, finding_id)
    v = verification_service.start(p, finding, body.snapshot_id, security.client_ip(request))
    if finding["source"] != "web":
        verification_service.dispatch(p.org_id, v["id"])
    return v


@router.get("/verifications/{verification_id}")
def get_verification(verification_id: str, request: Request):
    from .services import verification_service
    p = scoped(request, "read")
    v = verification_service.get(p.org_id, verification_id)
    if not v:
        raise HTTPException(404, "Verification not found")
    return v


# ------------------------------------------------------------------ console: device management
@console.get("/me/cli-devices")
def my_devices(request: Request):
    p = session_only(request)
    return cli_auth.list_devices(p.org_id, p.user_id)


@console.delete("/me/cli-devices/{device_id}")
def revoke_my_device(device_id: str, request: Request):
    p = session_only(request)
    if not store.q("SELECT 1 AS x FROM cli_devices WHERE id=? AND org_id=? AND user_id=?", (device_id[:40], p.org_id, p.user_id), one=True):
        raise HTTPException(404, "Device not found")
    cli_auth.revoke_device(device_id[:40], "signed out from the console")
    store.audit(p.org_id, p.user_id, "cli.device_revoked", device_id[:40], {"via": "console"}, security.client_ip(request))
    return {"ok": True}


@console.get("/org/cli-devices")
def org_devices(request: Request):
    p = session_only(request)
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    return cli_auth.list_devices(p.org_id)


@console.delete("/org/cli-devices/{device_id}")
def revoke_org_device(device_id: str, request: Request):
    p = session_only(request)
    if not p.can("admin"):
        raise HTTPException(403, "Requires admin role")
    if not store.q("SELECT 1 AS x FROM cli_devices WHERE id=? AND org_id=?", (device_id[:40], p.org_id), one=True):
        raise HTTPException(404, "Device not found")
    cli_auth.revoke_device(device_id[:40], "revoked by an organization admin")
    store.audit(p.org_id, p.user_id, "cli.device_revoked", device_id[:40], {"via": "console", "by_admin": True}, security.client_ip(request))
    return {"ok": True}
