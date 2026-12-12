"""Repository providers: GitHub App, GitLab (project access token) and local git."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

import httpx
import jwt

from .. import config, retry, security, store
from ..net import _is_ip as is_ip, default_port, host_allowed, ip_allowed
from . import gitops


class ProviderError(Exception):
    pass


# =============================================================================
# GitHub App
# =============================================================================
# Requested installation permissions (configure the App with exactly these):
#   Repository: Contents (read & write), Pull requests (read & write), Metadata (read)
# Tokens are installation access tokens (1 h lifetime) further narrowed per request
# to a single repository and only the permissions that operation needs.
GH_READ = {"contents": "read", "metadata": "read"}
GH_WRITE = {"contents": "write", "pull_requests": "write", "metadata": "read"}


def github_configured() -> bool:
    return bool(config.GITHUB_APP_ID and config.GITHUB_APP_SLUG and config.GITHUB_APP_PRIVATE_KEY_PATH
                and Path(config.GITHUB_APP_PRIVATE_KEY_PATH).exists())


def _app_jwt() -> str:
    key = Path(config.GITHUB_APP_PRIVATE_KEY_PATH).read_text()
    now = int(time.time())
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": str(config.GITHUB_APP_ID)}, key, algorithm="RS256")


def _gh(method: str, path: str, token: str, bearer: bool = True, repeatable: bool = False, **kw) -> httpx.Response:
    """`repeatable`: a POST that does no harm twice. Reads are always retried, other writes never (retry.py)."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "Cataphract-Security", "Authorization": f"{'Bearer' if bearer else 'token'} {token}"}
    def call():
        return c.request(method, config.GITHUB_API.rstrip("/") + path, headers=headers, **kw)
    try:
        with httpx.Client(timeout=30) as c:
            r = retry.send_sync(call) if method == "GET" or repeatable else call()
    except httpx.HTTPError as e:
        raise ProviderError(f"GitHub could not be reached ({type(e).__name__}). Please try again.") from e
    if r.status_code >= 400:
        raise ProviderError(f"GitHub API {method} {path} → {r.status_code}: {r.text[:300]}")
    return r


def github_install_url(state: str) -> str:
    return f"{config.GITHUB_WEB.rstrip('/')}/apps/{config.GITHUB_APP_SLUG}/installations/new?state={quote(state)}"


def github_installation(installation_id: int) -> Dict:
    return _gh("GET", f"/app/installations/{int(installation_id)}", _app_jwt()).json()


def github_user_owns_installation(code: str, installation_id: int) -> bool:
    """Verify (via the user-to-server OAuth code GitHub sends when 'Request user
    authorization during installation' is enabled) that the installing user can access
    this installation - prevents claiming someone else's installation id."""
    try:
        with httpx.Client(timeout=30) as c:   # not retried: the code works once
            r = c.post(config.GITHUB_WEB.rstrip("/") + "/login/oauth/access_token", headers={"Accept": "application/json"},
                       data={"client_id": config.GITHUB_CLIENT_ID, "client_secret": config.GITHUB_CLIENT_SECRET, "code": code})
    except httpx.HTTPError as e:
        raise ProviderError(f"GitHub could not be reached ({type(e).__name__}). Start the connection again.") from e
    tok = r.json().get("access_token") if r.status_code == 200 else None
    if not tok:
        return False
    page, found = 1, False
    while page < 10 and not found:
        d = _gh("GET", f"/user/installations?per_page=100&page={page}", tok).json()
        found = any(int(i["id"]) == int(installation_id) for i in d.get("installations", []))
        if len(d.get("installations", [])) < 100:
            break
        page += 1
    return found


def github_token(installation_id: int, repo_name: Optional[str] = None, permissions: Optional[Dict] = None) -> Tuple[str, str]:
    body: Dict = {"permissions": permissions or GH_READ}
    if repo_name:
        body["repositories"] = [repo_name]
    d = _gh("POST", f"/app/installations/{int(installation_id)}/access_tokens", _app_jwt(), repeatable=True, json=body).json()
    return d["token"], d.get("expires_at", "")


def github_list_repos(installation_id: int) -> List[Dict]:
    tok, _ = github_token(installation_id, permissions={"metadata": "read"})
    out, page = [], 1
    while page <= 10:
        d = _gh("GET", f"/installation/repositories?per_page=100&page={page}", tok, bearer=False).json()
        out += [{"full_name": r["full_name"], "default_branch": r["default_branch"], "private": r["private"],
                 "clone_url": r["clone_url"], "html_url": r["html_url"]} for r in d.get("repositories", [])]
        if len(d.get("repositories", [])) < 100:
            break
        page += 1
    return out


# =============================================================================
# Provider facade used by the remediation engine
# =============================================================================
def integration(org_id: str, integration_id: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM integrations WHERE id=? AND org_id=?", (integration_id, org_id), one=True)
    if r:
        r["meta"] = store.jload(r["meta"], {})
    return r


def git_auth(repo: Dict, write: bool = False) -> Dict[str, str]:
    """Short-lived git credentials for one repository."""
    if repo["provider"] == "github":
        integ = integration(repo["org_id"], repo["integration_id"])
        if not integ:
            raise ProviderError("GitHub integration was disconnected")
        tok, _ = github_token(int(integ["external_id"]), repo["full_name"].split("/", 1)[1], GH_WRITE if write else GH_READ)
        return gitops.auth_header("github", tok)
    if repo["provider"] == "gitlab":
        ips = check_public_host(repo["clone_url"])
        tok = security.get_secret(repo["org_id"], repo["meta"]["credential_id"])
        if not tok:
            raise ProviderError("GitLab credential missing")
        sp = urlsplit(repo["clone_url"])
        return {**gitops.auth_header("gitlab", tok), **gitops.pinned(sp.hostname or "", sp.port or default_port(sp.scheme), ips)}
    return {}


def check_public_host(url: str) -> List[str]:
    """Check a customer-supplied host (self-hosted GitLab) against the SSRF policy, on every use. Returns the addresses
    that were checked, IPv4 first: connect to those and never to the name, which could resolve differently by then."""
    import socket
    sp = urlsplit(url)
    if sp.scheme != "https" and not config.ALLOW_PRIVATE:
        raise ProviderError("GitLab URL must use https")
    host = sp.hostname or ""
    if not host_allowed(host):
        raise ProviderError("GitLab host is not allowed")
    try:
        ips = {i[4][0] for i in socket.getaddrinfo(host, sp.port or default_port(sp.scheme), type=socket.SOCK_STREAM)}
    except socket.gaierror:
        raise ProviderError("GitLab host does not resolve")
    if not ips or any(not ip_allowed(ip) for ip in ips):
        raise ProviderError("GitLab host resolves to a non-public address (SSRF protection)")
    return sorted(ips, key=lambda a: (":" in a, a))


class _PinnedTransport(httpx.HTTPTransport):
    """Connects to the address that was checked. TLS still verifies the certificate against the real host name."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        ip = check_public_host(str(url))[0]
        request.url = url.copy_with(host=ip)   # the Host header keeps the name
        if url.scheme == "https" and not is_ip(url.host):
            request.extensions = {**request.extensions, "sni_hostname": url.host}
        return super().handle_request(request)


def _gitlab_request(method: str, url: str, token: str, **kw) -> httpx.Response:
    try:
        with httpx.Client(timeout=30, follow_redirects=False, transport=_PinnedTransport()) as c:
            def call():
                return c.request(method, url, headers={"PRIVATE-TOKEN": token}, **kw)
            return retry.send_sync(call) if method == "GET" else call()
    except httpx.HTTPError as e:
        raise ProviderError(f"GitLab could not be reached ({type(e).__name__})") from e


def _gitlab(repo: Dict, method: str, path: str, **kw) -> httpx.Response:
    tok = security.get_secret(repo["org_id"], repo["meta"]["credential_id"])
    base = repo["meta"]["base_url"].rstrip("/")
    r = _gitlab_request(method, f"{base}/api/v4{path}", tok or "", **kw)
    if r.status_code >= 400:
        raise ProviderError(f"GitLab API {method} {path} → {r.status_code}: {r.text[:300]}")
    return r


def granted_access(repo: Dict) -> Dict:
    """What the stored credential can actually do, read from the provider (never cached),
    plus exactly what Cataphract requests per operation."""
    if repo["provider"] == "github":
        integ = integration(repo["org_id"], repo["integration_id"])
        if not integ:
            raise ProviderError("GitHub integration was disconnected")
        inst = github_installation(int(integ["external_id"]))
        return {"provider": "github", "credential": "GitHub App installation (1-hour tokens, never stored)",
                "granted": inst.get("permissions") or {}, "repository_selection": inst.get("repository_selection"),
                "account": (inst.get("account") or {}).get("login"), "manage_url": inst.get("html_url"),
                "requested": {"analysis": GH_READ, "publish": GH_WRITE},
                "excess": sorted(k for k in (inst.get("permissions") or {}) if k not in GH_WRITE)}
    if repo["provider"] == "gitlab":
        info = _gitlab(repo, "GET", "/personal_access_tokens/self").json()
        scopes = info.get("scopes") or []
        base = repo["meta"]["base_url"].rstrip("/")
        return {"provider": "gitlab", "credential": "Project access token (encrypted at rest)", "granted": {s: True for s in scopes},
                "expires_at": info.get("expires_at"), "last_used_at": info.get("last_used_at"), "active": info.get("active"),
                "requested": {"analysis": ["read_repository"], "publish": ["api", "write_repository"]},
                "excess": sorted(s for s in scopes if s not in ("api", "write_repository", "read_repository")),
                "manage_url": f"{base}/{repo['full_name']}/-/settings/access_tokens"}
    return {"provider": "local", "credential": "Server filesystem access (self-hosted only)", "granted": {}, "requested": {}, "excess": []}


def gitlab_project(base_url: str, project: str, token: str) -> Dict:
    r = _gitlab_request("GET", f"{base_url.rstrip('/')}/api/v4/projects/{quote(project, safe='')}", token)
    if r.status_code != 200:
        raise ProviderError(f"GitLab project lookup failed ({r.status_code}). Check the project path and that the token has 'api' and 'write_repository' scopes.")
    return r.json()


def branches(repo: Dict) -> List[str]:
    if repo["provider"] == "github":
        integ = integration(repo["org_id"], repo["integration_id"])
        tok, _ = github_token(int(integ["external_id"]), repo["full_name"].split("/", 1)[1], {"metadata": "read"})
        d = _gh("GET", f"/repos/{repo['full_name']}/branches?per_page=100", tok, bearer=False).json()
        return [b["name"] for b in d]
    if repo["provider"] == "gitlab":
        d = _gitlab(repo, "GET", f"/projects/{repo['meta']['project_id']}/repository/branches?per_page=100").json()
        return [b["name"] for b in d]
    clone = gitops.ensure_clone(repo, {})
    return gitops.remote_branches(clone)


def open_change_request(repo: Dict, branch: str, base: str, title: str, body: str, draft: bool = True) -> Dict:
    """Push is done by the caller; this opens the PR/MR (or reports the pushed branch for local repos)."""
    if repo["provider"] == "github":
        integ = integration(repo["org_id"], repo["integration_id"])
        tok, _ = github_token(int(integ["external_id"]), repo["full_name"].split("/", 1)[1], GH_WRITE)
        d = _gh("POST", f"/repos/{repo['full_name']}/pulls", tok, bearer=False,
                json={"title": title, "head": branch, "base": base, "body": body, "draft": draft,
                      "maintainer_can_modify": True}).json()
        return {"url": d["html_url"], "number": d["number"], "kind": "pull_request"}
    if repo["provider"] == "gitlab":
        d = _gitlab(repo, "POST", f"/projects/{repo['meta']['project_id']}/merge_requests",
                    json={"source_branch": branch, "target_branch": base,
                          "title": ("Draft: " if draft else "") + title, "description": body,
                          "remove_source_branch": True}).json()
        return {"url": d["web_url"], "number": d["iid"], "kind": "merge_request"}
    return {"url": f"{repo['clone_url']} (branch {branch})", "number": None, "kind": "local_branch"}


def validate_local_path(path: str) -> Path:
    if not config.ALLOW_LOCAL_REPOS:
        raise ProviderError("Local repositories are disabled (set CATAPHRACT_ALLOW_LOCAL_REPOS=1 for self-hosted use).")
    p = Path(path).expanduser()
    if config.LOCAL_REPO_ROOT and not p.is_absolute():
        p = Path(config.LOCAL_REPO_ROOT) / p  # "acme-shop" means a folder inside the configured repository root
    p = p.resolve()
    if config.LOCAL_REPO_ROOT:
        root = Path(config.LOCAL_REPO_ROOT).resolve()
        if root != p and root not in p.parents:
            raise ProviderError(f"Local repositories must be inside {root}")
    if not p.is_dir():
        raise ProviderError("Path is not a directory")
    cp = gitops.run(["rev-parse", "--is-inside-work-tree"], cwd=p, check=False)
    if cp.returncode != 0:
        raise ProviderError("Path is not a git repository")
    return p


def public_repo(r: Dict) -> Dict:
    """Repository row safe to return to clients (no credentials)."""
    meta = store.jload(r.get("meta"), {}) if isinstance(r.get("meta"), str) else (r.get("meta") or {})
    return {"id": r["id"], "provider": r["provider"], "full_name": r["full_name"], "default_branch": r["default_branch"],
            "branch": r["branch"] or r["default_branch"], "targets": store.jload(r["targets"], []) if isinstance(r["targets"], str) else r["targets"],
            "created": r["created"], "integration_id": r.get("integration_id"),
            "web_url": meta.get("web_url"), "intel": store.jload(r.get("intel"), None) if isinstance(r.get("intel"), str) else r.get("intel")}


def load_repo(org_id: str, repo_id: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM repositories WHERE id=? AND org_id=?", (repo_id, org_id), one=True)
    if r:
        r["meta"] = store.jload(r["meta"], {})
        r["targets"] = store.jload(r["targets"], [])
    return r


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()
