"""CLI projects: a repository row the CLI scans, and the organization's consent to receive its source code.

A project is a `repositories` row, so repository policy, remediation jobs and the console keep working unchanged:
  * linking: an existing connected repository (GitHub, GitLab, local) whose remote matches the developer's checkout is
    reused, so remediation can use its server-side integration;
  * otherwise a new row with provider `cli`, which has no server-side clone. Every server path that would clone it
    refuses (gitops.ensure_clone), so only uploaded snapshots are ever analysed for it.

Consent is recorded server-side, per project, and is the only thing that decides which uploads are accepted. A
repository file cannot grant it.
  none     nothing is uploaded (local scanning only, phase C)
  changed  only changed or staged files are uploaded
  full     all tracked files are uploaded
"""
from __future__ import annotations

import json
import re
import time
from typing import Dict, Optional
from urllib.parse import urlsplit

from fastapi import HTTPException

from . import entitlements, security, store

CONSENT_MODES = ("none", "changed", "full")
CONSENT_TEXT_VERSION = 1
# Which snapshot scopes each consent mode allows.
ALLOWS = {"none": set(), "changed": {"staged", "changed"}, "full": {"staged", "changed", "full"}}
CONSENT_TEXT = {
    "none": "Cataphract receives no source code from this project. Scans run only on your machine.",
    "changed": "When you run `cataphract scan`, the files you changed (or staged) are uploaded to {server}, analysed by "
               "workers, encrypted at rest and deleted when the analysis finishes (at the latest after 7 days). "
               "Findings, with secrets masked, are kept in your organization's finding index and are visible to its members.",
    "full": "When you run `cataphract scan`, all files tracked by git are uploaded to {server}, analysed by workers, "
            "encrypted at rest and deleted when the analysis finishes (at the latest after 7 days). Findings, with secrets "
            "masked, are kept in your organization's finding index and are visible to its members.",
}
_SCP = re.compile(r"^(?:[\w.-]+@)?([\w.-]+):(?!//)(.+)$")


def normalize_remote(url: str) -> Optional[str]:
    """host/owner/name for an https, ssh or scp-style git remote, without credentials, port, or `.git`. None when the
    value is not a remote (a local path, an empty string)."""
    raw = (url or "").strip()
    if not raw or len(raw) > 500:
        return None
    if "://" in raw:
        u = urlsplit(raw)
        if u.scheme not in ("https", "http", "ssh", "git") or not u.hostname:
            return None
        host, path = u.hostname.lower(), u.path
    else:
        m = _SCP.match(raw)
        if not m or "/" in m.group(1):
            return None
        host, path = m.group(1).lower(), m.group(2)
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    path = re.sub(r"/+", "/", path).lower()
    if not path or ".." in path.split("/"):
        return None
    return f"{host}/{path}"


def consent_of(repo: Dict) -> Dict:
    c = store.jload(repo.get("consent"), None) if isinstance(repo.get("consent"), str) else repo.get("consent")
    return c or {"mode": "none", "recorded": False}


def allows(repo: Dict, scope: str) -> bool:
    return scope in ALLOWS.get(consent_of(repo).get("mode"), set())


def load(org_id: str, project_id: str) -> Dict:
    """The project, or 404: other organizations' IDs are indistinguishable from unknown ones."""
    from .repos import providers
    repo = providers.load_repo(org_id, (project_id or "")[:40])
    if not repo:
        raise HTTPException(404, "Project not found")
    return repo


def _consent_record(mode: str, p: security.Principal) -> Dict:
    return {"mode": mode, "recorded": True, "text_version": CONSENT_TEXT_VERSION, "by": p.user_id, "at": time.time()}


def create_or_link(p: security.Principal, name: str, remote: str, default_branch: str, consent: str,
                   link_id: Optional[str], ip: str) -> Dict:
    from .services.remediation_service import audit_via
    if consent not in CONSENT_MODES:
        raise HTTPException(400, "consent must be none, changed or full")
    key = normalize_remote(remote)
    if link_id:
        repo = load(p.org_id, link_id)
        store.audit(p.org_id, p.user_id, "project.linked", repo["full_name"], {**audit_via(p), "project": repo["id"]}, ip)
        return {"project": public(repo), "created": False}
    if key:
        row = store.q("SELECT id FROM repositories WHERE org_id=? AND remote_fingerprint=? ORDER BY created LIMIT 1",
                      (p.org_id, key), one=True)
        if row:
            repo = load(p.org_id, row["id"])
            store.audit(p.org_id, p.user_id, "project.linked", repo["full_name"], {**audit_via(p), "project": repo["id"], "match": "remote"}, ip)
            return {"project": public(repo), "created": False}
    # A new repository row: the same rule as connecting a repository in the console (admin, plan, repository limit).
    if not p.can("admin"):
        raise HTTPException(403, "Creating a project needs the admin role. Ask an admin to run `cataphract project init`, "
                                 "or link an existing project with --link.")
    entitlements.require(p.org_id, "web.sast")
    entitlements.check_limit(p.org_id, "web", "repositories",
                             store.q("SELECT COUNT(*) AS n FROM repositories WHERE org_id=?", (p.org_id,), one=True)["n"])
    branch = default_branch if _valid_branch(default_branch) else "main"
    rid = store.new_id("repo")
    meta = {"web_url": None, "remote": key, "created_via": "cli"}
    store.x("""INSERT INTO repositories (id, org_id, integration_id, provider, full_name, clone_url, default_branch, branch, targets,
               meta, created, source, consent, remote_fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (rid, p.org_id, None, "cli", name, f"cli://{rid}", branch, branch, "[]", json.dumps(meta), time.time(), "cli",
             json.dumps(_consent_record(consent, p)), key))
    store.audit(p.org_id, p.user_id, "project.created", name, {**audit_via(p), "project": rid, "consent": consent}, ip)
    return {"project": public(load(p.org_id, rid)), "created": True}


def _valid_branch(b: str) -> bool:
    return bool(b) and len(b) < 200 and not b.startswith("-") and ".." not in b and not any(c in b for c in " ~^:?*[\\")


def set_consent(p: security.Principal, repo: Dict, mode: str, ip: str) -> Dict:
    from .services.remediation_service import audit_via
    if mode not in CONSENT_MODES:
        raise HTTPException(400, "consent must be none, changed or full")
    if not p.can("admin"):
        raise HTTPException(403, "Changing what source code Cataphract may receive needs the admin role")
    before = consent_of(repo).get("mode")
    store.x("UPDATE repositories SET consent=? WHERE id=? AND org_id=?", (json.dumps(_consent_record(mode, p)), repo["id"], p.org_id))
    store.audit(p.org_id, p.user_id, "project.consent_changed", repo["full_name"],
                {**audit_via(p), "project": repo["id"], "from": before, "to": mode}, ip)
    return public(load(p.org_id, repo["id"]))


def public(repo: Dict) -> Dict:
    from .repos import policy as repo_policy
    meta = repo.get("meta") or {}
    c = consent_of(repo)
    last = store.q("""SELECT id, status, scope, commit_sha, ref, created, finished, summary FROM code_analyses
                      WHERE org_id=? AND repo_id=? ORDER BY created DESC LIMIT 1""", (repo["org_id"], repo["id"]), one=True)
    if last:
        last["summary"] = store.jload(last["summary"], {})
    counts = {r["severity"]: r["n"] for r in store.q(
        "SELECT severity, COUNT(*) AS n FROM findings WHERE org_id=? AND repo_id=? AND status='open' GROUP BY severity",
        (repo["org_id"], repo["id"]))}
    return {"id": repo["id"], "name": repo["full_name"], "provider": repo["provider"], "source": repo.get("source") or "clone",
            "default_branch": repo.get("default_branch"), "remote": repo.get("remote_fingerprint") or meta.get("remote"),
            "server_clone": repo["provider"] != "cli",
            "consent": {"mode": c.get("mode", "none"), "recorded": bool(c.get("recorded")), "at": c.get("at"),
                        "allows": sorted(ALLOWS.get(c.get("mode"), set()))},
            "policy": repo_policy.get(repo), "last_analysis": last, "open_findings": counts, "created": repo["created"]}
