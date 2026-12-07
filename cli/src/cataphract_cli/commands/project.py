"""cataphract project init | status"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

import click

from ..config import PROJECT_FILE, find_project_file, read_project, write_project
from ..exitcodes import USAGE, CliError
from ..git import safe_git


def strip_credentials(url: str) -> str:
    """A remote URL without user:password@ (scp-style user@host: carries no secret and is kept)."""
    if "://" not in url:
        return url
    u = urlsplit(url)
    host = u.hostname or ""
    if u.port:
        host += f":{u.port}"
    return urlunsplit((u.scheme, host, u.path, "", ""))


def detect(root: Path) -> Dict:
    remote = safe_git.run(["config", "--get", "remote.origin.url"], root, check=False).decode("utf-8", "replace").strip()
    head = safe_git.run(["symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD"], root, check=False).decode("utf-8", "replace").strip()
    branch = head.split("/", 1)[1] if head.startswith("origin/") else ""
    for cand in ("main", "master"):  # no origin/HEAD (a fresh clone of nothing, or a local-only repository)
        if not branch and safe_git.run(["rev-parse", "--verify", "-q", f"refs/heads/{cand}"], root, check=False).strip():
            branch = cand
    if not branch:  # last resort: the branch checked out now
        branch = safe_git.run(["symbolic-ref", "-q", "--short", "HEAD"], root, check=False).decode("utf-8", "replace").strip() or "main"
    return {"remote": strip_credentials(remote)[:500], "default_branch": branch[:200], "name": root.name[:200]}


def current(c, required: bool = True, project_flag: Optional[str] = None) -> Tuple[Optional[Path], Dict, Optional[str]]:
    """(repository root, project file data, project ID). The ID comes from --project or the project file."""
    pf = find_project_file()
    data = read_project(pf) if pf else {}
    pid = project_flag or data.get("project")
    if required and not pid:
        raise CliError(f"No project here. Run `cataphract project init` in the repository (it writes {PROJECT_FILE}), "
                       "or pass --project ID.", USAGE)
    return (pf.parent if pf else None), data, pid


def consent_summary(p: Dict) -> str:
    c = p.get("consent") or {}
    return f"{c.get('mode', 'none')}" + ("" if c.get("recorded") else " (not recorded yet)")


@click.group()
def project():
    """Connect this repository to a Cataphract project."""


@project.command()
@click.option("--name", help="Project name (default: the repository folder name).")
@click.option("--consent", type=click.Choice(["none", "changed", "full"]),
              help="What source code Cataphract may receive (new projects default to 'changed').")
@click.option("--link", "link_id", metavar="PROJECT_ID", help="Link to this existing project instead of matching by remote.")
@click.option("--yes", is_flag=True, help="Accept the consent text without asking (scripts).")
@click.pass_obj
def init(c, name, consent, link_id, yes):
    """Link this repository to a project (or create one) and record upload consent."""
    root = safe_git.toplevel()
    info = detect(root)
    api = c.api()
    origin = c.origin()
    mode = consent or "changed"
    texts = api.get("/api/v1/consent-text")["modes"]
    if not c.json_out:
        click.echo(f"Repository: {root}\nRemote:     {info['remote'] or '(none)'}\nServer:     {origin}\n")
    if consent or not link_id:
        click.echo(f"Upload consent '{mode}': {texts.get(mode, '')}", err=c.json_out)
        if not yes:
            if not sys.stdin.isatty():
                raise CliError("Consent needs confirmation: run interactively or pass --yes", USAGE)
            click.confirm("Record this consent for the project?", abort=True, err=c.json_out)
    res = api.post("/api/v1/projects", {"name": (name or info["name"]), "remote": info["remote"],
                                         "default_branch": info["default_branch"], "consent": mode, "link": link_id})
    proj = res["project"]
    if not res["created"] and consent and (proj.get("consent") or {}).get("mode") != consent:
        proj = api.call("PUT", f"/api/v1/projects/{proj['id']}/consent", {"mode": consent})
    existing = read_project(root / PROJECT_FILE) if (root / PROJECT_FILE).is_file() else {}
    path = write_project(root, origin, proj["id"], existing.get("exclude"))
    c.out({"project": proj, "created": res["created"], "project_file": str(path)},
          f"{'Created' if res['created'] else 'Linked'} project {proj['name']} ({proj['id']}).\n"
          f"Consent: {consent_summary(proj)}.  Wrote {path.name}: commit it so teammates use the same project.\n"
          f"Next: cataphract scan")


@project.command()
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def status(c, project_flag):
    """Project, consent, policy, last analysis and open findings."""
    _, _, pid = current(c, project_flag=project_flag)
    p = c.api().get(f"/api/v1/projects/{pid}")
    la = p.get("last_analysis") or {}
    counts = p.get("open_findings") or {}
    lines = [f"Project:   {p['name']} ({p['id']})", f"Source:    {'server clone (' + p['provider'] + ')' if p['server_clone'] else 'CLI uploads'}",
             f"Consent:   {consent_summary(p)}", f"Policy:    mode {p['policy'].get('mode')}, delivery {p['policy'].get('delivery')}, "
             f"approver {p['policy'].get('approve_min_role')}",
             "Last scan: " + (f"{la.get('status')} ({la.get('scope')}, {str(la.get('commit_sha') or '')[:10] or 'no commit'})" if la else "never"),
             "Open:      " + (", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if counts.get(s)) or "none")]
    c.out(p, "\n".join(lines))
