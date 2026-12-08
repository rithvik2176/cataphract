"""cataphract investigate <finding> | fix <finding> [--approve] [--dry-run] [--no-apply] [--revert]

Every decision is the server's: the risk tier, whether a fix may be approved, by whom, and whether a patch may be
applied. `--approve` only asks for an approval, which the server can refuse. The CLI applies a patch only with a
server-issued grant, and only on the commit the fix was made for (git/patch.py).
"""
from __future__ import annotations

import time
from typing import Dict, Optional

import click

from ..exitcodes import CONSENT, DENIED, SERVER, TIMEOUT, USAGE, CliError
from ..git import patch as git_patch
from ..git import safe_git, scope as git_scope, snapshot as git_snapshot
from .project import current

sleep = time.sleep  # replaced in tests
DONE = {"ready", "approved", "published", "rejected", "no_fix", "failed", "discarded", "rolled_back", "investigated", "recommendation_only"}


def _source(c, api, root, pid: str, pdata: Dict, quiet: bool) -> Optional[str]:
    """CLI projects have no server-side clone: upload the whole tracked tree (consent 'full'). Linked repositories are
    fixed from the server's clone of the configured branch, so nothing is uploaded."""
    proj = api.get(f"/api/v1/projects/{pid}")
    if proj.get("server_clone"):
        return None
    if "full" not in (proj.get("consent") or {}).get("allows", []):
        raise CliError("Investigating or fixing needs the whole project, which this project's consent does not allow. An admin can "
                       "run `cataphract project init --consent full`.", CONSENT)
    sel = git_scope.select(root, "full", "full", None, pdata.get("exclude"))
    snap = git_snapshot.build(sel)
    if not quiet:
        click.echo(f"Uploading {len(snap.files)} tracked file(s) ({snap.uncompressed // 1024} kB) for an isolated copy...", err=True)
    up = api.upload(f"/api/v1/projects/{pid}/snapshots", snap.data, snap.sha256,
                    params={"scope": "full", "head_commit": sel.head, "branch": sel.branch})
    return up["id"]


def _wait(api, jid: str, timeout: float, quiet: bool) -> Dict:
    deadline, delay, last = time.time() + timeout, 1.0, None
    while True:
        j = api.get(f"/api/v1/remediations/{jid}")
        if j["status"] in DONE:
            return j
        if not quiet and j.get("phase") != last:
            click.echo(f"  {j.get('phase')}...", err=True)
            last = j.get("phase")
        if time.time() >= deadline:
            raise CliError(f"Job {jid} is still {j['status']}; it continues on the server. Check it with "
                           f"`cataphract fix --job {jid}`.", TIMEOUT)
        sleep(delay)
        delay = min(delay * 1.5, 5.0)


def _render(j: Dict) -> str:
    an, tier = j.get("analysis") or {}, j.get("tier") or {}
    lines = [f"{j['finding'].get('title')}  [{j['finding'].get('severity')}]",
             f"  job:        {j['id']} ({j['status']})"]
    if an.get("classification"):
        lines.append(f"  analysis:   {an['classification']} - {an.get('vclass') or ''}")
    if tier:
        lines.append(f"  risk tier:  {tier.get('tier')}" + (f" ({j['decision']})" if j.get("decision") else ""))
        lines += [f"    - {r}" for r in tier.get("reasons") or []]
    if an.get("explanation"):
        lines += ["", "  root cause:", f"    {an['explanation']}"]
    steps = an.get("steps") or []
    if steps:
        lines += ["", "  data flow:"] + [f"    {i + 1}. {s.get('file')}:{s.get('line')}  {s.get('note') or s.get('code') or ''}"
                                         for i, s in enumerate(steps)]
    if an.get("route"):
        r = an["route"]
        lines.append(f"  entry point: {', '.join(r.get('methods') or [])} {r.get('path')} ({r.get('handler') or ''})")
    if an.get("related"):
        lines += ["", f"  same weakness elsewhere ({len(an['related'])}):"] + [f"    {r['file']}:{r['line']}  {r.get('reason') or ''}"
                                                                         for r in an["related"][:10]]
    p = j.get("patch") or {}
    if p.get("available"):
        lines += ["", f"  patch:      {p.get('strategy')} - {', '.join(p.get('files') or [])}", f"    {p.get('notes') or ''}"]
        t = j.get("tests") or {}
        post = t.get("post") or {}
        lines.append("  tests:      " + (post.get("summary") or post.get("reason") or "not run")
                     + (f" (sandbox: {post.get('mode')})" if post.get("mode") else ""))
        if t.get("fix_verified") is not None:
            lines.append(f"  regression test proves the fix: {'yes' if t['fix_verified'] else 'no'}")
        lines.append(f"  review:     {j.get('review')}; regression analysis: {j.get('regression')}")
    if j.get("recommendation") and j["status"] in ("recommendation_only", "investigated"):
        lines += ["", "  recommendation:", f"    {j['recommendation']}"]
    if j.get("outcome") and j["status"] not in ("investigated",):
        lines += ["", f"  {j['outcome']}"]
    if j.get("error"):
        lines.append(f"  error: {j['error']}")
    return "\n".join(lines)


def _start(c, finding_id: str, mode: str, project_flag: Optional[str], wait: bool, wait_timeout: int, quiet: bool):
    _, pdata, pid = current(c, project_flag=project_flag)
    root = safe_git.toplevel()
    api = c.api()
    f = api.get(f"/api/v1/findings/{finding_id}")
    if f.get("project") and f["project"] != pid:
        raise CliError(f"Finding {f['id']} belongs to project {f['project']}, not this repository's project ({pid}).", USAGE)
    snap = _source(c, api, root, pid, pdata, quiet)
    j = api.post(f"/api/v1/findings/{f['id']}/{'investigations' if mode == 'investigate' else 'remediations'}", {"snapshot_id": snap})
    if not wait:
        return api, root, f, j
    return api, root, f, _wait(api, j["id"], wait_timeout, quiet)


@click.command()
@click.argument("finding_id")
@click.option("--wait/--no-wait", default=True, show_default=True)
@click.option("--wait-timeout", default=900, show_default=True)
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def investigate(c, finding_id, wait, wait_timeout, project_flag):
    """Root cause, data flow, entry point, related locations and the recommended fix. Changes nothing."""
    _, _, _, j = _start(c, finding_id, "investigate", project_flag, wait, wait_timeout, c.json_out)
    if j["status"] == "failed":
        c.out(j, _render(j))
        raise SystemExit(SERVER)
    c.out(j, _render(j) if wait else f"Investigation {j['id']} queued.")


@click.command()
@click.argument("finding_id", required=False)
@click.option("--approve", "approve_flag", is_flag=True, help="Ask the server to approve the fix (needs the approve scope and role).")
@click.option("--dry-run", is_flag=True, help="Show the patch; apply nothing, approve nothing.")
@click.option("--no-apply", is_flag=True, help="With --approve: let the server deliver the fix (pull request or branch) instead of applying it here.")
@click.option("--revert", is_flag=True, help="Undo a fix this CLI applied (FINDING_ID or --job).")
@click.option("--job", "job_id", metavar="JOB", help="Continue an existing fix job instead of starting one.")
@click.option("--wait-timeout", default=1800, show_default=True)
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def fix(c, finding_id, approve_flag, dry_run, no_apply, revert, job_id, wait_timeout, project_flag):
    """Fix a finding: the server writes, tests and reviews the patch; you see the diff and the risk tier; it is applied
    here only when the server allows it (low risk under an autonomous policy, or approved)."""
    quiet = c.json_out
    if revert:
        return _revert(c, finding_id or job_id)
    if not finding_id and not job_id:
        raise CliError("Give a finding ID (or --job JOB to continue one).", USAGE)
    if job_id:
        current(c, project_flag=project_flag)  # a project file (or --project) is still required
        api, root = c.api(), safe_git.toplevel()
        j = _wait(api, job_id, wait_timeout, quiet)
    else:
        api, root, _, j = _start(c, finding_id, "fix", project_flag, True, wait_timeout, quiet)
    if not quiet:
        click.echo(_render(j))
    status, decision = j["status"], j.get("decision")
    if status == "failed":
        raise SystemExit(SERVER)
    if status in ("recommendation_only", "no_fix", "rejected", "rolled_back", "discarded"):
        if approve_flag:
            raise CliError("There is no patch to approve for this finding (see the recommendation above).", DENIED)
        c.out(j)
        return
    diff = api.response("GET", f"/api/v1/remediations/{j['id']}/patch").text
    if dry_run:
        click.echo(diff)
        return
    if status == "ready" and decision != "auto":
        if not approve_flag:
            raise CliError(f"This fix needs approval ({(j.get('tier') or {}).get('tier')} risk). Review the diff with "
                           f"`cataphract fix --job {j['id']} --dry-run`, then run `cataphract fix --job {j['id']} --approve`, "
                           "or approve it in the console.", DENIED)
        j = api.post(f"/api/v1/remediations/{j['id']}/approve", {"base_commit": git_patch.head(root) or None, "publish": no_apply})
        if not quiet:
            click.echo(f"Approved: {j['status']}" + (f" ({j['pr_url']})" if j.get("pr_url") else ""))
    if no_apply:
        c.out(j, "" if quiet else "Not applied locally (--no-apply).")
        return
    if j["status"] == "published":
        c.out(j, f"Delivered by the server: {j.get('pr_url') or 'see the job'}.")
        return
    grant = api.post(f"/api/v1/remediations/{j['id']}/apply-grant")
    try:
        meta = git_patch.apply(root, j["id"], grant, (j.get("finding") or {}).get("index_id") or finding_id or "")
    except CliError as e:
        api.post(f"/api/v1/remediations/{j['id']}/applied", {"grant_id": grant["grant_id"], "result": "failed",
                                                             "head_commit": git_patch.head(root) or None})
        raise e
    api.post(f"/api/v1/remediations/{j['id']}/applied", {"grant_id": grant["grant_id"], "result": "applied",
                                                         "head_commit": git_patch.head(root) or None})
    c.out({"job": j["id"], "applied": meta},
          f"Applied to {', '.join(meta['files'])}. Review and commit it; undo with `cataphract fix {meta['finding'] or j['id']} --revert`.")


def _revert(c, ident: Optional[str]):
    if not ident:
        raise CliError("Give the finding ID or --job JOB of the fix to revert.", USAGE)
    root = safe_git.toplevel()
    meta = git_patch.find_applied(root, ident)
    if not meta:
        raise CliError(f"No fix applied by this CLI matches {ident} in this repository.", USAGE)
    git_patch.revert(root, meta)
    try:
        c.api().post(f"/api/v1/remediations/{meta['job']}/applied", {"grant_id": meta["grant"], "result": "reverted",
                                                                     "head_commit": git_patch.head(root) or None})
        note = ""
    except CliError as e:  # the files are restored either way; the server is told when it can be
        note = f" (the server was not told: {e.message})"
    c.out({"reverted": meta}, f"Reverted the fix from job {meta['job']} in {', '.join(meta['files'])}{note}.")
