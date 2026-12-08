"""cataphract verify <finding>: is it really fixed? Exit 0 fixed, 1 still reproducible, 8 inconclusive.

Code and dependency findings are re-analysed by the server from the code as it is now: the whole tracked tree with
consent 'full' (which can also run the fix's regression test in the sandbox), only the finding's file with consent
'changed', or the server's clone of the configured branch for linked repositories when nothing may be uploaded.
Web findings get a live retest of the check that found them.
"""
from __future__ import annotations

import time
from typing import Dict, Optional

import click

from ..exitcodes import CONSENT, FINDINGS, INCONCLUSIVE, TIMEOUT, CliError
from ..git import safe_git, scope as git_scope, snapshot as git_snapshot
from .project import current

sleep = time.sleep  # replaced in tests


def _upload(api, root, pid: str, pdata: Dict, f: Dict, quiet: bool) -> Optional[str]:
    proj = api.get(f"/api/v1/projects/{pid}")
    allows = (proj.get("consent") or {}).get("allows", [])
    if "full" in allows:
        sel = git_scope.select(root, "full", "full", None, pdata.get("exclude"))
    elif "changed" in allows:
        loc = f.get("location") or {}
        path = loc.get("file") or (f.get("detail") or {}).get("url")
        index = git_scope.index_entries(root)
        sel = git_scope.Selection("changed", [path] if path in index else [], None, lambda p: git_scope.read_worktree(root, p),
                                  head=git_scope.head(root), branch=git_scope.current_branch(root))
    elif proj.get("server_clone"):
        if not quiet:
            click.echo("Nothing may be uploaded for this project; verifying the server's copy of the configured branch.", err=True)
        return None
    else:
        raise CliError("Verifying needs the current code, and this project's consent allows no upload. An admin can run "
                       "`cataphract project init --consent changed` (or full).", CONSENT)
    snap = git_snapshot.build(sel)
    if not quiet:
        click.echo(f"Uploading {len(snap.files)} file(s) to verify against ({sel.scope}).", err=True)
    return api.upload(f"/api/v1/projects/{pid}/snapshots", snap.data, snap.sha256,
                      params={"scope": sel.scope, "head_commit": sel.head, "branch": sel.branch})["id"]


@click.command()
@click.argument("finding_id")
@click.option("--wait-timeout", default=1800, show_default=True, help="Seconds to wait before exiting with code 6.")
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def verify(c, finding_id, wait_timeout, project_flag):
    """Check whether a finding is fixed: exit 0 fixed, 1 still reproducible, 8 inconclusive."""
    quiet = c.json_out
    _, pdata, pid = current(c, project_flag=project_flag)
    api = c.api()
    f = api.get(f"/api/v1/findings/{finding_id}")
    snap = None
    if f["source"] != "web":
        snap = _upload(api, safe_git.toplevel(), f.get("project") or pid, pdata, f, quiet)
    v = api.post(f"/api/v1/findings/{f['id']}/verifications", {"snapshot_id": snap})
    deadline, delay = time.time() + wait_timeout, 1.0
    while v["status"] != "completed":
        if time.time() >= deadline:
            raise CliError(f"Verification {v['id']} is still running; it continues on the server.", TIMEOUT)
        sleep(delay)
        delay = min(delay * 1.5, 5.0)
        v = api.get(f"/api/v1/verifications/{v['id']}")
    d = v.get("detail") or {}
    label = {"fixed": "FIXED", "still_reproducible": "STILL REPRODUCIBLE", "inconclusive": "INCONCLUSIVE"}.get(v["result"], v["result"])
    lines = [f"{f['title']}: {label}", f"  {d.get('detail') or ''}"]
    rt = d.get("regression_test")
    if rt:
        lines.append(f"  regression test: {'passes' if rt.get('ok') else 'fails' if rt.get('ran') else 'not run'}"
                     f" (sandbox: {rt.get('mode')}, runtime {rt.get('runtime') or 'n/a'})")
    lines.append(f"  verification {v['id']}")
    c.out(v, "\n".join(lines))
    if v["result"] == "still_reproducible":
        raise SystemExit(FINDINGS)
    if v["result"] != "fixed":
        raise SystemExit(INCONCLUSIVE)
