"""cataphract scan [--staged | --changed | --full]"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Dict, List

import click

from ..exitcodes import CONSENT, FINDINGS, TIMEOUT, USAGE, CliError
from ..git import safe_git, scope as git_scope, snapshot as git_snapshot
from .project import current

sleep = time.sleep  # replaced in tests
SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}


def finding_line(f: Dict) -> str:
    loc = f"{f.get('file')}:{f.get('line')}" if f.get("file") else (f.get("location") or {}).get("url") or ""
    tag = {"new": "  [new]", "reopened": "  [reopened]"}.get(f.get("baseline") or "", "")
    ex = ((f.get("assessment") or {}).get("exploitability") or {}).get("verdict")    # local scans assess on this machine
    if ex:
        tag += f"  [{ex}]"
    fid = f"{(f.get('id') or '')[:14]:<14} " if f.get("id") else ""  # local findings have no server ID
    return f"  {f.get('severity', ''):<8} {fid}{loc}  {f.get('title', '')}{tag}"


def wait_for(api, aid: str, wait_s: float, quiet: bool) -> Dict:
    deadline, delay = time.time() + wait_s, 1.0
    while True:
        a = api.get(f"/api/v1/analyses/{aid}")
        if a["status"] in ("completed", "failed"):
            return a
        if time.time() >= deadline:
            raise CliError(f"Analysis {aid} is still {a['status']}; it continues on the server. "
                           f"Check it later with `cataphract report --analysis {aid}`.", TIMEOUT)
        if not quiet:
            click.echo(f"  analysis {a['status']}...", err=True)
        sleep(delay)
        delay = min(delay * 1.5, 5.0)


def gating(findings: List[Dict], scope: str) -> List[Dict]:
    """What --fail-on judges: new (or reopened) findings for staged/changed scans, every finding for --full."""
    if scope == "full":
        return findings
    return [f for f in findings if f.get("baseline") in ("new", "reopened")]


@click.command()
@click.option("--staged", "mode", flag_value="staged", help="Exactly what `git commit` would record.")
@click.option("--changed", "mode", flag_value="changed", help="Files changed since the base branch (default).")
@click.option("--full", "mode", flag_value="full", help="Every tracked file (needs consent 'full').")
@click.option("--base", metavar="REF", help="Base branch for --changed (default: the project's default branch).")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info", "none"]), default="high", show_default=True,
              help="Exit 1 when a new finding is at or above this severity (all findings with --full).")
@click.option("--wait/--no-wait", default=True, show_default=True, help="Wait for the analysis to finish.")
@click.option("--wait-timeout", default=900, show_default=True, help="Seconds to wait before exiting with code 6.")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "sarif"]), default="table", show_default=True)
@click.option("--output", type=click.Path(dir_okay=False, writable=True), help="Write the json or sarif result to this file.")
@click.option("--local", is_flag=True, help="Scan on this machine only: no server, no sign-in, nothing uploaded (rules, secrets, IaC, taint).")
@click.option("--org-sanitizers", is_flag=True,
              help="With --local: also apply the sanitizers your organization accepted (fetches their names; needs sign-in).")
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def scan(c, mode, base, fail_on, wait, wait_timeout, fmt, output, local, org_sanitizers, project_flag):
    """Analyse the code in scope: on the server (uploading what the project's consent allows), or with --local on
    this machine only."""
    mode = mode or "changed"
    if c.json_out:
        fmt = "json"
    if output and fmt == "table":
        raise CliError("--output needs --format json or sarif", USAGE)
    if org_sanitizers and not local:
        raise CliError("--org-sanitizers applies to --local scans (server scans always use them)", USAGE)
    if local:
        return _local(c, mode, base, fail_on, fmt, output, org_sanitizers)
    _, pdata, pid = current(c, project_flag=project_flag)
    root = safe_git.toplevel()
    api = c.api()
    proj = api.get(f"/api/v1/projects/{pid}")
    consent = (proj.get("consent") or {}).get("mode", "none")
    if mode not in (proj.get("consent") or {}).get("allows", []):
        raise CliError(f"This project's consent is '{consent}', which does not allow uploading a '{mode}' scan. "
                       + ("An admin can run `cataphract project init --consent full`." if mode == "full" else
                          "An admin can run `cataphract project init --consent changed`."), CONSENT)
    quiet = fmt != "table"
    sel = git_scope.select(root, mode, consent, base or proj.get("default_branch") or "main", pdata.get("exclude"))
    snap = git_snapshot.build(sel)
    if not quiet:
        lim = "" if consent == "full" or mode == "full" else " (only these files are uploaded)"
        click.echo(f"Scope {mode}: {len(sel.report) if sel.report is not None else len(snap.files)} file(s) to report on, "
                   f"{len(snap.files)} uploaded{lim}, {snap.uncompressed // 1024} kB.", err=True)
        for reason, paths in sorted(sel.skipped.items()):
            click.echo(f"  skipped {len(paths)} {reason}: {', '.join(paths[:3])}{' ...' if len(paths) > 3 else ''}", err=True)
        if sel.untracked:
            click.echo(f"  {sel.untracked} untracked file(s) not scanned (they never leave this machine; `git add` to include)", err=True)
    if not snap.files or (sel.report is not None and not sel.report):
        c.out({"status": "nothing_to_scan", "findings": []}, "Nothing to scan: no changed files in scope.")
        return
    up = api.upload(f"/api/v1/projects/{pid}/snapshots", snap.data, snap.sha256,
                    params={"scope": mode, "base_commit": sel.base, "head_commit": sel.head, "branch": sel.branch})
    a = api.post(f"/api/v1/projects/{pid}/analyses", {"snapshot_id": up["id"], "changed_files": sel.report})
    if not wait:
        c.out(a, f"Analysis {a['id']} queued. Results: cataphract report --analysis {a['id']}")
        return
    a = wait_for(api, a["id"], wait_timeout, quiet)
    if a["status"] == "failed":
        raise CliError(f"Analysis {a['id']} failed: {a.get('error') or 'unknown error'}")
    res = a.get("result") or {}
    findings = res.get("findings") or []
    if fmt == "sarif":
        r = api.response("GET", f"/api/v1/projects/{pid}/report", params={"format": "sarif", "analysis": a["id"]})
        _emit(r.text, output)
    elif fmt == "json":
        import json
        _emit(json.dumps(a, indent=2, sort_keys=True, default=str), output)
    else:
        s = a.get("summary") or {}
        click.echo(f"Analysis {a['id']}: {s.get('total', len(findings))} finding(s), {s.get('new', 0)} new"
                   + (" (analysis limited to the uploaded files)" if res.get("limited_to_uploaded_files") else ""))
        for f in findings:
            click.echo(finding_line(f))
        if res.get("not_in_plan"):
            click.echo("Code findings are not included in your organization's plan.")
    if fail_on != "none":
        bad = [f for f in gating(findings, mode) if RANK.get(f.get("severity"), 9) <= RANK[fail_on]]
        if bad:
            if not quiet:
                click.echo(f"{len(bad)} finding(s) at or above {fail_on}: failing (exit {FINDINGS}).", err=True)
            raise SystemExit(FINDINGS)


def org_model(c) -> dict:
    """The organization's accepted sanitizers as engine model extensions: names only, read with the `read` scope."""
    out: dict = {}
    for i in c.api().get("/api/v1/model/sanitizers").get("items") or []:
        out.setdefault(i["language"], {}).setdefault(i["vclass"], []).append(i["function"])
    return out


def _local(c, mode, base, fail_on, fmt, output, org_sanitizers=False):
    """--local: the shared engine on this machine. Every finding counts for --fail-on (there is no server baseline).
    With --org-sanitizers, the one request made is for the organization's accepted sanitizer names; no code is sent."""
    import json

    from .. import local as local_scan
    from ..config import find_project_file, read_project
    from .project import detect
    root = safe_git.toplevel()
    pf = find_project_file()
    exclude = read_project(pf).get("exclude") if pf else None  # only narrows what is read; no server is contacted
    ext = org_model(c) if org_sanitizers else None
    res = local_scan.run(root, mode, base or detect(root)["default_branch"], exclude, ext)
    sel = res.pop("_selection")
    findings = res["findings"]
    if fmt == "sarif":
        from cataphract_engine.sarif import code_sarif
        _emit(code_sarif(findings), output)
    elif fmt == "json":
        _emit(json.dumps(res, indent=2, sort_keys=True, default=str), output)
    else:
        for reason, paths in sorted(sel.skipped.items()):
            click.echo(f"  skipped {len(paths)} {reason}: {', '.join(paths[:3])}{' ...' if len(paths) > 3 else ''}", err=True)
        click.echo(f"Local scan ({mode}, engine {res['engine_version']}): {res['files_scanned']} file(s), "
                   f"{len(findings)} finding(s)."
                   + (f" Applied {len(res['model_extensions'])} accepted sanitizer(s)." if res.get("model_extensions") else ""))
        for f in findings:
            click.echo(finding_line(f))
        for part in res.get("not_checked") or []:                 # a part that did not run is not a clean result
            click.echo(f"  not checked: {part}", err=True)
        for e in res.get("errors") or []:
            click.echo(f"  failed: {e}", err=True)
    if fail_on != "none":
        bad = [f for f in findings if RANK.get(f.get("severity"), 9) <= RANK[fail_on]]
        if bad:
            if fmt == "table":
                click.echo(f"{len(bad)} finding(s) at or above {fail_on}: failing (exit {FINDINGS}). To accept a rule or "
                           "secret finding, add `cataphract: ignore` to that line; to skip a hook once, `git commit --no-verify`.",
                           err=True)
            raise SystemExit(FINDINGS)


def _emit(text: str, output):
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        click.echo(text)
