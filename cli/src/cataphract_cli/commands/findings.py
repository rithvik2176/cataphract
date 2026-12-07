"""cataphract findings | finding <id> | report"""
from __future__ import annotations

import json
from pathlib import Path

import click

from ..exitcodes import USAGE, CliError
from .project import current
from .scan import finding_line


@click.command()
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.option("--all-projects", is_flag=True, help="Every finding in the organization, not only this project's.")
@click.option("--status", type=click.Choice(["open", "fixed", "all"]), default="open", show_default=True)
@click.option("--severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), help="At or above this severity.")
@click.option("--source", type=click.Choice(["code", "dep", "web"]), help="Only findings from this source.")
@click.option("--limit", default=50, show_default=True, type=click.IntRange(1, 1000))
@click.pass_obj
def findings(c, project_flag, all_projects, status, severity, source, limit):
    """List findings from the organization's finding index."""
    pid = None
    if not all_projects:
        _, _, pid = current(c, required=False, project_flag=project_flag)
    api = c.api()
    out, cursor = [], None
    hidden = []
    while len(out) < limit:
        page = api.get("/api/v1/findings", params={"project": pid, "status": status, "severity": severity, "source": source,
                                                   "limit": min(200, limit - len(out)), "cursor": cursor})
        out += page["findings"]
        hidden = page.get("hidden_by_plan") or []
        cursor = page.get("next_cursor")
        if not cursor:
            break
    lines = []
    for f in out:
        loc = f.get("location") or {}
        lines.append(finding_line({**f, "file": loc.get("file"), "line": loc.get("line"), "location": loc}))
    head = f"{len(out)} {status} finding(s)" + (f" in project {pid}" if pid else " in the organization")
    if cursor:
        head += " (more available: raise --limit)"
    if hidden:
        head += f"; not in your plan: {', '.join(hidden)}"
    c.out({"findings": out, "next_cursor": cursor, "hidden_by_plan": hidden}, "\n".join([head, *lines]))


@click.command()
@click.argument("finding_id")
@click.pass_obj
def finding(c, finding_id):
    """Full detail of one finding (an ID or a unique prefix of at least 6 characters)."""
    f = c.api().get(f"/api/v1/findings/{finding_id}")
    d = f.get("detail") or {}
    loc = f.get("location") or {}
    where = f"{loc.get('file')}:{loc.get('line')}" if loc.get("file") else loc.get("url") or loc.get("package") or ""
    lines = [f"{f['title']}", f"  id:          {f['id']}", f"  severity:    {f['severity']} ({f.get('confidence') or 'n/a'} confidence)",
             f"  status:      {f['status']}", f"  source:      {f['source']}" + (f" ({', '.join(d.get('engines') or [])})" if d.get("engines") else ""),
             f"  location:    {where}"]
    if f.get("project_name"):
        lines.append(f"  project:     {f['project_name']} ({f['project']})")
    if d.get("cwe") or d.get("owasp"):
        lines.append(f"  weakness:    {d.get('cwe', '')} {('OWASP ' + d['owasp']) if d.get('owasp') else ''}".rstrip())
    if d.get("code"):
        lines += ["", "  code:", f"    {d['code']}"]
    steps = []
    for s in d.get("trace") or []:  # the engine can record a step twice (source and first assignment on one line)
        text = f"{s.get('file', '')}:{s.get('line', '')}  {s.get('code') or s.get('label') or ''}"
        if not steps or steps[-1] != text:
            steps.append(text)
    if steps:
        lines += ["", "  data flow:"] + [f"    {i + 1}. {t}" for i, t in enumerate(steps[:30])]
    elif d.get("trace_steps"):
        lines.append(f"\n  data flow: {d['trace_steps']} steps (the step-by-step path is not included in your plan)")
    for key, label in (("description", "description"), ("impact", "impact"), ("remediation", "fix")):
        if d.get(key):
            lines += ["", f"  {label}:", f"    {d[key]}"]
    lines += ["", f"  first seen {_ago(f['first_seen'])}, last seen {_ago(f['last_seen'])}"]
    c.out(f, "\n".join(lines))


def _ago(ts) -> str:
    import time
    if not ts:
        return "never"
    s = int(time.time() - float(ts))
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n:
            return f"{s // n}{unit} ago"
    return "just now"


@click.command()
@click.option("--format", "fmt", type=click.Choice(["table", "json", "sarif"]), default="table", show_default=True)
@click.option("--output", type=click.Path(dir_okay=False, writable=True), help="Write the report to this file.")
@click.option("--analysis", metavar="ID", help="One analysis (default: the project's open code findings).")
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def report(c, fmt, output, analysis, project_flag):
    """Project report as a table, JSON or SARIF 2.1.0 (for code scanning dashboards)."""
    _, _, pid = current(c, project_flag=project_flag)
    if c.json_out:
        fmt = "json"
    if output and fmt == "table":
        raise CliError("--output needs --format json or sarif", USAGE)
    api = c.api()
    params = {"format": "sarif" if fmt == "sarif" else "json", "analysis": analysis}
    if fmt == "sarif":
        text = api.response("GET", f"/api/v1/projects/{pid}/report", params=params).text
    else:
        data = api.get(f"/api/v1/projects/{pid}/report", params=params)
        if fmt == "table":
            s = data.get("summary") or {}
            counts = s.get("counts") or {}
            click.echo(f"{data['project']['name']}: {s.get('total', 0)} finding(s) "
                       + "(" + ", ".join(f"{counts[k]} {k}" for k in ("critical", "high", "medium", "low", "info") if counts.get(k)) + ")")
            for f in data["findings"]:
                click.echo(finding_line(f))
            return
        text = json.dumps(data, indent=2, sort_keys=True, default=str)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"Wrote {output}", err=True)
    else:
        click.echo(text)
