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
@click.option("--exploitability", metavar="LIST", help="Only these exploitability verdicts, comma-separated "
              "(proven, likely, possible, theoretical, unknown).")
@click.option("--sort", type=click.Choice(["severity", "priority"]), default="severity", show_default=True,
              help="priority: the risk score (exploitability, exposure, confidence, threat intelligence) first.")
@click.pass_obj
def findings(c, project_flag, all_projects, status, severity, source, limit, exploitability, sort):
    """List findings from the organization's finding index."""
    pid = None
    if not all_projects:
        _, _, pid = current(c, required=False, project_flag=project_flag)
    api = c.api()
    out, cursor = [], None
    hidden = []
    while len(out) < limit:
        page = api.get("/api/v1/findings", params={"project": pid, "status": status, "severity": severity, "source": source,
                                                   "limit": min(200, limit - len(out)), "cursor": cursor,
                                                   "exploitability": exploitability, "sort": sort})
        out += page["findings"]
        hidden = page.get("hidden_by_plan") or []
        cursor = page.get("next_cursor")
        if not cursor:
            break
    lines = []
    for f in out:
        loc = f.get("location") or {}
        line = finding_line({**f, "file": loc.get("file"), "line": loc.get("line"), "location": loc})
        tags = [t for t in (f.get("tier"), f.get("exploitability")) if t]
        lines.append(line + (f"  [{', '.join(tags)}]" if tags else ""))
    head = f"{len(out)} {status} finding(s)" + (f" in project {pid}" if pid else " in the organization")
    if cursor:
        head += " (more available: raise --limit)"
    if hidden:
        head += f"; not in your plan: {', '.join(hidden)}"
    c.out({"findings": out, "next_cursor": cursor, "hidden_by_plan": hidden}, "\n".join([head, *lines]))


@click.command()
@click.argument("finding_id")
@click.option("--evidence", "with_evidence", is_flag=True, help="Also list the evidence the assessment rests on.")
@click.pass_obj
def finding(c, finding_id, with_evidence):
    """Full detail of one finding (an ID or a unique prefix of at least 6 characters)."""
    api = c.api()
    f = api.get(f"/api/v1/findings/{finding_id}")
    ev = api.get(f"/api/v1/findings/{f['id']}/evidence") if with_evidence and f.get("assessment") else None
    if ev is not None:
        f["evidence"] = ev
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
    lines += assessment_lines(f.get("assessment"), ev, f["id"])
    lines += ["", f"  first seen {_ago(f['first_seen'])}, last seen {_ago(f['last_seen'])}"]
    c.out(f, "\n".join(lines))


def assessment_lines(a, ev, fid: str):
    """The Assessment block (SI-S3): verdicts, confidence, the cited explanation and, with --evidence, the evidence."""
    if not a:
        return []
    ex, reach, conf = a.get("exploitability") or {}, a.get("reachability") or {}, a.get("confidence") or {}
    out = ["", f"  assessment (version {a.get('version')}, {_ago(a.get('computed_at'))}):",
           f"    exploitability: {ex.get('verdict')} ({ex.get('rule')})" + (f": {ex['why']}" if ex.get("why") else ""),
           f"    reachability:   {reach.get('verdict')}"
           + (" behind " + ", ".join(g.get("name") or g.get("kind") or "" for g in reach["guards"]) if reach.get("guards") else ""),
           f"    confidence:     detection {conf.get('detection')} ({conf.get('detection_band')}), "
           f"assessment {conf.get('assessment')} ({conf.get('assessment_band')})"]
    pr = a.get("priority") or {}
    if pr.get("tier"):
        out.append(f"    priority:       {pr['tier']} (score {pr.get('score')})")
    text = (a.get("explanation") or {}).get("text")
    if text:
        out.append(f"    why:            {text}")
    if ev is None:
        n = a.get("missing") or 0
        out.append(f"    evidence:       cataphract finding {fid} --evidence" + (f" ({n} missing item(s))" if n else ""))
        return out
    out.append("    evidence:")
    for i, e in enumerate(ev.get("items") or [], 1):
        loc = e.get("locator") or {}
        where = f"{loc.get('file')}:{loc.get('start')}" if loc.get("file") else loc.get("url") or loc.get("ref") or ""
        out.append(f"      {i}. [{e['kind']}] {where}  {e['claim']}" + ("" if e.get("verified") else "  (not re-verified)"))
    if ev.get("steps_hidden_by_plan"):
        out.append(f"      ({ev['steps_hidden_by_plan']} data-flow steps are not included in your plan)")
    for m in ev.get("assumptions") or []:
        out.append(f"    assumption:     {m['statement']}")
    for m in ev.get("missing") or []:
        out.append(f"    missing:        {m['what']}: {m['why_it_matters']}")
    return out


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


def path_lines(p: dict) -> list:
    out = [f"{p['id']}  {p['severity']:<8} {p['status']:<10} {p['title']}"]
    for s in p.get("steps") or []:
        if s["kind"] == "entry":
            out.append(f"    entry       {s['label']}")
        elif s["kind"] == "weakness":
            out.append(f"    weakness    {s['label']}  ({s.get('finding')})")
        elif s["kind"] == "capability":
            out.append(f"    gains       {s['label'].replace('_', ' ')}")
        else:
            out.append(f"    reaches     {s['label'].replace('_', ' ')}")
    inferred = [e for e in p.get("edges") or [] if not e.get("proven")]
    if inferred:
        out.append(f"    {len(inferred)} inferred step(s): " + "; ".join(e.get("reason") or e["kind"] for e in inferred[:3])
                   + (" …" if len(inferred) > 3 else ""))
    return out


@click.command()
@click.argument("path_id", required=False)
@click.option("--project", "project_flag", metavar="ID", help="Project ID (default: from the project file).")
@click.pass_obj
def paths(c, path_id, project_flag):
    """Attack paths: how this project's weaknesses combine, from an entry point to a database, secret, admin function
    or host. A path is `proven` only when every step was proven at runtime; otherwise it is a hypothesis."""
    api = c.api()
    if path_id:
        p = api.get(f"/api/v1/attack-paths/{path_id}")
        c.out(p, "\n".join(path_lines(p)))
        return
    _, _, pid = current(c, required=True, project_flag=project_flag)
    g = api.get(f"/api/v1/projects/{pid}/attack-graph")
    lines = [f"{len(g['paths'])} attack path(s) in project {pid} ({g['model_version']}, "
             f"{g['stats'].get('nodes', 0)} nodes, {g['stats'].get('edges', 0)} edges)"]
    for p in g["paths"]:
        lines += [""] + path_lines(p)
    if g.get("groups"):
        lines += ["", f"{len(g['groups'])} shared root cause(s):"]
        lines += [f"    {r['file']}:{r['line']}  {', '.join(r['findings'])}" for r in g["groups"]]
    c.out(g, "\n".join(lines))
