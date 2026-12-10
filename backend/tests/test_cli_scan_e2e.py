"""Phase 4B end to end: a real git repository, the real `cataphract` CLI and the real server, in process.

project init -> scan --changed / --staged -> findings -> finding -> report (SARIF), plus the guarantees around them:
untracked files never leave the machine, consent is enforced, and a hostile repository's git configuration cannot run
commands through the CLI."""
import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cli_e2e import SERVER, approve_when_polled, env, run  # noqa: E402,F401  (fixture re-exported)

from app import store  # noqa: E402
from app.services import analysis_service  # noqa: E402
from cataphract_cli.commands import scan as scan_cmd  # noqa: E402

VULN = '''from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''
SECRET_ENV = "AWS_SECRET=AKIAQWERTYUIOPASDFGH\n"


def run_inline(org, aid):
    """The worker's job, finished before the request returns: a thread with its own loop (dispatch is called on the
    server's event loop, which must not be re-entered)."""
    import threading
    t = threading.Thread(target=lambda: asyncio.run(analysis_service.run(org, aid)))
    t.start()
    t.join()


def git(repo: Path, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@lab.test", "-c", "commit.gpgsign=false", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.fixture()
def repo(env, monkeypatch):
    r = env["tmp"] / "shop"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "remote", "add", "origin", "https://github.com/acme/shop.git")
    (r / "README.md").write_text("shop\n")
    (r / "lib.py").write_text("def ok():\n    return 1\n")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    git(r, "checkout", "-q", "-b", "feature/search")
    (r / "app.py").write_text(VULN)
    git(r, "add", "app.py")
    git(r, "commit", "-q", "-m", "search")
    (r / ".env").write_text(SECRET_ENV)            # untracked: must never be uploaded
    monkeypatch.chdir(r)
    # Analyses run inline here (the worker's job), and the CLI does not really wait between polls.
    monkeypatch.setattr(analysis_service, "dispatch", run_inline)
    monkeypatch.setattr(scan_cmd, "sleep", lambda s: None)
    approve_when_polled(monkeypatch, env["console"], scopes=("read", "scan"))
    assert run("--server", SERVER, "auth", "login", "--no-browser").exit_code == 0
    return r


def uploads(org):
    return [a["detail"] for a in store.audit_list(org) if a["action"] == "snapshot.uploaded"]


def test_init_scan_findings_finding_report(env, repo):
    r = run("project", "init", "--yes")
    assert r.exit_code == 0, r.output
    assert "Created project shop" in r.output
    pf = (repo / ".cataphract.toml").read_text()
    assert f'server = "{SERVER}"' in pf and "project = " in pf and "token" not in pf.lower()
    pid = pf.split('project = "')[1].split('"')[0]
    proj = store.q("SELECT consent, remote_fingerprint FROM repositories WHERE id=?", (pid,), one=True)
    assert json.loads(proj["consent"])["mode"] == "changed" and proj["remote_fingerprint"] == "github.com/acme/shop"

    r = run("scan")                                  # --changed against main is the default
    assert r.exit_code == 1, r.output                # a new high finding fails the default --fail-on high
    assert "app.py" in r.output and "[new]" in r.output and "untracked file(s) not scanned" in r.output
    up = uploads(env["org"])[-1]
    assert up["scope"] == "changed" and up["files"] == 1  # only the changed file left the machine (not lib.py, not .env)

    r = run("--json", "findings")
    assert r.exit_code == 0, r.output
    found = json.loads(r.output)["findings"]
    assert found and all(f["location"]["file"] == "app.py" for f in found)
    fid = found[0]["id"]
    r = run("finding", fid[:10])
    assert r.exit_code == 0 and fid in r.output and "app.py" in r.output

    r = run("report", "--format", "sarif", "--output", str(env["tmp"] / "out.sarif"))
    assert r.exit_code == 0, r.output
    sarif = json.loads((env["tmp"] / "out.sarif").read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]

    r = run("scan", "--fail-on", "none")
    assert r.exit_code == 0 and "[new]" not in r.output   # same findings again: existing, not new

    r = run("scan", "--full")
    assert r.exit_code == 7, r.output                     # consent 'changed' does not cover a full upload
    r = run("project", "status")
    assert r.exit_code == 0 and "Consent:   changed" in r.output


def test_findings_carry_assessments_in_the_cli(env, repo):
    """SI-S3: the exploitability filter and the Assessment block, over the real CLI and server."""
    assert run("project", "init", "--yes").exit_code == 0
    assert run("scan", "--fail-on", "none").exit_code == 0
    likely = json.loads(run("--json", "findings", "--exploitability", "likely").output)["findings"]
    taint = [f for f in likely if f["check_id"] == "SAST-TAINT-SQLI"]
    assert taint and all(f["exploitability"] == "likely" for f in likely)
    assert "likely]" in run("findings").output
    fid = taint[0]["id"]
    r = run("finding", fid)
    assert r.exit_code == 0, r.output
    assert "assessment (version 1" in r.output and "exploitability: likely (exploit-table@v1#" in r.output
    assert "reachability:   reachable_public" in r.output and f"cataphract finding {fid} --evidence" in r.output
    r = run("finding", fid, "--evidence")
    assert r.exit_code == 0 and "[entrypoint]" in r.output and "[sink]" in r.output, r.output
    doc = json.loads(run("--json", "finding", fid, "--evidence").output)
    assert doc["assessment"]["exploitability"]["verdict"] == "likely" and doc["evidence"]["items"]
    assert run("findings", "--exploitability", "nonsense").exit_code == 2


def test_attack_paths_in_the_cli(env, repo):
    """SI-S5: the project's attack graph and one path, over the real CLI and server."""
    assert run("project", "init", "--yes").exit_code == 0
    assert run("scan", "--fail-on", "none").exit_code == 0
    r = run("paths")
    assert r.exit_code == 0, r.output
    assert "attack path(s) in project" in r.output and "attack-graph@v1" in r.output
    g = json.loads(run("--json", "paths").output)
    db = [p for p in g["paths"] if p["asset"] == "database"]
    assert db and db[0]["status"] == "hypothesis"
    one = run("paths", db[0]["id"])
    assert one.exit_code == 0 and "gains       sql read" in one.output and "inferred step(s)" in one.output, one.output


def test_staged_scans_exactly_the_index(env, repo):
    assert run("project", "init", "--yes").exit_code == 0
    (repo / "lib.py").write_text(VULN.replace("/user", "/lib"))
    git(repo, "add", "lib.py")
    (repo / "lib.py").write_text("def ok():\n    return 2\n")  # working tree differs from what would be committed
    r = run("scan", "--staged")
    assert r.exit_code == 1, r.output                          # the staged (vulnerable) version was scanned
    assert "lib.py" in r.output and "app.py" not in r.output   # app.py is committed, not staged
    assert uploads(env["org"])[-1]["files"] == 1


def test_hostile_repository_config_runs_nothing(env, repo, tmp_path):
    assert run("project", "init", "--yes").exit_code == 0
    marker = (tmp_path / "pwned").as_posix()
    hook = f"sh -c 'echo pwned > {marker}'"
    git(repo, "config", "core.fsmonitor", hook)
    git(repo, "config", "filter.evil.clean", hook)
    git(repo, "config", "filter.evil.smudge", hook)
    git(repo, "config", "diff.external", hook)
    git(repo, "config", "core.pager", hook)
    (repo / ".gitattributes").write_text("*.py filter=evil diff=evil\n")
    git(repo, "config", "diff.evil.textconv", hook)
    (repo / "app.py").write_text(VULN + "\n# edited\n")       # an unstaged edit: the path where git would read the file
    hooks = repo / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    for name in ("post-checkout", "pre-commit", "post-index-change", "reference-transaction"):
        (hooks / name).write_text(f"#!/bin/sh\necho pwned > {marker}\n")
    r = run("scan", "--fail-on", "none")
    assert r.exit_code == 0, r.output
    assert not Path(marker).exists(), "a repository-controlled command ran"
    # Control: the same repository does run its commands under plain git, so the assertion above can fail.
    subprocess.run(["git", "diff", "HEAD"], cwd=repo, capture_output=True)
    assert Path(marker).exists(), "the hostile configuration never fires, so this test proves nothing"


def test_project_file_excludes_narrow_the_upload(env, repo):
    assert run("project", "init", "--yes").exit_code == 0
    pf = repo / ".cataphract.toml"
    pf.write_text(pf.read_text().replace("exclude = []", 'exclude = ["app.py"]'))
    r = run("scan")
    assert r.exit_code == 0 and "excluded by the project file" in r.output, r.output


def test_server_scan_needs_a_project_but_local_scan_does_not(env, repo):
    assert run("scan").exit_code == 2
    r = run("scan", "--local", "--fail-on", "none")          # phase C: no project, no upload
    assert r.exit_code == 0 and "Local scan (changed" in r.output and "app.py" in r.output, r.output
    assert not [a for a in store.audit_list(env["org"]) if a["action"] == "snapshot.uploaded"]


def test_local_and_server_scans_report_the_same_fingerprints(env, repo):
    """The same change, scanned on this machine and on the server: every finding the local engines can make has the
    same fingerprint in both (the server adds taint findings on top)."""
    (repo / "keys.py").write_bytes(('import jwt\nTOKEN = "ghp_' + "d" * 36 + '"\n'
                                    'def v(t):\n    return jwt.decode(t, options={"verify_signature": False})\n').encode())
    git(repo, "add", "keys.py")
    git(repo, "commit", "-q", "-m", "keys")
    assert run("project", "init", "--yes").exit_code == 0
    local = json.loads(run("scan", "--local", "--format", "json", "--fail-on", "none").output)["findings"]
    server = json.loads(run("scan", "--format", "json", "--fail-on", "none").output)["result"]["findings"]
    local_engines = {"rules", "secrets", "iac"}
    shared = {f["fingerprint"] for f in server if set(f["engines"]) <= local_engines}
    assert len(shared) >= 2 and shared <= {f["fingerprint"] for f in local}  # the secret and the JWT rule at least
    assert {f["fingerprint"] for f in local} - shared <= {f["fingerprint"] for f in local
                                                          if (f["file"], f["line"]) in {(s["file"], s["line"]) for s in server}}


def test_local_scan_applies_the_orgs_accepted_sanitizers_on_request(env, repo):
    """`scan --local --org-sanitizers` fetches the accepted sanitizer names from the real server and the local engine
    applies them; without the flag nothing is fetched and the flow is reported."""
    import time
    assert run("project", "init", "--yes").exit_code == 0
    store.x("""INSERT INTO model_extensions (id, org_id, language, vclass, function, status, accepted_by, created)
               VALUES (?,?,?,?,?,?,?,?)""", ("mx_e2e", env["org"], "python", "sqli", "clean_input", "accepted", None, time.time()))
    cleaned = VULN.replace('name = request.args.get("name")', 'name = clean_input(request.args.get("name"))')
    assert cleaned != VULN
    (repo / "cleaned.py").write_text(cleaned)
    git(repo, "add", "cleaned.py")
    taint = lambda r: [f for f in json.loads(r.output)["findings"] if f.get("rule") == "taint-sqli" and f["file"] == "cleaned.py"]  # noqa: E731
    assert taint(run("scan", "--staged", "--local", "--fail-on", "none", "--format", "json"))
    r = run("scan", "--staged", "--local", "--org-sanitizers", "--fail-on", "none", "--format", "json")
    assert r.exit_code == 0, r.output
    assert not taint(r) and json.loads(r.output)["model_extensions"][0]["function"] == "clean_input"
