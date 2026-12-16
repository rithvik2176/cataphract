"""scan --local and the pre-commit hook, against real git repositories (no server, no network)."""
import builtins
import json
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from cataphract_cli.main import cli

pytest.importorskip("cataphract_engine")

SECRET = 'TOKEN = "ghp_' + "a" * 36 + '"\n'


def git(repo: Path, *args) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@lab.test", "-c", "commit.gpgsign=false", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "a.py").write_bytes(b"a = 1\n")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    monkeypatch.chdir(r)
    monkeypatch.setenv("CATAPHRACT_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("CATAPHRACT_TOKEN", raising=False)
    return r


def run(*args):
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def test_staged_local_scan_needs_no_server_and_scans_the_index(repo):
    (repo / "b.py").write_bytes(SECRET.encode())
    git(repo, "add", "b.py")
    (repo / "b.py").write_bytes(b"clean = 1\n")            # the working tree no longer has it; the commit would
    r = run("scan", "--staged", "--local")
    assert r.exit_code == 1, r.output
    assert "b.py:1" in r.output and "GitHub token" in r.output and "a" * 36 not in r.output
    r = run("scan", "--staged", "--local", "--fail-on", "none", "--format", "json")
    data = json.loads(r.output)
    assert r.exit_code == 0 and data["local"] and data["findings"][0]["fingerprint"]


def test_sarif_output_and_clean_scan(repo, tmp_path):
    (repo / "b.py").write_bytes(SECRET.encode())
    git(repo, "add", "b.py")
    out = tmp_path / "local.sarif"
    r = run("scan", "--staged", "--local", "--format", "sarif", "--output", str(out))
    assert r.exit_code == 1
    assert json.loads(out.read_text())["runs"][0]["results"]
    git(repo, "commit", "-q", "--no-verify", "-m", "x")
    assert run("scan", "--staged", "--local").exit_code == 0  # nothing staged: nothing found


def test_missing_engine_is_a_usage_error_with_install_hint(repo, monkeypatch):
    real = builtins.__import__

    def no_engine(name, *a, **k):
        if name.startswith("cataphract_engine"):
            raise ImportError(name)
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_engine)
    r = CliRunner().invoke(cli, ["scan", "--staged", "--local"])
    assert r.exit_code == 2 and "cataphract[local]" in r.output


def test_hook_install_blocks_a_commit_and_uninstalls(repo):
    r = run("hook", "install")
    assert r.exit_code == 0, r.output
    hook = repo / ".git" / "hooks" / "pre-commit"
    text = hook.read_text()
    assert "scan --staged --local" in text and Path(sys.executable).as_posix() in text
    (repo / "b.py").write_bytes(SECRET.encode())
    git(repo, "add", "b.py")
    blocked = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@lab.test", "commit", "-q", "-m", "leak"],
                             cwd=repo, capture_output=True, text=True)
    assert blocked.returncode != 0 and "GitHub token" in blocked.stdout + blocked.stderr
    assert run("hook", "uninstall").exit_code == 0 and not hook.exists()


def test_hook_never_overwrites_someone_elses_hook(repo):
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    assert run("hook", "install").exit_code == 2 and hook.read_text() == "#!/bin/sh\necho mine\n"
    assert run("hook", "uninstall").exit_code == 2 and hook.exists()
    assert run("hook", "install", "--force").exit_code == 0 and "cataphract" in hook.read_text()


def test_hook_defers_to_a_hooks_manager(repo):
    git(repo, "config", "core.hooksPath", ".husky")
    r = run("hook", "install")
    assert r.exit_code == 2 and ".husky" in r.output and not (repo / ".git" / "hooks" / "pre-commit").exists()


CLEANED = b'''from flask import Flask, request
import sqlite3
from helpers import clean_input

app = Flask(__name__)


@app.route("/user")
def user():
    name = clean_input(request.args.get("name"))
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''


def test_org_sanitizers_are_opt_in_and_applied_like_the_server(repo, monkeypatch):
    """Without the flag nothing is fetched and the flow is reported; with it, the org's accepted sanitizer names (the
    only thing requested) clean the flow, and the result says which were applied."""
    from cataphract_cli.commands import scan as scan_cmd
    (repo / "app.py").write_bytes(CLEANED)
    git(repo, "add", "app.py")
    calls = []

    def fake_model(c):
        calls.append(1)
        return {"python": {"sqli": ["clean_input"]}}
    monkeypatch.setattr(scan_cmd, "org_model", fake_model)
    taint = lambda data: [f for f in data["findings"] if f.get("rule") == "taint-sqli"]  # noqa: E731
    plain = json.loads(run("scan", "--staged", "--local", "--fail-on", "none", "--format", "json").output)
    assert taint(plain) and not calls and not plain.get("model_extensions")
    applied = json.loads(run("scan", "--staged", "--local", "--org-sanitizers", "--fail-on", "none", "--format", "json").output)
    assert not taint(applied) and calls == [1]
    assert applied["model_extensions"] == [{"language": "python", "class": "sqli", "function": "clean_input"}]
    r = run("scan", "--staged", "--org-sanitizers")
    assert r.exit_code == 2 and "--local" in r.output


EXPRESS = b'''const express = require("express");
const { exec } = require("child_process");
const app = express();
app.post("/ping", (req, res) => { exec("ping -c1 " + req.body.host); res.send("ok"); });
'''


def test_javascript_data_flow_is_traced_or_said_to_be_missing(repo, monkeypatch):
    """D10: a local scan said `taint: True` while it never traced JavaScript."""
    from cataphract_engine import jsindex
    (repo / "server.js").write_bytes(EXPRESS)
    git(repo, "add", "server.js")
    if jsindex.available():                                   # cataphract[local] installs the parser
        data = json.loads(run("scan", "--staged", "--local", "--fail-on", "none", "--format", "json").output)
        assert data["engines"]["javascript_taint"] and not data["not_checked"]
        assert any(f.get("file") == "server.js" and "cmdi" in json.dumps(f).lower() for f in data["findings"]), data["findings"]
    monkeypatch.setattr(jsindex, "available", lambda: False)
    r = run("scan", "--staged", "--local", "--fail-on", "none")   # Click 8.2+ keeps stderr apart and also in .output
    assert "not checked: JavaScript/TypeScript data flow" in r.output
    data = json.loads(run("scan", "--staged", "--local", "--fail-on", "none", "--format", "json").output)
    assert data["engines"]["javascript_taint"] is False and data["not_checked"]


def test_python_only_projects_are_not_told_javascript_was_skipped(repo, monkeypatch):
    from cataphract_engine import jsindex
    monkeypatch.setattr(jsindex, "available", lambda: False)
    (repo / "b.py").write_bytes(b"x = 1\n")
    git(repo, "add", "b.py")
    data = json.loads(run("scan", "--staged", "--local", "--fail-on", "none", "--format", "json").output)
    assert data["not_checked"] == []
