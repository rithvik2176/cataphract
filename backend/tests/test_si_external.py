"""External corpora (benchmarks/external): the manifest's rules, fetching at an exact pin, and the report. Fetching is
exercised against a local repository, so the tests need git but no network."""
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXT = ROOT / "benchmarks" / "external"
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def _load(name):
    sys.path.insert(0, str(ROOT / "benchmarks"))
    sys.path.insert(0, str(EXT))
    spec = importlib.util.spec_from_file_location(f"si_external_{name}", EXT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fetch = _load("fetch")


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def upstream(tmp_path):
    repo = tmp_path / "upstream"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "app.py").write_text(
        "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\ndb = sqlite3.connect('x')\n\n"
        "@app.route('/q')\ndef q():\n    return str(db.execute(f\"SELECT {request.args['x']}\").fetchall())\n\n"
        "def dead(t):\n    return db.execute('SELECT %s' % t)\n")
    hooks = repo / ".githooks"
    hooks.mkdir()
    (hooks / "post-checkout").write_text("#!/bin/sh\ntouch HOOK_RAN\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "one")
    first = git(repo, "rev-parse", "HEAD")
    (repo / "later.py").write_text("x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "two")
    return repo, first, git(repo, "rev-parse", "HEAD")


def corpus(commit, name="lab"):
    return {"name": name, "url": "unused", "commit": commit, "license": "MIT", "include": True}


def test_manifest_rules():
    corpora = fetch.load_manifest()
    assert {c["name"] for c in corpora if c["include"]} == {"pygoat", "dvpwa"}
    for c in corpora:
        assert fetch.SHA.match(c["commit"]) and c["url"].startswith("https://")
        assert c["license"] or not c["include"]


@pytest.mark.parametrize("bad,msg", [
    ({"commit": "main"}, "40-character"), ({"license": None}, "license"), ({"name": "../x"}, "slug"),
])
def test_manifest_rejects(tmp_path, bad, msg):
    m = tmp_path / "m.json"
    m.write_text(json.dumps({"corpora": [{**corpus("a" * 40), **bad}]}))
    with pytest.raises(ValueError, match=msg):
        fetch.load_manifest(m)


def test_fetch_checks_out_exactly_the_pin_and_runs_nothing(tmp_path, upstream):
    repo, first, latest = upstream
    git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    cache = tmp_path / "cache"
    dest = fetch.fetch(corpus(first), cache, url=str(repo))
    assert dest == cache / f"lab-{first[:12]}" and fetch.head(dest) == first
    assert (dest / "app.py").exists() and not (dest / "later.py").exists()      # the pin, not the branch tip
    assert not (dest / "HOOK_RAN").exists()
    mtime = (dest / "app.py").stat().st_mtime_ns
    assert fetch.fetch(corpus(first), cache, url=str(repo)) == dest and (dest / "app.py").stat().st_mtime_ns == mtime  # reused


def test_fetch_of_a_commit_that_does_not_exist_fails_and_leaves_nothing(tmp_path, upstream):
    repo, _, _ = upstream
    cache = tmp_path / "cache"
    with pytest.raises(fetch.FetchError):
        fetch.fetch(corpus("0" * 40), cache, url=str(repo))
    assert not any(cache.iterdir())


def test_report_runs_the_engines_over_a_fetched_tree(tmp_path, upstream, monkeypatch):
    repo, _, latest = upstream
    run = _load("run")
    cache = tmp_path / "cache"
    fetch.fetch(corpus(latest), cache, url=str(repo))
    monkeypatch.setattr(run.fetcher, "load_manifest", lambda: [corpus(latest), {**corpus("b" * 40, "other"), "include": False,
                                                                               "excluded_because": "no license"}])
    out = tmp_path / "r.json"
    assert run.main(["--cache", str(cache), "--out", str(out)]) == 0
    rep = json.loads(out.read_text())["corpora"]
    assert rep["other"] == {"skipped": "no license"}
    lab = rep["lab"]
    assert lab["findings"] >= 1 and lab["program"]["entry_points"]["public"] == 1
    assert lab["reach_verdicts"].get("reachable_public", 0) >= 1
    assert all(d["verdict"] in ("unreachable", "test_only") and d["evidence"] for d in lab["demoted_for_review"])
