"""Scope selection and snapshot building against real git repositories (no server)."""
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from cataphract_cli.commands.project import detect, strip_credentials
from cataphract_cli.config import read_project, write_project
from cataphract_cli.exitcodes import CliError
from cataphract_cli.git import scope, snapshot


def git(repo: Path, *args) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@lab.test", "-c", "commit.gpgsign=false", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout


@pytest.fixture()
def repo(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "a.py").write_bytes(b"a = 1\n")
    (r / "b.py").write_bytes(b"b = 1\n")
    (r / "docs").mkdir()
    (r / "docs" / "x.md").write_bytes(b"x\n")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    git(r, "checkout", "-q", "-b", "feat")
    return r


def members(snap):
    with tarfile.open(fileobj=io.BytesIO(snap.data), mode="r:gz") as tf:
        out = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}
    return out


def test_changed_includes_commits_staged_and_unstaged_but_not_untracked(repo):
    (repo / "a.py").write_bytes(b"a = 2\n")             # unstaged edit
    (repo / "c.py").write_bytes(b"c = 1\n")
    git(repo, "add", "c.py")                           # staged new file
    (repo / ".env").write_bytes(b"SECRET=x\n")           # untracked
    sel = scope.select(repo, "changed", "changed", base="main")
    assert sorted(sel.upload) == ["a.py", "c.py"] and sel.report == ["a.py", "c.py"] and sel.untracked == 1
    snap = snapshot.build(sel)
    files = members(snap)
    assert set(files) == {"a.py", "c.py", snapshot.MANIFEST_NAME} and files["a.py"] == b"a = 2\n"
    man = json.loads(files[snapshot.MANIFEST_NAME])
    assert {e["path"]: e["sha256"] for e in man["files"]}["a.py"] == hashlib.sha256(b"a = 2\n").hexdigest()
    assert snap.sha256 == hashlib.sha256(snap.data).hexdigest()


def test_full_consent_uploads_everything_but_reports_only_changes(repo):
    (repo / "b.py").write_bytes(b"b = 2\n")
    sel = scope.select(repo, "changed", "full", base="main")
    assert sorted(sel.upload) == ["a.py", "b.py", "docs/x.md"] and sel.report == ["b.py"]


def test_staged_reads_the_index_not_the_working_tree(repo):
    (repo / "b.py").write_bytes(b"staged\n")
    git(repo, "add", "b.py")
    (repo / "b.py").write_bytes(b"working tree\n")
    sel = scope.select(repo, "staged", "changed")
    assert sel.upload == ["b.py"]
    assert members(snapshot.build(sel))["b.py"] == b"staged\n"


def test_symlinks_binaries_large_files_and_excludes_are_skipped(repo, monkeypatch):
    (repo / "bin.dat").write_bytes(b"\0\1\2" * 10)
    (repo / "big.py").write_bytes(b"x" * (scope.MAX_FILE + 10))
    (repo / "skip.py").write_bytes(b"s = 1\n")
    git(repo, "add", ".")
    try:
        (repo / "link").symlink_to("/etc/passwd")
        git(repo, "add", "link")
        has_link = True
    except (OSError, subprocess.CalledProcessError):  # Windows without symlink privilege
        has_link = False
    sel = scope.select(repo, "staged", "changed", exclude=["skip.py"])
    snap = snapshot.build(sel)
    assert set(snap.files) == set()  # nothing scannable left
    assert sel.skipped["excluded by the project file"] == ["skip.py"] and sel.skipped["binary"] == ["bin.dat"]
    assert any(k.startswith("larger than") for k in sel.skipped)
    if has_link:
        assert sel.skipped["symlink"] == ["link"]


def test_unknown_base_and_snapshot_is_deterministic(repo):
    with pytest.raises(CliError):
        scope.select(repo, "changed", "changed", base="nope")
    (repo / "a.py").write_bytes(b"a = 3\n")
    one = snapshot.build(scope.select(repo, "changed", "changed", base="main"))
    two = snapshot.build(scope.select(repo, "changed", "changed", base="main"))
    assert one.sha256 == two.sha256  # fixed metadata (gzip mtime 0, tar mtime 0, sorted entries)
    assert one.data[4:8] == b"\0\0\0\0"  # gzip header MTIME field


def test_blob_ids_match_git(repo):
    out = git(repo, "hash-object", "a.py").strip()
    assert scope.blob_id((repo / "a.py").read_bytes()) == out


def test_project_detection_and_file(repo):
    git(repo, "remote", "add", "origin", "https://user:secret@github.com/acme/shop.git")
    info = detect(repo)
    assert info["remote"] == "https://github.com/acme/shop.git" and info["default_branch"] == "main"
    assert strip_credentials("git@github.com:acme/shop.git") == "git@github.com:acme/shop.git"
    p = write_project(repo, "https://c.example.com", "repo_0123", ["vendor/**", 'we"ird'])
    assert read_project(p) == {"server": "https://c.example.com", "project": "repo_0123", "exclude": ["vendor/**", 'we"ird']}
