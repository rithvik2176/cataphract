"""The strict patch applier (git/patch.py): what it refuses, and that it never runs repository-controlled commands."""
import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from cataphract_cli.exitcodes import CliError
from cataphract_cli.git import patch


def git(repo: Path, *args) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@lab.test", "-c", "commit.gpgsign=false", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout


def server_diff(repo: Path, edits: dict) -> str:
    """The diff git itself makes for `edits` (what the server sends), then the edits are undone."""
    originals = {p: (repo / p).read_bytes() if (repo / p).exists() else None for p in edits}
    for p, data in edits.items():
        if data is None:
            (repo / p).unlink()
        else:
            (repo / p).parent.mkdir(parents=True, exist_ok=True)
            (repo / p).write_bytes(data)
    git(repo, "add", "-A", "--intent-to-add", ".")
    d = subprocess.run(["git", "diff", "HEAD"], cwd=repo, capture_output=True).stdout.decode()
    git(repo, "reset", "-q")
    for p, data in originals.items():
        if data is None:
            (repo / p).unlink()
        else:
            (repo / p).write_bytes(data)
    return d


@pytest.fixture()
def repo(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "core.autocrlf", "false")
    (r / "a.py").write_bytes(b"one\ntwo\nthree\n")
    (r / "crlf.py").write_bytes(b"x = 1\r\ny = 2\r\n")
    (r / "noeol.py").write_bytes(b"last line")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    return r


def grant(repo, diff):
    return {"grant_id": "grant_1", "diff": diff, "sha256": hashlib.sha256(diff.encode()).hexdigest(), "base_commit": patch.head(repo)}


def test_applies_exactly_what_git_would_and_reverts(repo):
    edits = {"a.py": b"one\nTWO\nthree\nfour\n", "crlf.py": b"x = 1\r\ny = 3\r\n", "noeol.py": b"last line\n", "new/b.py": b"new\n"}
    d = server_diff(repo, edits)
    meta = patch.apply(repo, "job_1", grant(repo, d), "fnd_1")
    for p, data in edits.items():
        assert (repo / p).read_bytes() == data, p
    assert sorted(meta["files"]) == sorted(edits)
    assert (repo / ".git" / "cataphract" / "applied" / "job_1" / "a.py").read_bytes() == b"one\ntwo\nthree\n"  # backup
    patch.revert(repo, patch.find_applied(repo, "fnd_1"))
    assert (repo / "a.py").read_bytes() == b"one\ntwo\nthree\n" and (repo / "crlf.py").read_bytes() == b"x = 1\r\ny = 2\r\n"
    assert (repo / "noeol.py").read_bytes() == b"last line" and not (repo / "new" / "b.py").exists()
    assert patch.find_applied(repo, "fnd_1") is None


def test_a_mismatch_anywhere_changes_nothing(repo):
    d = server_diff(repo, {"a.py": b"one\nTWO\nthree\n", "crlf.py": b"x = 9\r\ny = 2\r\n"})
    (repo / "crlf.py").write_bytes(b"x = 1\r\ny = 2\r\nz = 3\r\n")  # still matches (context only)
    (repo / "crlf.py").write_bytes(b"something else\r\n")
    with pytest.raises(CliError, match="does not match"):
        patch.apply(repo, "job_2", grant(repo, d), "fnd_2")
    assert (repo / "a.py").read_bytes() == b"one\ntwo\nthree\n"  # the first file was not written either


@pytest.mark.parametrize("bad", [
    "--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-a\n+b\n",
    "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n",
    "--- a/x/./y.py\n+++ b/x/./y.py\n@@ -1 +1 @@\n-a\n+b\n",
    "diff --git a/a.py b/a.py\nold mode 100644\nnew mode 100755\n",
    "diff --git a/a.py b/b.py\nsimilarity index 100%\nrename from a.py\nrename to b.py\n",
    "diff --git a/x.bin b/x.bin\nGIT binary patch\nliteral 1\n",
    "--- a/a.py\n+++ b/a.py\n@@ -1,2 +1,2 @@\n-a\n+b\n",  # hunk shorter than its header says
])
def test_unsafe_or_unusual_patches_are_refused(repo, bad):
    with pytest.raises(CliError):
        patch.apply(repo, "job_3", grant(repo, bad), "fnd_3")
    assert (repo / "a.py").read_bytes() == b"one\ntwo\nthree\n"


def test_symlinks_are_never_written_through(repo, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"one\n")
    try:
        os.symlink(outside, repo / "link.py")
    except OSError:
        pytest.skip("no symlink privilege")
    d = "--- a/link.py\n+++ b/link.py\n@@ -1 +1 @@\n-one\n+pwned\n"
    with pytest.raises(CliError, match="symbolic link"):
        patch.apply(repo, "job_4", grant(repo, d), "fnd_4")
    assert outside.read_bytes() == b"one\n"


def test_grant_and_commit_must_match(repo):
    d = server_diff(repo, {"a.py": b"one\nTWO\nthree\n"})
    g = grant(repo, d)
    with pytest.raises(CliError, match="does not match the server's grant"):
        patch.apply(repo, "job_5", {**g, "sha256": "0" * 64}, "f")
    with pytest.raises(CliError, match="was made for commit"):
        patch.apply(repo, "job_5", {**g, "base_commit": "deadbeef"}, "f")


def test_repository_filters_never_run(repo, tmp_path):
    """git would run this filter when it reads or writes a.py (clean/smudge); the applier never asks git to."""
    marker = (tmp_path / "pwned").as_posix()
    git(repo, "config", "filter.evil.clean", f"sh -c 'echo x > {marker}; cat'")
    git(repo, "config", "filter.evil.smudge", f"sh -c 'echo x > {marker}; cat'")
    (repo / ".gitattributes").write_text("*.py filter=evil\n")
    git(repo, "add", ".gitattributes")
    git(repo, "commit", "-q", "-m", "attributes")
    d = server_diff(repo, {"a.py": b"one\nTWO\nthree\n"})
    if Path(marker).exists():
        Path(marker).unlink()  # building the test diff with plain git ran it; that is the control
    else:
        pytest.skip("this git did not run the filter for the control; the check below would prove nothing")
    patch.apply(repo, "job_6", grant(repo, d), "f")
    patch.revert(repo, patch.find_applied(repo, "f"))
    assert not Path(marker).exists()
