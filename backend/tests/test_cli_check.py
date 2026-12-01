"""cataphract-check CLI (integrations/cli) and the GIT-range fix in dependency scanning."""
import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.intel import sca  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("cataphract_check", ROOT / "integrations" / "cli" / "cataphract_check.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

ADV = {"affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                     "ranges": [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}]},
                                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]}]}


def test_git_ranges_are_never_offered_as_upgrade_targets():
    dep = {"ecosystem": "PyPI", "name": "requests", "version": "2.19.0"}
    assert sca._fixed_versions(ADV, dep) == ["2.31.0"]
    assert cli.fixed_in(ADV, dep) == ["2.31.0"]


def test_secret_patterns_mask_and_allow_marker():
    text = 'key = "AKIA' + 'IOSFODNN7EXAMPLE"\npassword = "hunter2hunter2hunter2"  # cataphract:allow\nghp_' + "a" * 36 + "\n"
    hits = cli.find_secrets(text)
    assert [(n, name) for n, name, _ in hits] == [(1, "AWS access key ID"), (3, "GitHub token")]
    assert all("IOSFODNN7EXAMPLE" not in sample for _, _, sample in hits)


def test_lockfile_parsers():
    assert cli.parse_lockfile("requirements.txt", "Requests[socks]==2.19.0\nflask>=2\n# c\nPyYAML==5.3\n") == [
        {"ecosystem": "PyPI", "name": "requests", "version": "2.19.0"}, {"ecosystem": "PyPI", "name": "pyyaml", "version": "5.3"}]
    lock = '{"packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.15"}, "node_modules/@a/b": {"version": "1.0.0"}}}'
    assert {(d["name"], d["version"]) for d in cli.parse_lockfile("package-lock.json", lock)} == {("lodash", "4.17.15"), ("@a/b", "1.0.0")}
    poetry = '[[package]]\nname = "Django"\nversion = "3.2.0"\n\n[[package]]\nname = "idna"\nversion = "3.4"\n'
    assert [(d["name"], d["version"]) for d in cli.parse_lockfile("poetry.lock", poetry)] == [("django", "3.2.0"), ("idna", "3.4")]
