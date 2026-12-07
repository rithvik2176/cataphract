"""cataphract hook install | uninstall: a git pre-commit hook that runs `cataphract scan --staged --local`."""
from __future__ import annotations

import stat
import sys
from pathlib import Path

import click

from ..exitcodes import USAGE, CliError
from ..git import safe_git

MARKER = "# installed by `cataphract hook install`"


def _script(fail_on: str) -> str:
    py = Path(sys.executable).as_posix()
    return (f"#!/bin/sh\n{MARKER}: blocks commits with findings at or above {fail_on}, checked on this machine only.\n"
            f"# Skip once with `git commit --no-verify`; remove with `cataphract hook uninstall`.\n"
            f'exec "{py}" -m cataphract_cli scan --staged --local --fail-on {fail_on}\n')


def _hook_path() -> Path:
    """<common git dir>/hooks/pre-commit. (`rev-parse --git-path hooks` would answer with the empty hooks directory
    safe_git configures for its own calls.) A repository that sets core.hooksPath (husky, lefthook) runs hooks from
    there instead, so the user adds the line to that tool's configuration."""
    root = safe_git.toplevel()
    custom = ""
    for where in ("--local", "--global"):  # the config files themselves: safe_git's own -c override must not count
        custom = custom or safe_git.run(["config", where, "--get", "core.hooksPath"], root, check=False).decode("utf-8", "replace").strip()
    if custom:
        raise CliError(f"This repository runs hooks from core.hooksPath ({custom}), for example through husky or lefthook. "
                       "Add this command to that tool's pre-commit hook instead:\n"
                       f"  {Path(sys.executable).as_posix()} -m cataphract_cli scan --staged --local", USAGE)
    common = Path(safe_git.text(["rev-parse", "--git-common-dir"], root))  # relative answers are relative to `root`
    return (common if common.is_absolute() else root / common) / "hooks" / "pre-commit"


@click.group()
def hook():
    """Pre-commit hook: scan staged changes locally before every commit."""


@hook.command()
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default="high", show_default=True)
@click.option("--force", is_flag=True, help="Replace an existing pre-commit hook that Cataphract did not install.")
@click.pass_obj
def install(c, fail_on, force):
    """Install the hook in this repository (needs the local engine: `cataphract[local]`)."""
    from ..local import engine
    engine()  # fail now, not on the first commit
    path = _hook_path()
    if path.exists() and MARKER not in path.read_text(encoding="utf-8", errors="replace") and not force:
        raise CliError(f"{path} already exists and was not installed by Cataphract. Add this line to it, or re-run with "
                       f"--force to replace it:\n  {Path(sys.executable).as_posix()} -m cataphract_cli scan --staged --local", USAGE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_script(fail_on), encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    c.out({"installed": str(path), "fail_on": fail_on}, f"Pre-commit hook installed at {path} (fails on {fail_on}).")


@hook.command()
@click.pass_obj
def uninstall(c):
    """Remove the hook, if Cataphract installed it."""
    path = _hook_path()
    if not path.exists():
        c.out({"removed": False}, "No pre-commit hook installed.")
        return
    if MARKER not in path.read_text(encoding="utf-8", errors="replace"):
        raise CliError(f"{path} was not installed by Cataphract; leaving it alone.", USAGE)
    path.unlink()
    c.out({"removed": str(path)}, f"Removed {path}.")
