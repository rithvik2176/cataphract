"""`cataphract` command tree and global options."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Optional

import click

from . import __version__
from .api import Api
from .config import DEFAULT_PROFILE, UserConfig, check_project_server, find_project_file, normalize_origin, read_project
from .credentials import Store
from .exitcodes import USAGE, CliError


@dataclass
class Ctx:
    profile: str
    server_flag: Optional[str]
    json_out: bool
    debug: bool
    timeout: float
    config: UserConfig

    def origin(self, required: bool = True) -> Optional[str]:
        raw = self.server_flag or os.environ.get("CATAPHRACT_SERVER") or self.config.profile(self.profile).get("server")
        if not raw:
            if required:
                raise CliError("No server configured. Run `cataphract auth login --server https://cataphract.example.com`.", USAGE)
            return None
        return normalize_origin(raw)

    def api(self, store: Optional[Store] = None, check_project: bool = True) -> Api:
        origin = self.origin()
        if check_project:
            pf = find_project_file()
            if pf:
                check_project_server(read_project(pf).get("server"), origin)
        return Api(origin, self.profile, store=store, env_token=os.environ.get("CATAPHRACT_TOKEN") or None,
                   debug=self.debug, timeout=self.timeout)

    def out(self, data: Any, human: str = ""):
        if self.json_out:
            click.echo(json.dumps(data, indent=2, sort_keys=True, default=str))
        elif human:
            click.echo(human)


class Root(click.Group):
    """Turns CliError into one line on stderr and the documented exit code."""

    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except CliError as e:
            msg = f"Error: {e.message}"
            if e.request_id:
                msg += f" (request {e.request_id})"
            click.echo(msg, err=True)
            sys.exit(e.code)


@click.group(cls=Root, context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="cataphract")
@click.option("--profile", default=lambda: os.environ.get("CATAPHRACT_PROFILE") or DEFAULT_PROFILE, show_default="default",
              help="Named set of server and credentials (env CATAPHRACT_PROFILE).")
@click.option("--server", "server_flag", metavar="URL", help="Cataphract server, overriding the profile (env CATAPHRACT_SERVER).")
@click.option("--json", "json_out", is_flag=True, help="Machine-readable output.")
@click.option("--debug", is_flag=True, help="Show requests, timings and request IDs (never tokens).")
@click.option("--timeout", default=30.0, show_default=True, help="Seconds to wait for each server response.")
@click.pass_context
def cli(ctx, profile, server_flag, json_out, debug, timeout):
    """Cataphract: find, prove, fix and verify security issues from your terminal.

    Exit codes: 0 ok, 1 findings at or above the threshold, 2 usage, 3 not signed in, 4 denied by policy,
    5 server or network error, 6 timed out, 7 consent required, 8 inconclusive.
    """
    ctx.obj = Ctx(profile, server_flag, json_out, debug, timeout, UserConfig())


from .commands import auth, findings, fix, hook, project, scan, verify  # noqa: E402

cli.add_command(auth.auth)
cli.add_command(verify.verify)
cli.add_command(fix.investigate)
cli.add_command(fix.fix)
cli.add_command(hook.hook)
cli.add_command(project.project)
cli.add_command(scan.scan)
cli.add_command(findings.findings)
cli.add_command(findings.finding)
cli.add_command(findings.report)
cli.add_command(findings.paths)
