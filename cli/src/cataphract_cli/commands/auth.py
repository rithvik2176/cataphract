"""cataphract auth login | status | logout"""
from __future__ import annotations

import os
import platform
import time
import webbrowser
from typing import Dict

import click

from .. import API_VERSION, __version__
from ..api import record_from_tokens
from ..credentials import Store
from ..exitcodes import AUTH, DENIED, SERVER, TIMEOUT, CliError

sleep = time.sleep  # replaced in tests


def _version_tuple(v: str):
    out = []
    for part in (v or "0").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits or 0))
    return tuple(out)


def check_compat(meta: Dict):
    if meta.get("api_version") != API_VERSION:
        raise CliError(f"This server speaks CLI API v{meta.get('api_version')}, this CLI speaks v{API_VERSION}. "
                       "Install the CLI version that matches your server.", SERVER)
    if _version_tuple(__version__) < _version_tuple(meta.get("min_cli_version", "0")):
        raise CliError(f"This server needs cataphract {meta['min_cli_version']} or newer (you have {__version__}). "
                       "Upgrade with `pipx upgrade cataphract`.", SERVER)


@click.group()
def auth():
    """Sign in, check and sign out."""


@auth.command()
@click.option("--no-browser", is_flag=True, help="Print the link instead of opening a browser (SSH, headless machines).")
@click.option("--insecure-file-store", is_flag=True,
              help="When no OS credential store exists, keep the token in a file only you can read.")
@click.pass_obj
def login(c, no_browser, insecure_file_store):
    """Sign in through your browser (works with SSO and MFA)."""
    if os.environ.get("CATAPHRACT_TOKEN"):
        raise CliError("CATAPHRACT_TOKEN is set, so the CLI uses it instead of a login. Unset it to sign in interactively.", AUTH)
    store = Store(file_fallback=insecure_file_store)
    if not store.use_keyring and not store.file_fallback:
        raise CliError("No OS credential store is available here. Use CATAPHRACT_TOKEN for automation, or pass "
                       "--insecure-file-store to keep the token in a file only you can read.", AUTH)
    api = c.api(store=store, check_project=False)  # an explicit login is the user choosing this server
    try:
        check_compat(api.public("GET", "/api/v1/meta").json())
        start = api.public("POST", "/api/v1/auth/device", {
            "client": "cataphract-cli", "version": __version__,
            "hostname": platform.node()[:120], "os": f"{platform.system()} {platform.release()}"[:60]}).json()
        # The link must be on the server we are signing in to; never open a URL a server chose for another host.
        link = start.get("verification_uri_complete") or ""
        if not link.startswith(api.origin + "/"):
            link = f"{api.origin}/#/device?code={start['user_code']}"
        click.echo(f"\nTo sign in, open {link}\nand confirm this code: {click.style(start['user_code'], bold=True)}\n", err=True)
        if not no_browser:
            try:
                webbrowser.open(link)
            except Exception:
                pass
        click.echo("Waiting for approval in the browser... (Ctrl+C to cancel)", err=True)
        interval = max(1, int(start.get("interval") or 5))
        deadline = time.time() + int(start.get("expires_in") or 600)
        while True:
            if time.time() > deadline:
                raise CliError("The code expired before it was approved. Run `cataphract auth login` again.", TIMEOUT)
            sleep(interval)
            r = api._send("POST", "/api/v1/auth/token", {"grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                                                         "device_code": start["device_code"]}, None)
            if r.status_code == 200:
                tok = r.json()
                break
            err = (r.json() if r.headers.get("content-type", "").startswith("application/json") else {}).get("error")
            if err == "authorization_pending":
                continue
            if err == "slow_down":
                interval += 5
                continue
            if err == "access_denied":
                raise CliError("The sign-in was denied in the browser.", DENIED)
            if err == "expired_token":
                raise CliError("The code expired before it was approved. Run `cataphract auth login` again.", TIMEOUT)
            api._raise(r)
        store.save(api.origin, c.profile, record_from_tokens(tok))
        c.config.set_profile(c.profile, server=api.origin)
    finally:
        api.close()
    c.out({"server": api.origin, "profile": c.profile, "user": tok.get("user"), "org": tok.get("org"), "role": tok.get("role"),
           "scopes": tok.get("scopes"), "credential_store": store.backend},
          f"Signed in to {api.origin} as {tok['user']['email']} ({tok['org']['name']}, {tok['role']}).\n"
          f"Allowed: {', '.join(tok.get('scopes') or [])}. Credentials: {store.backend}.")


@auth.command()
@click.pass_obj
def status(c):
    """Show who you are signed in as, and where."""
    origin = c.origin(required=False)
    if not origin:
        raise CliError("Not signed in. Run `cataphract auth login --server https://cataphract.example.com`.", AUTH)
    api = c.api()
    try:
        meta = api.public("GET", "/api/v1/meta").json()
        me = api.get("/api/v1/auth/whoami")
    finally:
        api.close()
    rec = None if api.env_token else api.store.load(origin, c.profile)
    data = {"server": origin, "profile": c.profile, "server_version": meta.get("server_version"), "cli_version": __version__,
            "user": me.get("user"), "org": me.get("org"), "role": me.get("role"), "scopes": me.get("scopes"),
            "auth_method": me.get("auth_method"), "credential": "CATAPHRACT_TOKEN" if api.env_token else api.store.backend,
            "access_expires": rec.get("access_expires") if rec else None}
    who = me["user"].get("email") or f"API key {me['user'].get('name')}"
    c.out(data, f"Server   {origin} (Cataphract {meta.get('server_version')}, CLI {__version__})\n"
                f"Signed in as {who} in {me['org']['name']} ({me['role']})\n"
                f"Allowed  {', '.join(me.get('scopes') or [])}\n"
                f"Credential {data['credential']}")


@auth.command()
@click.option("--all-devices", is_flag=True, help="Sign out every CLI device of yours in this organization.")
@click.pass_obj
def logout(c, all_devices):
    """Sign out: revoke the token on the server and delete it here."""
    if os.environ.get("CATAPHRACT_TOKEN"):
        raise CliError("CATAPHRACT_TOKEN is set; remove it from your environment (and revoke it on the server) instead.", AUTH)
    origin = c.origin(required=False)
    store = Store()
    if not origin or not store.load(origin, c.profile):
        c.out({"signed_out": False}, "Not signed in.")
        return
    api = c.api(store=store, check_project=False)
    note = ""
    try:
        api.post("/api/v1/auth/revoke", {"all_devices": all_devices})
    except CliError as e:
        note = f" The server could not be told ({e.message}); revoke this device in the console under Settings > CLI devices."
    finally:
        api.close()
    store.delete(origin, c.profile)
    c.out({"signed_out": True, "server_revoked": not note}, f"Signed out of {origin}.{note}")
