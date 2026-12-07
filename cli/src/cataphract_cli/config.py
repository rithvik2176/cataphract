"""User configuration (profiles), server origins, and the project file.

User config: <config dir>/config.json, written only by the CLI. It holds server origins and preferences, never tokens.
  Windows: %APPDATA%\\cataphract   macOS: ~/Library/Application Support/cataphract   other: $XDG_CONFIG_HOME/cataphract

Project file: .cataphract.toml at the repository root, committed with the code. It is UNTRUSTED input: anyone who can
change the repository can change it. It may name the project and the server, but a server named there that differs from
the one the user signed in to never receives the user's credentials (see `check_project_server`).
"""
from __future__ import annotations

import ipaddress
import json
import os
import sys
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlsplit

from .exitcodes import USAGE, CliError

PROJECT_FILE = ".cataphract.toml"
DEFAULT_PROFILE = "default"


def config_dir() -> Path:
    override = os.environ.get("CATAPHRACT_CONFIG_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "cataphract"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "cataphract"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "cataphract"


def _loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def normalize_origin(url: str) -> str:
    """scheme://host[:port], lower-cased, no path. HTTPS is required except for this machine (development)."""
    raw = (url or "").strip()
    if not raw:
        raise CliError("No server given. Use --server https://cataphract.example.com", USAGE)
    if "://" not in raw:
        raw = "https://" + raw
    u = urlsplit(raw)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise CliError(f"Not a valid server URL: {url}", USAGE)
    if u.username or u.password:
        raise CliError("The server URL must not contain credentials", USAGE)
    host = u.hostname.lower()
    if u.scheme == "http" and not _loopback(host):
        raise CliError("The server must use https:// (plain http is only allowed for localhost)", USAGE)
    netloc = f"[{host}]" if ":" in host else host
    default_port = {"https": 443, "http": 80}[u.scheme]
    if u.port and u.port != default_port:
        netloc += f":{u.port}"
    return f"{u.scheme}://{netloc}"


class UserConfig:
    def __init__(self, path: Optional[Path] = None):
        self.path = path or config_dir() / "config.json"
        try:
            self.data: Dict = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}
        self.data.setdefault("profiles", {})

    def profile(self, name: str) -> Dict:
        return dict(self.data["profiles"].get(name) or {})

    def set_profile(self, name: str, **values):
        p = self.data["profiles"].setdefault(name, {})
        p.update({k: v for k, v in values.items() if v is not None})
        self.save()

    def remove_profile(self, name: str):
        self.data["profiles"].pop(name, None)
        self.save()

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)


def find_project_file(start: Optional[Path] = None) -> Optional[Path]:
    here = (start or Path.cwd()).resolve()
    for d in (here, *here.parents):
        f = d / PROJECT_FILE
        if f.is_file():
            return f
        if (d / ".git").exists():
            return None  # the repository root: never read a project file from outside the repository
    return None


def read_project(path: Path) -> Dict:
    """Parse the project file as data. Unknown keys are ignored; values are type-checked."""
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib  # type: ignore[no-redef]
    try:
        raw = path.read_bytes()
        if len(raw) > 64_000:
            raise CliError(f"{path} is too large to be a project file", USAGE)
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise CliError(f"Could not read {path}: {e}", USAGE)
    out: Dict = {}
    for key in ("server", "project"):
        v = data.get(key)
        if isinstance(v, str) and len(v) < 300:
            out[key] = v
    # Exclude globs can only narrow what is uploaded; nothing in this file can widen an upload or change consent.
    ex = data.get("exclude")
    if isinstance(ex, list):
        out["exclude"] = [e for e in ex[:200] if isinstance(e, str) and 0 < len(e) < 300]
    return out


def _toml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_project(root: Path, server: str, project: str, exclude: Optional[list] = None) -> Path:
    """Write (or rewrite) the project file. It holds no secrets: it is committed with the code."""
    path = root / PROJECT_FILE
    lines = ["# Cataphract project file (see `cataphract project --help`). Safe to commit: it contains no credentials.",
             f"server = {_toml_str(server)}", f"project = {_toml_str(project)}"]
    lines.append("# Paths never uploaded for analysis (glob patterns). Can only narrow an upload.")
    lines.append("exclude = [" + ", ".join(_toml_str(e) for e in (exclude or [])) + "]")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def check_project_server(project_server: Optional[str], signed_in_origin: str) -> None:
    """A repository must not be able to send the user's token to a server of its choosing."""
    if not project_server:
        return
    try:
        theirs = normalize_origin(project_server)
    except CliError:
        raise CliError(f"{PROJECT_FILE} names an invalid server ({project_server!r}); refusing to continue", USAGE)
    if theirs != signed_in_origin:
        raise CliError(f"This repository's {PROJECT_FILE} uses {theirs}, but you are signed in to {signed_in_origin}. "
                       f"Your credentials are never sent to a server you did not sign in to. If you trust it, run "
                       f"`cataphract auth login --server {theirs}` (optionally with --profile).", USAGE)
