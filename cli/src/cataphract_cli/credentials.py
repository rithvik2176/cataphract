"""Credential storage.

The refresh token (and the current short-lived access token) live in the operating system's credential store via
`keyring`: Windows Credential Manager, macOS Keychain, or the Secret Service on Linux. Entries are keyed by server
origin and profile, so a credential is only ever looked up for the server it was issued by.

When no OS store is available (headless Linux, containers) the CLI refuses to save credentials unless the user passes
--insecure-file-store, which writes a file readable only by the user. In CI, use CATAPHRACT_TOKEN instead: it is read
from the environment and never written anywhere.
"""
from __future__ import annotations

import json
import os
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Optional

from .config import config_dir
from .exitcodes import AUTH, CliError

SERVICE = "cataphract"


def _key(origin: str, profile: str) -> str:
    return f"{profile}@{origin}"


def keyring_usable() -> bool:
    if os.environ.get("CATAPHRACT_NO_KEYRING") == "1":
        return False
    try:
        import keyring
        from keyring.backends import fail
        kr = keyring.get_keyring()
        if isinstance(kr, fail.Keyring):
            return False
        return getattr(kr, "priority", 1) > 0
    except Exception:
        return False


class Store:
    """Saves one JSON record per (origin, profile)."""

    def __init__(self, file_fallback: bool = False):
        self.file = config_dir() / "credentials.json"
        self.use_keyring = keyring_usable()
        self.file_fallback = file_fallback or (not self.use_keyring and self.file.exists())

    @property
    def backend(self) -> str:
        if self.use_keyring:
            import keyring
            return f"OS keyring ({type(keyring.get_keyring()).__name__})"
        return f"file {self.file} (insecure)" if self.file_fallback else "none"

    # ------------------------------------------------------------- file fallback
    def _read_file(self) -> Dict:
        try:
            return json.loads(self.file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _write_file(self, data: Dict):
        self.file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        if sys.platform == "win32":
            _restrict_windows_acl(tmp)
        os.replace(tmp, self.file)
        if sys.platform != "win32":
            os.chmod(self.file, stat.S_IRUSR | stat.S_IWUSR)

    # ------------------------------------------------------------- API
    def load(self, origin: str, profile: str) -> Optional[Dict]:
        if self.use_keyring:
            import keyring
            raw = keyring.get_password(SERVICE, _key(origin, profile))
            if raw:
                try:
                    return json.loads(raw)
                except ValueError:
                    return None
        if self.file_fallback:
            return self._read_file().get(_key(origin, profile))
        return None

    def save(self, origin: str, profile: str, record: Dict):
        if self.use_keyring:
            import keyring
            keyring.set_password(SERVICE, _key(origin, profile), json.dumps(record))
            return
        if not self.file_fallback:
            raise CliError("No OS credential store is available on this machine, so the CLI will not save your token. "
                           "Use CATAPHRACT_TOKEN, or log in again with --insecure-file-store to keep it in a file only "
                           "you can read.", AUTH)
        data = self._read_file()
        data[_key(origin, profile)] = record
        self._write_file(data)

    def delete(self, origin: str, profile: str):
        if self.use_keyring:
            import keyring
            from keyring.errors import PasswordDeleteError
            try:
                keyring.delete_password(SERVICE, _key(origin, profile))
            except PasswordDeleteError:
                pass
        if self.file.exists():
            data = self._read_file()
            if data.pop(_key(origin, profile), None) is not None:
                self._write_file(data)

    @contextmanager
    def refresh_lock(self, origin: str, profile: str, timeout: float = 15.0):
        """Serialise token refreshes across CLI processes. A refresh token is single-use and the server revokes a
        device that presents one twice, so two processes (a pre-commit hook and a shell command) must never refresh
        with the same token at the same time."""
        d = config_dir()
        d.mkdir(parents=True, exist_ok=True)
        safe = "".join(c if c.isalnum() else "_" for c in _key(origin, profile))
        lock = d / f".refresh-{safe}.lock"
        deadline = time.time() + timeout
        while True:
            try:
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                break
            except FileExistsError:
                try:
                    if time.time() - lock.stat().st_mtime > 60:  # left behind by a crashed process
                        lock.unlink(missing_ok=True)
                        continue
                except OSError:
                    continue
                if time.time() > deadline:
                    raise CliError("Another cataphract process is refreshing the sign-in; try again in a moment.", AUTH)
                time.sleep(0.1)
        try:
            yield
        finally:
            lock.unlink(missing_ok=True)


def _restrict_windows_acl(path: Path):
    """Owner-only access on Windows (os.chmod cannot express it)."""
    import subprocess
    user = os.environ.get("USERNAME")
    if not user:
        return
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"], capture_output=True, check=False)
