"""HTTP client for the Cataphract /api/v1 API.

* The base URL is pinned to one origin; paths are always server-relative, so nothing in a response can redirect the
  client (and its token) elsewhere. Redirects are not followed.
* Access tokens are refreshed shortly before they expire, under a cross-process lock (credentials.Store.refresh_lock),
  and once more if the server answers 401.
* --debug prints method, path, status, timing and the server's request ID. Never headers or bodies: they carry tokens.
"""
from __future__ import annotations

import platform
import random
import sys
import time
from typing import Any, Callable, Dict, Optional

import httpx

from . import __version__
from .credentials import Store
from .exitcodes import AUTH, CONSENT, DENIED, SERVER, CliError

CSRF_HEADER = "x-cataphract-csrf"
REFRESH_MARGIN = 60
# Tests point every client at an in-process server (never used otherwise).
DEFAULT_TRANSPORT: Optional[httpx.BaseTransport] = None


def user_agent() -> str:
    return f"cataphract-cli/{__version__} ({platform.system()}; Python {platform.python_version()})"


class Api:
    def __init__(self, origin: str, profile: str = "default", store: Optional[Store] = None, env_token: Optional[str] = None,
                 debug: bool = False, timeout: float = 30.0, transport: Optional[httpx.BaseTransport] = None,
                 log: Callable[[str], None] = lambda s: print(s, file=sys.stderr)):
        self.origin, self.profile, self.debug, self.log = origin, profile, debug, log
        self.store = store or Store()
        self.env_token = env_token
        self.http = httpx.Client(base_url=origin, timeout=timeout, follow_redirects=False, transport=transport or DEFAULT_TRANSPORT,
                                 headers={"User-Agent": user_agent(), CSRF_HEADER: "1", "Accept": "application/json"})

    def close(self):
        self.http.close()

    # ------------------------------------------------------------------ low level
    def _send(self, method: str, path: str, body: Optional[Dict], token: Optional[str]) -> httpx.Response:
        if not path.startswith("/"):
            raise ValueError("paths are server-relative")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        attempts = 3 if method == "GET" else 1
        for i in range(attempts):
            t0 = time.time()
            try:
                r = self.http.request(method, path, json=body, headers=headers)
            except httpx.TimeoutException:
                if i + 1 < attempts:
                    time.sleep(0.5 * (i + 1) + random.random() / 2)
                    continue
                raise CliError(f"{self.origin} did not answer in time", SERVER)
            except httpx.HTTPError as e:
                if i + 1 < attempts:
                    time.sleep(0.5 * (i + 1) + random.random() / 2)
                    continue
                raise CliError(f"Could not reach {self.origin}: {type(e).__name__}", SERVER)
            if self.debug:
                self.log(f"[debug] {method} {path} -> {r.status_code} in {int((time.time() - t0) * 1000)} ms"
                         f" (request {r.headers.get('x-request-id', '-')})")
            if r.status_code in (502, 503, 504) and i + 1 < attempts:
                time.sleep(0.5 * (i + 1) + random.random() / 2)
                continue
            return r
        raise AssertionError("unreachable")

    @staticmethod
    def _detail(r: httpx.Response) -> str:
        try:
            d = r.json()
        except ValueError:
            return r.text[:200] or r.reason_phrase
        if isinstance(d, dict):
            return str(d.get("detail") or d.get("error_description") or d.get("error") or d)[:500]
        return str(d)[:500]

    def _raise(self, r: httpx.Response):
        rid = r.headers.get("x-request-id", "")
        msg = self._detail(r)
        if r.status_code == 401:
            raise CliError(msg, AUTH, rid)
        if r.status_code in (402, 403):
            raise CliError(msg, DENIED, rid)
        if r.status_code == 412:
            raise CliError(msg, CONSENT, rid)
        if r.status_code == 429:
            raise CliError(f"Rate limited by the server: {msg}", SERVER, rid)
        if 300 <= r.status_code < 400:
            raise CliError(f"The server answered with a redirect ({r.status_code}); check the server URL", SERVER, rid)
        raise CliError(msg if r.status_code < 500 else f"Server error ({r.status_code})", SERVER, rid)

    # ------------------------------------------------------------------ unauthenticated
    def public(self, method: str, path: str, body: Optional[Dict] = None, ok=(200, 201)) -> httpx.Response:
        r = self._send(method, path, body, None)
        if r.status_code not in ok:
            self._raise(r)
        return r

    # ------------------------------------------------------------------ authenticated
    def _record(self) -> Dict:
        rec = self.store.load(self.origin, self.profile)
        if not rec or not rec.get("refresh_token"):
            raise CliError(f"Not signed in to {self.origin}. Run `cataphract auth login`.", AUTH)
        return rec

    def _refresh(self, stale_access: Optional[str]) -> Dict:
        with self.store.refresh_lock(self.origin, self.profile):
            rec = self._record()  # re-read: another process may have refreshed while we waited for the lock
            if rec.get("access_token") and rec.get("access_token") != stale_access and rec.get("access_expires", 0) > time.time() + REFRESH_MARGIN:
                return rec
            r = self._send("POST", "/api/v1/auth/token", {"grant_type": "refresh_token", "refresh_token": rec["refresh_token"]}, None)
            if r.status_code != 200:
                if r.status_code == 400:  # invalid_grant: revoked, expired or reused; this record is dead
                    self.store.delete(self.origin, self.profile)
                    raise CliError(f"Your sign-in is no longer valid ({self._detail(r)}). Run `cataphract auth login`.", AUTH)
                self._raise(r)
            rec = record_from_tokens(r.json(), rec)
            self.store.save(self.origin, self.profile, rec)
            return rec

    def _access(self) -> str:
        if self.env_token:
            return self.env_token
        rec = self._record()
        if rec.get("access_token") and rec.get("access_expires", 0) > time.time() + REFRESH_MARGIN:
            return rec["access_token"]
        return self._refresh(rec.get("access_token"))["access_token"]

    def call(self, method: str, path: str, body: Optional[Dict] = None, ok=(200, 201)) -> Any:
        token = self._access()
        r = self._send(method, path, body, token)
        if r.status_code == 401 and not self.env_token:
            token = self._refresh(token)["access_token"]
            r = self._send(method, path, body, token)
        if r.status_code == 401 and self.env_token:
            raise CliError("CATAPHRACT_TOKEN was rejected by the server (revoked, expired or for another server)", AUTH,
                           r.headers.get("x-request-id", ""))
        if r.status_code not in ok:
            self._raise(r)
        return r.json() if r.content else None

    def get(self, path: str) -> Any:
        return self.call("GET", path)

    def post(self, path: str, body: Optional[Dict] = None) -> Any:
        return self.call("POST", path, body or {})


def record_from_tokens(tok: Dict, previous: Optional[Dict] = None) -> Dict:
    """What is kept in the credential store: tokens, expiry and identity for `auth status` (no other data)."""
    rec = dict(previous or {})
    rec.update({"access_token": tok["access_token"], "refresh_token": tok["refresh_token"],
                "access_expires": time.time() + int(tok.get("expires_in") or 0)})
    for k in ("user", "org", "role", "scopes", "device_id"):
        if k in tok:
            rec[k] = tok[k]
    return rec
