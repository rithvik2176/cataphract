"""Recorded sign-in for authenticated scans.

A pasted cookie or token expires, often in the middle of a scan, and everything after that point is quietly scanned
signed out. With a LoginRecipe (models.py) the scan signs in itself at the start, confirms it worked, and signs in
again whenever a response shows the session has ended:

* form mode fetches the sign-in page, fills in its password form (keeping hidden fields such as CSRF tokens) and
  submits it; the session is whatever cookies the site sets. json mode POSTs the credentials as JSON; the session is
  the cookie the reply sets, or a token read from the reply and sent as a header.
* Signed in means: check_url (default: the target) answers below 400, is not the sign-in page, and shows check_text.
* Signed out means: a request that carried the session was redirected to the sign-in page, answered 401 (token
  sessions), or showed logged_out_text. The client then signs in again and repeats that request once.

Requests that deliberately change or drop the session (a check comparing with and without credentials, a tampered
token) never trigger a sign-in. Sign-in requests stay on the scanned origin like every credentialed request; a form
that submits elsewhere (single sign-on) is refused rather than followed. Multi-factor sign-in and CAPTCHAs are not
supported. The scan records how many times it signed in, and if it could not sign back in, says so on the scan: the
rest was scanned signed out.
"""
from __future__ import annotations

import asyncio
import json
import time
from html.parser import HTMLParser
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlencode, urljoin, urlsplit

from .net import TargetError, default_port

MAX_SIGN_INS = 10        # per scan, including the first: a site that signs the scanner out on every page is not scannable
SESSION_KEYS = ("cookie", "authorization")


class LoginFailed(TargetError):
    pass


class _Forms(HTMLParser):
    """Forms on a page: action, method and their inputs (name, type, value), in document order."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict] = []
        self._cur: Optional[Dict] = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "button") and self._cur is not None and a.get("name"):
            t = (a.get("type") or ("submit" if tag == "button" else "text")).lower()
            if t in ("checkbox", "radio") and "checked" not in a:
                return
            self._cur["inputs"].append({"name": a["name"], "type": t, "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def _path(url: str) -> str:
    return (urlsplit(url).path or "/").rstrip("/") or "/"


def _dig(obj, path: str):
    for part in path.split("."):
        if isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        elif isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return None
    return obj


class Session:
    """Signs a SafeClient in with a LoginRecipe and keeps it signed in. Attach with client.session = Session(...)."""

    def __init__(self, client, recipe, target_url: str, log: Callable[..., None] = lambda *a, **k: None):
        self.client, self.r, self.log = client, recipe, log
        self.check_url = recipe.check_url or target_url
        self.login_path = _path(recipe.url)
        self.lock = asyncio.Lock()
        self.generation = 0          # bumped on every sign-in, so concurrent requests sign in once between them
        self.sign_ins = 0
        self.lost: List[Dict] = []   # where and why the session ended
        self.gave_up: Optional[str] = None
        self.submit_url: Optional[str] = None

    # ------------------------------------------------------------------ signing in
    def _on_origin(self, url: str) -> bool:
        p = urlsplit(url)
        scheme = (p.scheme or "").lower()
        return self.client.credentialed(scheme, p.hostname or "", p.port or default_port(scheme or "http"))

    async def sign_in(self) -> None:
        """Sign in and confirm it. Raises LoginFailed with a reason a customer can act on."""
        for u in (self.r.url, self.check_url):
            if not self._on_origin(u):
                raise LoginFailed(f"The sign-in settings point at {urlsplit(u).netloc}, which is not the scanned site. "
                                  "Sign-in pages on another site (single sign-on) are not supported.")
        if self.sign_ins >= MAX_SIGN_INS:
            raise LoginFailed(f"Signed in {MAX_SIGN_INS} times already; the site keeps ending the session")
        self.sign_ins += 1
        self.client.cookies.clear()
        self.client.auth_headers.clear()
        if self.r.mode == "json":
            await self._json()
        else:
            await self._form()
        ok, why = await self.check()
        if not ok:
            raise LoginFailed(f"Signed in, but {why}. Check the username, password and the signed-in text.")
        self.generation += 1

    async def _form(self) -> None:
        page = await self.client.request("GET", self.r.url, _login=True)
        if page.status >= 400:
            raise LoginFailed(f"The sign-in page answered HTTP {page.status}")
        parser = _Forms()
        parser.feed(page.text)
        form = next((f for f in parser.forms if any(i["type"] == "password" for i in f["inputs"])), None)
        if not form:
            raise LoginFailed("No sign-in form (a form with a password field) on the sign-in page. If the page is "
                              "built by JavaScript, use the json mode with the endpoint the page posts to.")
        inputs = form["inputs"]
        pw_field = self.r.password_field or next(i["name"] for i in inputs if i["type"] == "password")
        user_field = self.r.username_field
        if not user_field:
            before = []
            for i in inputs:
                if i["name"] == pw_field:
                    break
                if i["type"] in ("text", "email", "tel", ""):
                    before.append(i["name"])
            user_field = before[-1] if before else None
        if not user_field:
            raise LoginFailed("Could not tell which field is the username; set username_field")
        # Everything the browser would send: hidden fields (CSRF tokens), ticked boxes, other values, and the first named
        # submit button (some sites check for it); never another password or file field.
        fields: Dict[str, str] = {}
        submit = False
        for i in inputs:
            name, kind = i["name"], i["type"]
            if name in (user_field, pw_field) or kind in ("file", "reset", "password"):
                continue
            if kind in ("submit", "image", "button"):
                if not submit:
                    fields[name], submit = i["value"], True
                continue
            fields[name] = i["value"]
        fields.update(self.r.extra_fields)
        fields[user_field] = self.r.username
        fields[pw_field] = self.r.password
        action = urljoin(page.url, form["action"] or page.url)
        if not self._on_origin(action):
            raise LoginFailed(f"The sign-in form submits to {urlsplit(action).netloc}, another site "
                              "(single sign-on is not supported)")
        self.submit_url = action
        method = "POST" if form["method"] != "get" else "GET"
        if method == "GET":   # rare, but some old sites do it
            sep = "&" if "?" in action else "?"
            r = await self.client.request("GET", action + sep + urlencode(fields), _login=True)
        else:
            r = await self.client.request("POST", action, content=urlencode(fields), _login=True,
                                          headers={"Content-Type": "application/x-www-form-urlencoded", "Referer": page.url})
        if r.status >= 500:
            raise LoginFailed(f"The sign-in form answered HTTP {r.status}")

    async def _json(self) -> None:
        body = {**self.r.extra_fields, (self.r.username_field or "username"): self.r.username,
                (self.r.password_field or "password"): self.r.password}
        self.submit_url = self.r.url
        r = await self.client.request("POST", self.r.url, content=json.dumps(body), _login=True,
                                      headers={"Content-Type": "application/json", "Accept": "application/json"})
        if r.status >= 400:
            raise LoginFailed(f"The sign-in endpoint answered HTTP {r.status}")
        if self.r.token_path:
            try:
                token = _dig(json.loads(r.text), self.r.token_path)
            except ValueError:
                token = None
            if not isinstance(token, str) or not token:
                raise LoginFailed(f"The sign-in reply has no token at {self.r.token_path!r}")
            self.client.auth_headers[self.r.token_header] = self.r.token_prefix + token

    async def check(self) -> Tuple[bool, str]:
        r = await self.client.request("GET", self.check_url, _login=True)
        if r.status >= 400:
            return False, f"{self.check_url} answered HTTP {r.status}"
        if _path(r.url) == self.login_path and _path(self.check_url) != self.login_path:
            return False, f"{self.check_url} sent the scanner back to the sign-in page"
        if self.r.check_text not in r.text:
            return False, f"{self.check_url} does not show {self.r.check_text!r}"
        return True, ""

    # ------------------------------------------------------------------ staying signed in
    def carries_session(self, headers: Optional[Dict], send_cookies: bool) -> bool:
        """Did this request go out with the session unchanged? Checks that drop or swap credentials are left alone."""
        if not send_cookies:
            return False
        if headers:
            keys = {k.lower() for k in headers}
            if keys & {*SESSION_KEYS, self.r.token_header.lower()} or any(v is None for v in headers.values()):
                return False
        return True

    def signed_out(self, resp) -> Optional[str]:
        """Why this response shows the session has ended, or None."""
        if not self._on_origin(resp.url):
            return None
        req_path = _path(resp.history[0][1]) if resp.history else _path(resp.url)
        if req_path in (self.login_path, _path(self.submit_url or self.r.url)):
            return None   # the sign-in page itself, or a check probing it
        if _path(resp.url) == self.login_path:
            return "redirected to the sign-in page"
        if 300 <= resp.status < 400 and resp.h("location") and _path(urljoin(resp.url, resp.h("location"))) == self.login_path:
            return "redirected to the sign-in page"   # a request that does not follow redirects
        if resp.status == 401 and (self.r.token_path or self.r.mode == "json"):
            return "HTTP 401"
        if self.r.logged_out_text and resp.is_html and self.r.logged_out_text in resp.text:
            return f"page shows {self.r.logged_out_text!r}"
        return None

    async def recover(self, seen_generation: int, url: str, why: str) -> bool:
        """Sign in again after the session ended. True if the request should be repeated."""
        async with self.lock:
            if self.generation != seen_generation:
                return True       # another request already signed in again
            if self.gave_up:
                return False
            self.lost.append({"url": url[:300], "why": why, "at": time.time()})
            try:
                await self.sign_in()
            except (LoginFailed, TargetError) as e:
                self.gave_up = f"The session ended at {url[:200]} ({why}) and signing in again failed: {e}"
                self.log(self.gave_up + ". The rest of the scan ran signed out.", "warn")
                return False
            except Exception as e:   # network errors, budget: same outcome, never crash the request that noticed
                self.gave_up = f"The session ended at {url[:200]} ({why}) and signing in again failed ({type(e).__name__})"
                self.log(self.gave_up + ". The rest of the scan ran signed out.", "warn")
                return False
            self.log(f"Session ended ({why} at {url[:120]}); signed in again", "info")
            return True

    def browser_headers(self) -> Dict[str, str]:
        """The current session as headers, for the headless browser."""
        h = dict(self.client.auth_headers)
        if self.client.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.client.cookies.items())
        return h

    def summary(self) -> Dict:
        return {"mode": self.r.mode, "sign_ins": self.sign_ins, "sessions_lost": len(self.lost),
                "lost": self.lost[-5:], "gave_up": self.gave_up}
