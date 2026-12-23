"""Test identities that sign in by themselves.

Authorization tests compare what several users see, which used to need a pasted cookie or token for each of them. An
identity with a sign-in recipe (models.ApiIdentity.login) gets a client of its own, signs in with it, and hands the
resulting cookies or token to the tests as its headers. Each identity's session therefore stays apart from the others'
and from the scan's own.

When a reply suggests that a session has ended (sent to the sign-in page, HTTP 401, the signed-out text), that alone does not
decide it: a page may simply refuse this user in the same way. The identity's check page is asked first. Only if that no
longer shows the signed-in text does the identity sign in again and the request is repeated.

An identity that cannot sign in is left out, and the scan says so. The rest are tested as usual.
"""
from __future__ import annotations

import asyncio
import copy
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import httpx

from .login import LoginFailed, Session
from .net import SafeClient, TargetError


class LiveIdentity:
    """An identity whose session is kept alive. `headers` is one dict for its whole life: whoever holds it sees renewals."""

    def __init__(self, ident, client, target_url: str, log: Callable[..., None] = lambda *a, **k: None):
        self.name, self.role, self._given = ident.name, ident.role, dict(ident.headers)
        self.headers: Dict[str, str] = dict(self._given)
        self.client = client
        self.session = Session(client, ident.login, target_url, log=lambda m, lvl="info": log(f"Identity '{ident.name}': {m}", lvl))
        self._refused = set()          # pages that send this signed-in user away: asked about once
        self._lock = asyncio.Lock()

    @property
    def live(self) -> "LiveIdentity":
        return self

    @property
    def generation(self) -> int:
        return self.session.generation

    async def start(self) -> None:
        await self.session.sign_in()
        self._take()

    def _take(self) -> None:
        got = self.session.browser_headers()
        kept = {k: v for k, v in self._given.items() if k.lower() not in {g.lower() for g in got}}
        self.headers.clear()
        self.headers.update({**kept, **got})

    async def renewed(self, resp, generation: int) -> bool:
        """Had the session behind this reply ended, and is there a new one? True: repeat the request."""
        if resp is None:
            return False
        why = self.session.signed_out(resp) or ("HTTP 401" if resp.status == 401 else None)
        path = urlsplit(resp.url).path
        if not why or path in self._refused or self.session.gave_up:
            return False
        async with self._lock:
            if self.generation != generation:
                return True                     # signed in again since this request was sent
            try:
                still, _ = await self.session.check()
            except (TargetError, httpx.HTTPError):
                return False
            if still:
                self._refused.add(path)
                return False
            if not await self.session.recover(generation, resp.url, why):
                return False
            self._take()
            return True


async def prepare(identities: List, client, target_url: str, cfg, log: Callable[..., None], note: Callable[[str], None],
                  make_client: Optional[Callable] = None) -> Tuple[List, List[LiveIdentity]]:
    """(identities ready to use, those of them with a session to close). `note` records an identity that is left out."""
    ready, live = [], []
    for ident in identities:
        if getattr(ident, "login", None) is None:
            ready.append(ident)
            continue
        own = LiveIdentity(ident, (make_client or _client)(client, target_url, cfg), target_url, log)
        try:
            await own.start()
        except (LoginFailed, TargetError, httpx.HTTPError) as e:
            await own.client.close()
            why = str(e) if isinstance(e, TargetError) else f"the site did not answer ({type(e).__name__})"
            log(f"Identity '{ident.name}' could not sign in and is left out: {why}", "warn")
            note(f"Identity '{ident.name}' could not sign in: {why}")
            continue
        except BaseException:            # cancelled, or the request budget ran out: nothing will come back for these clients
            for i in [own, *live]:
                await i.client.close()
            raise
        log(f"Identity '{ident.name}' ({ident.role}) signed in and confirmed", "info")
        ready.append(own)
        live.append(own)
    return ready, live


async def finish(live: List[LiveIdentity], note: Callable[[str], None]) -> List[Dict]:
    """Close the clients; report sessions that ended for good, since later answers were those of a signed-out visitor."""
    out = []
    for i in live:
        await i.client.close()
        if i.session.gave_up:
            note(f"Identity '{i.name}' was signed out part-way: {i.session.gave_up}")
        out.append({"name": i.name, **i.session.summary()})
    return out


def _client(client, target_url: str, cfg, headers: Optional[Dict[str, str]] = None) -> SafeClient:
    """A client like the scan's, without the scan's session (with `headers` instead), that shares its pace and request budget."""
    bare = copy.copy(cfg)
    object.__setattr__(bare, "custom_headers", dict(headers or {}))
    c = _Counted(target_url, bare, client.cancel)
    c.parent, c.sem, c._dns = client, client.sem, client._dns
    return c


class _Counted(SafeClient):
    parent = None

    async def _throttle(self):
        self.parent.count += 1
        await self.parent._throttle()
