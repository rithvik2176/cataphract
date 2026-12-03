"""Deterministic, read-only probes that confirm or refute a hypothesis with real traffic.

Every probe goes through the scan's SafeClient (origin-pinned, budgeted, throttled). Probes send
only GET/HEAD by default; a write probe (role tampering) is behind the scan's existing opt-in and is
never run otherwise. An Outcome always carries the request/response evidence that justifies it, so a
confirmation can be reproduced and can never be fabricated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from ..checks.base import similarity

CONFIRMED = "confirmed"
REFUTED = "refuted"
INCONCLUSIVE = "inconclusive"

# A response that looks like "you must log in" rather than the protected resource.
_LOGIN_RX = ("login", "sign in", "signin", "log in", "authenticate", "unauthorized", "forbidden")


@dataclass
class Evidence:
    label: str
    method: str
    url: str
    identity: str
    status: int
    length: int
    note: str = ""

    def to_dict(self) -> Dict:
        return {"label": self.label, "method": self.method, "url": self.url, "identity": self.identity,
                "status": self.status, "length": self.length, "note": self.note}


@dataclass
class Outcome:
    result: str                          # confirmed | refuted | inconclusive
    detail: str
    evidence: List[Evidence] = field(default_factory=list)

    @property
    def confirmed(self) -> bool:
        return self.result == CONFIRMED

    def to_dict(self) -> Dict:
        return {"result": self.result, "detail": self.detail, "evidence": [e.to_dict() for e in self.evidence]}


def _looks_like_login(resp) -> bool:
    if resp is None:
        return False
    if resp.history and any(loc.endswith(("/login", "/signin")) for _, loc in resp.history):
        return True
    low = (resp.text or "")[:4000].lower()
    body_hits = sum(1 for w in _LOGIN_RX if w in low)
    return body_hits >= 1 and "password" in low


async def request_as(ctx, method: str, url: str, identity, cfg_headers: Dict[str, str]):
    """Send one request strictly as `identity`.

    The identity carries its own headers (e.g. Cookie/Authorization). Any header the scan applies by
    default (cfg.custom_headers) that is NOT part of this identity is stripped, and the shared cookie
    jar is not attached, so an 'anonymous' probe is genuinely unauthenticated and identity A never
    carries identity B's session.
    """
    headers = dict(getattr(identity, "headers", {}) or {})
    for k in cfg_headers or {}:
        if k not in headers and not any(h.lower() == k.lower() for h in headers):
            headers[k] = None            # None removes the header in SafeClient
    return await ctx.req(method, url, headers=headers, send_cookies=False, follow_redirects=False)


def _accessible(resp) -> bool:
    """A 2xx response that is the resource itself, not a login wall."""
    return resp is not None and 200 <= resp.status < 300 and not _looks_like_login(resp)


def _denied(resp) -> bool:
    return resp is not None and (resp.status in (401, 403, 404) or _looks_like_login(resp)
                                 or (resp.status in (301, 302, 303, 307, 308)))


async def probe_unauth_access(ctx, url: str, authed_identity, cfg_headers) -> Outcome:
    """Confirmed when the same resource an authenticated identity sees is also served to no session."""
    ev: List[Evidence] = []
    authed = await request_as(ctx, "GET", url, authed_identity, cfg_headers)
    anon = await request_as(ctx, "GET", url, _Anon(), cfg_headers)
    if authed is None or anon is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("authenticated", "GET", url, authed_identity.name, authed.status, len(authed.body)))
    ev.append(Evidence("anonymous", "GET", url, "anonymous", anon.status, len(anon.body),
                        note="no session / no credentials"))
    if not _accessible(authed):
        return Outcome(INCONCLUSIVE, "The authenticated identity could not load the resource either.", ev)
    if _accessible(anon) and similarity(authed.text, anon.text) >= 0.9:
        return Outcome(CONFIRMED, "An unauthenticated request received the same protected content as an "
                                  "authenticated one.", ev)
    return Outcome(REFUTED, "The resource is withheld from unauthenticated requests.", ev)


async def probe_cross_identity(ctx, url: str, owner, attacker, cfg_headers) -> Outcome:
    """Confirmed (IDOR) when two distinct identities both receive the same access-controlled object,
    i.e. the object is not scoped to its owner. Anonymous denial rules out a merely public page."""
    ev: List[Evidence] = []
    o = await request_as(ctx, "GET", url, owner, cfg_headers)
    a = await request_as(ctx, "GET", url, attacker, cfg_headers)
    anon = await request_as(ctx, "GET", url, _Anon(), cfg_headers)
    if o is None or a is None or anon is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("owner", "GET", url, owner.name, o.status, len(o.body)))
    ev.append(Evidence("attacker", "GET", url, attacker.name, a.status, len(a.body)))
    ev.append(Evidence("anonymous", "GET", url, "anonymous", anon.status, len(anon.body)))
    if not _accessible(o):
        return Outcome(INCONCLUSIVE, f"{owner.name} could not load the object.", ev)
    access_controlled = _denied(anon) or similarity(o.text, anon.text) < 0.6
    if not access_controlled:
        return Outcome(INCONCLUSIVE, "The object is served to anonymous requests too; treat as public, "
                                     "not an object-level authorization issue.", ev)
    if _accessible(a) and similarity(o.text, a.text) >= 0.9:
        return Outcome(CONFIRMED, f"{attacker.name} received the same access-controlled object as "
                                  f"{owner.name}; objects are not scoped to their owner.", ev)
    return Outcome(REFUTED, f"{attacker.name} was denied the object (status {a.status}).", ev)


async def probe_vertical_escalation(ctx, url: str, low_identity, admin_identity, cfg_headers) -> Outcome:
    """Confirmed when a non-administrative identity reaches an administrative resource."""
    ev: List[Evidence] = []
    low = await request_as(ctx, "GET", url, low_identity, cfg_headers)
    anon = await request_as(ctx, "GET", url, _Anon(), cfg_headers)
    if low is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("non-admin", "GET", url, low_identity.name, low.status, len(low.body)))
    ev.append(Evidence("anonymous", "GET", url, "anonymous", anon.status if anon else 0,
                        len(anon.body) if anon else 0))
    admin = None
    if admin_identity is not None:
        admin = await request_as(ctx, "GET", url, admin_identity, cfg_headers)
        if admin is not None:
            ev.append(Evidence("admin", "GET", url, admin_identity.name, admin.status, len(admin.body)))
    if not _accessible(low):
        return Outcome(REFUTED, f"The administrative resource is withheld from {low_identity.name} "
                                f"(status {low.status}).", ev)
    # low got in. If an admin baseline exists it must match; otherwise anon must be denied (so the
    # route really is privileged) to avoid flagging a public page an admin-pattern URL happens to match.
    if admin is not None and _accessible(admin):
        if similarity(low.text, admin.text) >= 0.85:
            return Outcome(CONFIRMED, f"{low_identity.name} (non-admin) received the same administrative "
                                      f"content as {admin_identity.name}.", ev)
        return Outcome(INCONCLUSIVE, "The non-admin response differs from the admin view.", ev)
    if _denied(anon):
        return Outcome(CONFIRMED, f"{low_identity.name} (non-admin) reached an administrative resource that "
                                  f"is withheld from anonymous requests.", ev)
    return Outcome(INCONCLUSIVE, "Could not establish that the resource is privileged.", ev)


class _Anon:
    name = "anonymous"
    role = "anonymous"
    headers: Dict[str, str] = {}
