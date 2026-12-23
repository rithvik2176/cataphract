"""Deterministic, read-only probes that confirm or refute a hypothesis with real traffic.

Every probe goes through the scan's SafeClient (origin-pinned, budgeted, throttled). Probes send
only GET/HEAD by default; a write probe (role tampering) is behind the scan's existing opt-in and is
never run otherwise. An Outcome always carries the request/response evidence that justifies it, so a
confirmation can be reproduced and can never be fabricated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List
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
    sp, op = urlsplit(url), urlsplit(ctx.origin)
    if (sp.scheme, sp.hostname, sp.port) != (op.scheme, op.hostname, op.port):
        ctx.log(f"Attack simulation refused an off-origin URL: {url[:120]}", "warn")
        return None              # probes never leave the scanned origin
    live = getattr(identity, "live", None)

    async def send():
        headers = dict(getattr(identity, "headers", {}) or {})
        for k in cfg_headers or {}:
            if k not in headers and not any(h.lower() == k.lower() for h in headers):
                headers[k] = None        # None removes the header in SafeClient
        return await ctx.req(method, url, headers=headers, send_cookies=False, follow_redirects=False)
    generation = live.generation if live else 0
    r = await send()
    return await send() if live and await live.renewed(r, generation) else r


def _accessible(resp) -> bool:
    """A 2xx response that is the resource itself, not a login wall."""
    return resp is not None and 200 <= resp.status < 300 and not _looks_like_login(resp)


def _denied(resp) -> bool:
    return resp is not None and (resp.status in (401, 403, 404) or _looks_like_login(resp)
                                 or (resp.status in (301, 302, 303, 307, 308)))


async def probe_unauth_access(ctx, url: str, identities, cfg_headers) -> Outcome:
    """Confirmed only with a contrast: the application refuses (401/403) at least one signed-in identity, which proves
    the route is meant to be protected, yet an anonymous request receives the content an entitled identity sees.
    A route that answers everyone alike may simply be public, so that is reported as inconclusive, never confirmed."""
    ev: List[Evidence] = []
    anon = await request_as(ctx, "GET", url, _Anon(), cfg_headers)
    if anon is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("anonymous", "GET", url, "anonymous", anon.status, len(anon.body), note="no session / no credentials"))
    entitled, refused = [], []
    for ident in identities:
        r = await request_as(ctx, "GET", url, ident, cfg_headers)
        if r is None:
            continue
        if _accessible(r):
            entitled.append((ident, r))
            ev.append(Evidence("entitled", "GET", url, ident.name, r.status, len(r.body)))
        elif r.status in (401, 403):
            refused.append((ident, r))
            ev.append(Evidence("refused", "GET", url, ident.name, r.status, len(r.body), note="the application refuses this identity"))
    if not entitled:
        return Outcome(INCONCLUSIVE, "No identity could load the resource, so there is nothing to compare.", ev)
    if not (_accessible(anon) and any(similarity(r.text, anon.text) >= 0.9 for _, r in entitled)):
        return Outcome(REFUTED, "The resource is withheld from unauthenticated requests.", ev)
    if not refused:
        return Outcome(INCONCLUSIVE, "Anonymous requests receive the same content as every signed-in identity. It may be public "
                                     "by design: no identity was refused, so nothing shows the route is meant to be protected.", ev)
    who, by = entitled[0][0].name, refused[0][0].name
    return Outcome(CONFIRMED, f"The application refuses {by} (status {refused[0][1].status}) but serves an anonymous request the "
                              f"same content {who} is entitled to: the authorization check is skipped when there is no session.", ev)


async def probe_cross_identity(ctx, url: str, owner, attacker, cfg_headers) -> Outcome:
    """Confirmed (IDOR) when two distinct identities both receive the same access-controlled object,
    i.e. the object is not scoped to its owner. Anonymous denial rules out a merely public page."""
    ev: List[Evidence] = []
    o = await request_as(ctx, "GET", url, owner, cfg_headers)
    a = await request_as(ctx, "GET", url, attacker, cfg_headers)
    anon = await request_as(ctx, "GET", url, _Anon(), cfg_headers)
    if o is None or a is None or anon is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    if dict(owner.headers) == dict(attacker.headers):
        return Outcome(INCONCLUSIVE, f"{owner.name} and {attacker.name} use the same credentials; they are not distinct users.", ev)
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
    """Confirmed only against an administrator baseline: an administrator identity loads the resource, anonymous
    requests are refused (so it is privileged), and a non-administrative identity receives the same content. Without
    an administrator identity there is nothing to compare with, so no confirmation is possible (a signed-in user's
    own pages would otherwise look exactly like escalation)."""
    ev: List[Evidence] = []
    if admin_identity is None:
        return Outcome(INCONCLUSIVE, "No administrator identity was configured to compare against, so escalation "
                                     "cannot be confirmed (add one with an administrative role).", ev)
    low = await request_as(ctx, "GET", url, low_identity, cfg_headers)
    anon = await request_as(ctx, "GET", url, _Anon(), cfg_headers)
    if low is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("non-admin", "GET", url, low_identity.name, low.status, len(low.body)))
    ev.append(Evidence("anonymous", "GET", url, "anonymous", anon.status if anon else 0,
                        len(anon.body) if anon else 0))
    admin = await request_as(ctx, "GET", url, admin_identity, cfg_headers)
    if admin is not None:
        ev.append(Evidence("admin", "GET", url, admin_identity.name, admin.status, len(admin.body)))
    if not _accessible(low):
        return Outcome(REFUTED, f"The administrative resource is withheld from {low_identity.name} "
                                f"(status {low.status}).", ev)
    if admin is None or not _accessible(admin):
        return Outcome(INCONCLUSIVE, f"{admin_identity.name} could not load the resource, so there is no administrative view to compare.", ev)
    if not _denied(anon):
        return Outcome(INCONCLUSIVE, "Anonymous requests are not refused either; the resource may not be privileged.", ev)
    if similarity(low.text, admin.text) >= 0.9:
        return Outcome(CONFIRMED, f"{low_identity.name} (non-admin) received the same administrative content as "
                                  f"{admin_identity.name}, while anonymous requests are refused.", ev)
    return Outcome(INCONCLUSIVE, "The non-admin response differs from the administrator's view.", ev)


async def probe_role_page(ctx, url: str, high, low, cfg_headers) -> Outcome:
    """A page only one role is linked to, opened by another. Never confirmed: a missing link does not prove a missing
    permission (the page may be open to every user by design), so the best this can say is "someone should decide"."""
    ev: List[Evidence] = []
    replies = []
    for label, ident in (("linked", high), ("not linked", low), ("anonymous", _Anon())):
        r = await request_as(ctx, "GET", url, ident, cfg_headers)
        if r is None:
            return Outcome(INCONCLUSIVE, "No response to compare.", ev)
        ev.append(Evidence(label, "GET", url, ident.name, r.status, len(r.body)))
        replies.append(r)
    h, l, anon = replies
    if not _accessible(l):
        return Outcome(REFUTED, f"The page is withheld from {low.name} (status {l.status}).", ev)
    if not _accessible(h):
        return Outcome(INCONCLUSIVE, f"{high.name} could not load the page, so there is nothing to compare.", ev)
    if not _denied(anon):
        return Outcome(REFUTED, "The page is public: anonymous requests receive it too.", ev)
    same = "the same content as" if similarity(h.text, l.text) >= 0.9 else "different content from"
    return Outcome(INCONCLUSIVE, f"Needs review: only {high.name} ({high.role}) is shown a link to this page, but {low.name} ({low.role}) "
                                 f"can open it and receives {same} {high.name}. If the page is meant for {high.role} only, "
                                 "the server is not enforcing it.", ev)


async def probe_role_rule(ctx, url: str, high, low, cfg_headers) -> Outcome:
    """An access rule keeps `low` (None = no session) from a page that `high` may open. Confirmed when `low` receives the
    page `high` does. A different page is not proof: applications often answer 200 with "you have no access"."""
    ev: List[Evidence] = []
    h = await request_as(ctx, "GET", url, high, cfg_headers)
    if h is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("allowed", "GET", url, high.name, h.status, len(h.body)))
    if not _accessible(h):
        return Outcome(INCONCLUSIVE, f"{high.name} may open the page but could not (status {h.status}), so there is nothing to compare.", ev)
    who = low or _Anon()
    r = await request_as(ctx, "GET", url, who, cfg_headers)
    if r is None:
        return Outcome(INCONCLUSIVE, "No response to compare.", ev)
    ev.append(Evidence("not allowed", "GET", url, who.name, r.status, len(r.body)))
    name = f"{low.name} ({low.role})" if low else "A request without a session"
    if not _accessible(r):
        return Outcome(REFUTED, f"The page is withheld: {name} received status {r.status}.", ev)
    if similarity(h.text, r.text) >= 0.9:
        return Outcome(CONFIRMED, f"{name} received the same page as {high.name} ({high.role}), although the access rules keep it out.", ev)
    return Outcome(INCONCLUSIVE, f"Needs review: {name} received a page other than {high.name}'s. It may be a notice that access is denied, "
                                 "or that role's own view of the page.", ev)


class _Anon:
    name = "anonymous"
    role = "anonymous"
    headers: Dict[str, str] = {}
