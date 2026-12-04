"""Per-identity reconnaissance: learn which objects each identity owns before testing object-level authorization.

Black-box, an object every signed-in user can open looks exactly like an IDOR unless you know whose object it is. So
before any cross-identity probe, each authenticated, non-administrative identity loads the application's listing
pages (read-only GETs through the scan client) and records the object links it is shown. A link shown to exactly
one identity is evidence that the object belongs to that identity. Object-level probes are only run on such objects;
an object every identity is shown (a shared catalogue item) is never tested as an IDOR.
"""
from __future__ import annotations

import re
from typing import Dict, List, Set
from urllib.parse import urljoin, urlsplit

from .model import ApplicationModel, template_of
from .probes import _accessible, request_as

_HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#]+)""", re.I)
MAX_LIST_PAGES = 8


def _same_origin(url: str, origin: str) -> bool:
    a, b = urlsplit(url), urlsplit(origin)
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)


def listing_pages(model: ApplicationModel) -> List[str]:
    """Pages without an object id in the path (home, lists, dashboards): where object links are shown."""
    out: List[str] = []
    for r in model.routes.values():
        if r.has_path_id:
            continue
        for u in r.sample_urls[:1]:
            if u not in out:
                out.append(u)
    out.sort(key=lambda u: (len(urlsplit(u).path), u))
    return out[:MAX_LIST_PAGES]


async def discover_ownership(ctx, model: ApplicationModel, cfg_headers: Dict[str, str], budget: int) -> int:
    """Fill model.seen_objects / model.owned_objects. Returns the number of requests sent."""
    users = model.user_identities()
    if len(users) < 2:
        return 0
    object_templates = {r.template for r in model.object_routes() if r.has_path_id}
    if not object_templates:
        return 0
    pages = listing_pages(model)
    sent = 0
    for ident in users:
        seen: Set[str] = set()
        for page in pages:
            if sent >= budget:
                break
            resp = await request_as(ctx, "GET", page, ident, cfg_headers)
            sent += 1
            if not _accessible(resp):
                continue
            for m in _HREF.finditer(resp.text[:300_000]):
                u = urljoin(page, m.group(1).strip()).split("?")[0]
                if _same_origin(u, model.origin) and template_of(urlsplit(u).path or "/") in object_templates:
                    seen.add(u)
        model.seen_objects[ident.name] = seen
    for ident in users:
        others: Set[str] = set()
        for other in users:
            if other is not ident:
                others |= model.seen_objects.get(other.name, set())
        owned = model.seen_objects.get(ident.name, set()) - others
        if owned:
            model.owned_objects[ident.name] = owned
            for u in owned:  # make sure the route has these concrete samples for the planner
                r = model.routes.get(template_of(urlsplit(u).path or "/"))
                if r is not None and u not in r.sample_urls and len(r.sample_urls) < 8:
                    r.sample_urls.append(u)
    return sent
