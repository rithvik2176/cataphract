"""Per-identity crawl: what each test identity is shown, and what it can open.

The scan itself crawls with one session, so a page only another role is linked to would never be found. Here the
identities crawl together: every page any of them is linked to is loaded once as each of them (read-only GETs through
the scan client). That gives, per route, who is shown a link to it, who can open it and who is refused.

It is also how object ownership is learned. Black-box, an object every signed-in user can open looks exactly like an
IDOR unless you know whose object it is. A link shown to exactly one non-administrative identity is evidence that the
object belongs to it, but only because the others loaded the same pages and were not shown it: a page one of them could
not load proves nothing, and neither does a page the budget did not reach. That is why a page is loaded as every
identity or not at all.
"""
from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Sequence, Set, Tuple
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from bs4 import BeautifulSoup

from ..crawler import LOGOUT, SKIP_EXT, clean_url
from .model import Access, ApplicationModel, _route_for, template_of
from .probes import _accessible, _looks_like_login, request_as

MAX_LIST_PAGES = 8
MAX_PAGES = 60
MAX_PER_ROUTE = 2          # query variants of one route
# An administrator's pages hold links that act on GET (approve, disable, impersonate). Any whole word below, in the path
# or the query, keeps the crawl away from a link; the crawler's own log-out and delete filter applies as well.
_ACTS = re.compile(r"(?:^|[^a-z])(?:activate|deactivate|enable|disable|approve|reject|cancel|reset|revoke|purge|clear|ban|unban|suspend|"
                   r"restore|archive|publish|unpublish|unsubscribe|subscribe|confirm|accept|decline|pay|refund|charge|send|resend|run|"
                   r"execute|stop|restart|install|uninstall|impersonate|switch|sudo|toggle|promote|demote|lock|unlock|kill|flush|"
                   r"regenerate|rotate|import|sync|vote|like|add|create|update|edit|save|apply)(?:$|[^a-z])", re.I)


@dataclass
class CrawlResult:
    requests: int = 0
    pages: int = 0
    left: int = 0                              # discovered pages the budget or page limit did not reach
    new_routes: List[str] = field(default_factory=list)
    found: List = field(default_factory=list)  # (identity, url, response) on routes the scan's own crawl had not reached


def _same_origin(url: str, origin: str) -> bool:
    a, b = urlsplit(url), urlsplit(origin)
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)


def _safe(url: str) -> bool:
    """A link that is a page to read: not a file, a log-out or anything that looks like it acts when opened."""
    p = urlsplit(url)
    words = re.sub(r"([a-z])([A-Z])", r"\1 \2", unquote(f"{p.path} {p.query}"))
    return not (SKIP_EXT.search(p.path) or LOGOUT.search(url) or _ACTS.search(words))


def listing_pages(model: ApplicationModel) -> List[str]:
    """Pages without an object id in the path (home, lists, dashboards): where object links are shown."""
    out: List[str] = []
    for r in model.routes.values():
        if r.has_path_id:
            continue
        for u in r.sample_urls[:1]:
            if u not in out and _safe(u):
                out.append(u)
    out.sort(key=lambda u: (len(urlsplit(u).path), u))
    return out


MAX_JSON = 1_000_000
ID_KEYS = ("id", "_id", "uuid")
URL_KEYS = ("url", "href", "self", "link", "uri")


def _json_refs(resp, url: str) -> Set[str]:
    """Objects a JSON answer shows: a list of records with ids under a collection (/api/orders -> /api/orders/{id}), and
    addresses in url, href or self fields (the crawl keeps same-site ones). Single-page applications show their objects this way, not in links.
    A guessed address that doesn't exist is harmless: the owner must be able to open it before anything is concluded."""
    if len(resp.body or b"") > MAX_JSON:
        return set()
    try:
        data = json.loads(resp.text)
    except ValueError:
        return set()
    base = url.split("?")[0].rstrip("/")
    out: Set[str] = set()
    items = data if isinstance(data, list) else next((v for v in data.values() if isinstance(v, list)), []) if isinstance(data, dict) else []
    if not template_of(urlsplit(base).path).endswith("{id}"):          # a collection, not one record
        for it in items[:100]:
            key = next((k for k in ID_KEYS if isinstance(it, dict) and isinstance(it.get(k), (int, str)) and not isinstance(it.get(k), bool)), None)
            if key is not None and re.fullmatch(r"[\w-]{1,64}", str(it[key])):
                out.add(f"{base}/{it[key]}")
    stack, seen = [(data, 0)], 0
    while stack and seen < 2000:
        node, depth = stack.pop()
        seen += 1
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str) and k.lower() in URL_KEYS and (v.startswith("/") and not v.startswith("//") or v.startswith(("http://", "https://"))):
                    try:
                        out.add(clean_url(urljoin(url, v)))
                    except ValueError:
                        pass
                elif isinstance(v, (dict, list)) and depth < 4:
                    stack.append((v, depth + 1))
        elif isinstance(node, list) and depth < 4:
            stack.extend((v, depth + 1) for v in node[:100])
    return out


def _links(resp, url: str) -> Tuple[Set[str], Set[str]]:
    """(links a user could click, every URL the page refers to)."""
    if resp.status in (301, 302, 303, 307, 308):
        to = resp.headers.get("location")
        found = {clean_url(urljoin(url, to))} if to else set()
        return found, found
    if "json" in resp.content_type:
        refs = _json_refs(resp, url)
        return set(), refs
    if not resp.is_html:
        return set(), set()
    try:
        soup = BeautifulSoup(resp.text[:600_000], "html.parser")
    except Exception:
        return set(), set()
    bt = soup.find("base", href=True)
    base = urljoin(url, bt["href"]) if bt else url
    nav: Set[str] = set()
    refs: Set[str] = set()
    for tag, attr, into in (("a", "href", nav), ("area", "href", nav), ("iframe", "src", nav), ("frame", "src", nav),
                            ("form", "action", refs), ("img", "src", refs)):
        for el in soup.find_all(tag):
            v = (el.get(attr) or "").strip()
            if v and not v.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                try:
                    into.add(clean_url(urljoin(base, v)))
                except ValueError:
                    pass
    return nav, nav | refs


async def crawl_as_identities(ctx, model: ApplicationModel, cfg_headers: Dict[str, str], budget: int,
                              seeds: Sequence[str] = ()) -> CrawlResult:
    """Fill model.access, model.seen_objects and model.owned_objects, and add the routes the identities reach.
    `seeds`: pages to load even when no identity is linked to them (declared in access rules)."""
    res = CrawlResult()
    idents = model.non_anon_identities()
    if not idents:
        return res
    known = set(model.routes)
    robots = (getattr(ctx.scan, "site_summary", None) or {}).get("robots_disallow") or []
    robots = [d for d in robots if d] if getattr(ctx.cfg, "respect_robots", False) else []
    listing = listing_pages(model)
    # Listing pages first (ownership evidence), then pages the scan's own crawl never saw, then the rest it did see.
    declared = [u for u in seeds if _safe(u)]
    first: Deque[str] = deque(dict.fromkeys((listing[:MAX_LIST_PAGES] or [model.origin + "/"]) + declared))
    fresh: Deque[str] = deque()
    rest: Deque[str] = deque(u for u in listing[MAX_LIST_PAGES:] if u not in first)
    queued: Set[str] = set(first) | set(rest)
    per_route: Dict[str, int] = {}
    shown_on: Dict[str, Dict[str, Set[str]]] = {i.name: {} for i in idents}     # identity -> object URL -> pages it was on
    unloaded: Dict[str, Set[str]] = {i.name: set() for i in idents}             # pages that gave this identity no answer

    def queue(url: str):
        if url in queued or not _same_origin(url, model.origin) or not _safe(url):
            return
        if any(urlsplit(url).path.startswith(d) for d in robots):
            return
        queued.add(url)
        tmpl = template_of(urlsplit(url).path or "/")
        if per_route.get(tmpl, 0) >= (1 if "{id}" in tmpl else MAX_PER_ROUTE):
            return
        per_route[tmpl] = per_route.get(tmpl, 0) + 1
        (rest if tmpl in known else fresh).append(url)

    while (first or fresh or rest) and res.pages < MAX_PAGES and res.requests + len(idents) <= budget:
        page = (first or fresh or rest).popleft()
        replies = await ctx.gather([request_as(ctx, "GET", page, i, cfg_headers) for i in idents])
        res.requests += len(idents)
        res.pages += 1
        tmpl = template_of(urlsplit(page).path or "/")
        for ident, resp in zip(idents, replies):
            if resp is None or resp.status == 429 or resp.status >= 500:
                unloaded[ident.name].add(page)
                continue
            access = model.access.setdefault(tmpl, Access())
            access.answered.add(ident.name)
            if resp.status in (401, 403):
                access.refused.setdefault(ident.name, resp.status)
                continue
            if resp.status not in (301, 302, 303, 307, 308):
                if not _accessible(resp):
                    continue
                access.opened.add(ident.name)
                access.url = access.url or page
                if tmpl not in known and len(res.found) < MAX_PAGES:
                    res.found.append((ident.name, page, resp))      # for identity_inputs.py
                r = _route_for(model, page)
                r.methods.add("GET")
                r.params |= {k for k, _ in parse_qsl(urlsplit(page).query, keep_blank_values=True)}
            nav, refs = _links(resp, page)
            for u in sorted(refs):
                if not _same_origin(u, model.origin) or not _safe(u):
                    continue
                bare = u.split("?")[0]
                t = template_of(urlsplit(bare).path or "/")
                if "{id}" in t:
                    shown_on[ident.name].setdefault(bare, set()).add(page)
                if u in nav and not _looks_like_login(resp):
                    model.access.setdefault(t, Access()).shown.add(ident.name)
            for u in sorted(nav):
                queue(u)
    res.left = len(first) + len(fresh) + len(rest)
    # Routes only linked to, never opened by anyone, say nothing about access.
    model.access = {t: a for t, a in model.access.items() if a.opened or a.refused}

    users = model.user_identities()
    for ident in users:
        model.seen_objects[ident.name] = set(shown_on[ident.name])
    if len(users) > 1:
        for ident in users:
            others = [o for o in users if o is not ident]
            owned = {u for u, pages in shown_on[ident.name].items()
                     if not any(u in shown_on[o.name] or pages & unloaded[o.name] for o in others)}
            if owned:
                model.owned_objects[ident.name] = owned
                for u in sorted(owned):        # the planner needs these concrete URLs
                    r = _route_for(model, u)
                    r.methods.add("GET")
    model.resources = [r.template for r in model.object_routes()]
    res.new_routes = sorted(set(model.routes) - known)
    return res
