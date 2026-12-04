"""Same-origin web crawler that builds a site model for the checks."""
from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup

from .net import BudgetExceeded, Resp, ScanCancelled, TargetError

SKIP_EXT = re.compile(
    r"\.(?:png|jpe?g|gif|webp|svg|ico|bmp|tiff?|woff2?|ttf|eot|otf|mp[34]|m4a|avi|mov|webm|ogg|wav|flac|"
    r"pdf|docx?|xlsx?|pptx?|zip|rar|7z|gz|tgz|bz2|xz|tar|exe|msi|dmg|apk|iso|bin|css|map)$", re.I)
LOGOUT = re.compile(r"log[-_]?out|sign[-_]?out|logoff|/exit\b|delete|remove|destroy", re.I)
JS_ENDPOINT = re.compile(r"""["'`]((?:https?://[^"'`\s<>]+)?/(?:api|v\d+|graphql|rest|ajax|rpc|json)(?:[/?][^"'`\s<>]{0,200})?)["'`]""", re.I)


@dataclass
class Form:
    page_url: str
    action: str
    method: str
    enctype: str
    inputs: List[Dict]
    html: str

    @property
    def has_password(self) -> bool:
        return any(i.get("type") == "password" for i in self.inputs)

    @property
    def key(self):
        return (self.method, self.action.split("?")[0], tuple(sorted(i["name"] for i in self.inputs if i.get("name"))))

    def to_dict(self):
        return {"page_url": self.page_url, "action": self.action, "method": self.method,
                "enctype": self.enctype, "inputs": self.inputs, "has_password": self.has_password}


@dataclass
class Script:
    src: Optional[str]
    page: str
    integrity: Optional[str] = None
    crossorigin: Optional[str] = None
    inline: bool = False
    content: str = ""
    kind: str = "script"  # script | stylesheet


@dataclass
class Page:
    url: str
    depth: int
    resp: Resp
    title: str = ""
    links: List[str] = field(default_factory=list)


@dataclass
class SiteMap:
    start_url: str
    pages: Dict[str, Page] = field(default_factory=dict)
    forms: List[Form] = field(default_factory=list)
    scripts: List[Script] = field(default_factory=list)
    endpoints: Dict[str, Set[str]] = field(default_factory=dict)  # base url -> param names
    param_urls: List[str] = field(default_factory=list)
    js_endpoints: Set[str] = field(default_factory=set)
    resource_dirs: Set[str] = field(default_factory=set)
    external_links: Set[str] = field(default_factory=set)
    downloads: Set[str] = field(default_factory=set)
    generators: Set[str] = field(default_factory=set)
    robots_disallow: List[str] = field(default_factory=list)
    iframes: List[Dict] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def summary(self):
        return {
            "pages": [{"url": p.url, "status": p.resp.status, "title": p.title, "depth": p.depth,
                       "content_type": p.resp.content_type} for p in self.pages.values()],
            "forms": [f.to_dict() for f in self.forms],
            "scripts": [{"src": s.src, "page": s.page, "integrity": bool(s.integrity), "inline": s.inline,
                         "kind": s.kind} for s in self.scripts if not s.inline],
            "inline_scripts": sum(1 for s in self.scripts if s.inline),
            "endpoints": [{"url": k, "params": sorted(v)} for k, v in self.endpoints.items()],
            "js_endpoints": sorted(self.js_endpoints)[:200],
            "external_links": sorted(self.external_links)[:200],
            "generators": sorted(self.generators),
            "robots_disallow": self.robots_disallow[:100],
        }


def same_site(url: str, host: str) -> bool:
    return (urlsplit(url).hostname or "") == host


def clean_url(url: str) -> str:
    url, _ = urldefrag(url)
    p = urlsplit(url)
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, ""))


class Crawler:
    def __init__(self, ctx):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.client = ctx.client
        self.start = ctx.target_url
        self.host = urlsplit(self.start).hostname
        self.site = SiteMap(start_url=self.start)
        self.seen: Set[str] = set()
        self.shapes: Dict[str, int] = {}
        self.form_keys: Set = set()
        self.script_srcs: Set[str] = set()
        self._script_counts: Dict[str, int] = {}

    def _shape(self, url: str) -> str:
        p = urlsplit(url)
        names = sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)})
        return p.path + "?" + "&".join(names)

    def _accept(self, url: str) -> bool:
        if not url.startswith(("http://", "https://")):
            return False
        if not same_site(url, self.host):
            return False
        if SKIP_EXT.search(urlsplit(url).path):
            return False
        if LOGOUT.search(url):
            return False
        if self.cfg.respect_robots:
            path = urlsplit(url).path
            if any(d and path.startswith(d) for d in self.site.robots_disallow):
                return False
        shape = self._shape(url)
        if self.shapes.get(shape, 0) >= 3:
            return False
        return url not in self.seen

    async def _seed_robots(self) -> List[str]:
        seeds = []
        origin = self.ctx.origin
        try:
            r = await self.client.request("GET", origin + "/robots.txt")
            if r.status == 200 and "text" in (r.content_type or "text"):
                for line in r.text.splitlines()[:500]:
                    k, _, v = line.partition(":")
                    k, v = k.strip().lower(), v.split("#")[0].strip()
                    if k == "disallow" and v:
                        self.site.robots_disallow.append(v)
                    elif k == "sitemap" and v:
                        seeds.append(v)
        except (httpx.HTTPError, TargetError):
            pass
        sm_urls = seeds or [origin + "/sitemap.xml"]
        out = []
        for sm in sm_urls[:2]:
            if not same_site(sm, self.host):
                continue
            try:
                r = await self.client.request("GET", sm)
                if r.status == 200 and "<loc>" in r.text:
                    out += re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:40]
            except (httpx.HTTPError, TargetError):
                pass
        return out

    async def run(self, progress=None) -> SiteMap:
        start = clean_url(self.start)
        frontier = [(start, 0)]
        try:
            for u in await self._seed_robots():
                u = clean_url(u)
                if self._accept(u):
                    frontier.append((u, 1))
        except (BudgetExceeded, ScanCancelled):
            raise
        while frontier and len(self.site.pages) < self.cfg.max_pages:
            batch = []
            rest = []
            for u, d in frontier:
                if len(batch) + len(self.site.pages) >= self.cfg.max_pages:
                    rest.append((u, d))
                    continue
                if u in self.seen:
                    continue
                self.seen.add(u)
                sh = self._shape(u)
                self.shapes[sh] = self.shapes.get(sh, 0) + 1
                batch.append((u, d))
            frontier = []
            if not batch:
                break
            results = await asyncio.gather(*(self._fetch(u, d) for u, d in batch), return_exceptions=True)
            for res in results:
                if isinstance(res, (ScanCancelled, BudgetExceeded)):
                    raise res
                if isinstance(res, Exception) or not res:
                    continue
                for link, depth in res:
                    if depth <= self.cfg.max_depth and self._accept(link):
                        frontier.append((link, depth))
            frontier = rest + frontier
            if progress:
                progress(len(self.site.pages), self.cfg.max_pages)
        await self._fetch_scripts()
        return self.site

    async def _fetch(self, url: str, depth: int):
        try:
            r = await self.client.request("GET", url)
        except (httpx.HTTPError, TargetError) as e:
            self.site.errors.append(f"{url}: {type(e).__name__}")
            return []
        self._record_params(url)
        final = clean_url(r.url)
        if not same_site(final, self.host):
            return []
        page = Page(url=final, depth=depth, resp=r)
        self.site.pages[final] = page
        self.seen.add(final)
        self._record_params(final)
        if not r.is_html:
            return []
        return self._parse(page)

    def _record_params(self, url: str):
        p = urlsplit(url)
        base = urlunsplit((p.scheme, p.netloc, p.path, "", ""))
        names = {k for k, _ in parse_qsl(p.query, keep_blank_values=True)}
        self.site.endpoints.setdefault(base, set()).update(names)
        if names and url not in self.site.param_urls:
            self.site.param_urls.append(url)

    def _parse(self, page: Page):
        html = page.resp.text
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return []
        base = page.url
        bt = soup.find("base", href=True)
        if bt:
            base = urljoin(page.url, bt["href"])
        if soup.title and soup.title.string:
            page.title = soup.title.string.strip()[:200]
        out = []
        for tag, attr in (("a", "href"), ("area", "href"), ("frame", "src"), ("iframe", "src"), ("link", "href")):
            for el in soup.find_all(tag):
                v = el.get(attr)
                if not v or v.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                    continue
                u = clean_url(urljoin(base, v.strip()))
                if tag == "link":
                    rel = " ".join(el.get("rel", [])).lower()
                    if "stylesheet" in rel:
                        self._add_script(Script(src=u, page=page.url, integrity=el.get("integrity"),
                                                crossorigin=el.get("crossorigin"), kind="stylesheet"))
                        self._add_dir(u)
                    continue
                if tag == "iframe":
                    self.site.iframes.append({"src": u, "page": page.url, "sandbox": el.get("sandbox")})
                if re.search(r"\.(?:exe|msi|dmg|pkg|apk|deb|rpm|appimage|jar)$", urlsplit(u).path, re.I):
                    self.site.downloads.add(u)
                if same_site(u, self.host):
                    page.links.append(u)
                    out.append((u, page.depth + 1))
                else:
                    self.site.external_links.add(u)
        for el in soup.find_all(["img", "source", "video", "audio"]):
            v = el.get("src")
            if v:
                self._add_dir(clean_url(urljoin(base, v)))
        for el in soup.find_all("script"):
            src = el.get("src")
            if src:
                u = clean_url(urljoin(base, src.strip()))
                self._add_script(Script(src=u, page=page.url, integrity=el.get("integrity"),
                                        crossorigin=el.get("crossorigin")))
                self._add_dir(u)
            else:
                content = el.string or el.get_text() or ""
                if content.strip():
                    self.site.scripts.append(Script(src=None, page=page.url, inline=True, content=content[:200000]))
                    self._js_endpoints(content, base)
        for m in soup.find_all("meta"):
            if (m.get("name") or "").lower() == "generator" and m.get("content"):
                self.site.generators.add(m["content"].strip()[:120])
        for f in soup.find_all("form"):
            action = clean_url(urljoin(base, f.get("action") or page.url))
            method = (f.get("method") or "GET").upper()
            if method not in ("GET", "POST"):
                method = "GET"
            inputs = []
            for i in f.find_all(["input", "textarea", "select", "button"]):
                name = i.get("name")
                if not name:
                    continue
                itype = (i.get("type") or ("textarea" if i.name == "textarea" else "select" if i.name == "select" else "text")).lower()
                if i.name == "button":
                    itype = "submit"
                val = i.get("value")
                if i.name == "select":
                    opt = i.find("option")
                    val = (opt.get("value") if opt else None) or (opt.get_text(strip=True) if opt else "")
                inputs.append({"name": name, "type": itype, "value": val,
                               "autocomplete": i.get("autocomplete") or f.get("autocomplete")})
            form = Form(page_url=page.url, action=action, method=method,
                        enctype=(f.get("enctype") or "application/x-www-form-urlencoded").lower(),
                        inputs=inputs, html=str(f)[:3000])
            if form.key not in self.form_keys:
                self.form_keys.add(form.key)
                self.site.forms.append(form)
            if method == "GET" and same_site(action, self.host):
                self.site.endpoints.setdefault(action.split("?")[0], set()).update(
                    i["name"] for i in inputs if i["type"] not in ("submit", "button", "image", "reset"))
        self._js_endpoints(html, base, only_attrs=True)
        return out

    def _js_endpoints(self, text: str, base: str, only_attrs: bool = False):
        if only_attrs:
            return
        for m in JS_ENDPOINT.finditer(text[:300000]):
            u = clean_url(urljoin(base, m.group(1)))
            if same_site(u, self.host) and "${" not in u and "{" not in u:
                self.site.js_endpoints.add(u)

    def _add_script(self, s: Script):
        # Keep up to three records per external script (one per page, for SRI reporting); count in O(1).
        if s.src:
            n = self._script_counts.get(s.src, 0)
            if n >= 3:
                return
            self._script_counts[s.src] = n + 1
        self.script_srcs.add(s.src)
        self.site.scripts.append(s)

    def _add_dir(self, url: str):
        if not same_site(url, self.host):
            return
        p = urlsplit(url)
        path = p.path.rsplit("/", 1)[0] + "/"
        if path != "/" and len(self.site.resource_dirs) < 60:
            self.site.resource_dirs.add(urlunsplit((p.scheme, p.netloc, path, "", "")))

    async def _fetch_scripts(self):
        uniq, order = {}, []
        for s in self.site.scripts:
            if s.src and s.kind == "script" and s.src not in uniq:
                uniq[s.src] = None
                order.append(s.src)
        order = order[:30]

        async def get(src):
            try:
                r = await self.client.request("GET", src, max_body=800_000, send_cookies=same_site(src, self.host))
                if r.status == 200:
                    uniq[src] = r.text
            except (httpx.HTTPError, TargetError):
                pass

        await asyncio.gather(*(get(s) for s in order), return_exceptions=False)
        for s in self.site.scripts:
            if s.src and uniq.get(s.src):
                s.content = uniq[s.src]
        for src, body in uniq.items():
            if body and same_site(src, self.host):
                self._js_endpoints(body, src)
