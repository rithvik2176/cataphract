"""Injection tests on inputs that only a test identity can reach.

The scan's own crawl sees what its own session sees. Crawling as each identity (simulation/recon.py) finds pages it
never reached, such as an administrator's reports. Their links and forms had only authorization tests. This takes the
pages on routes the scan's own crawl did not reach, collects their query parameters and forms the way the crawler does,
and runs the injection module's per-input tests on them as the identity that found them: reflected XSS, error- and
boolean-based SQL injection, NoSQL operators, command and template canaries, and CRLF.

The tests are the same as the scan's, under the same rules: nothing is sent when the scan sends no payloads, forms that
POST are submitted only when the scan submits forms, and every request counts against the scan's budget. A finding
says which identity found it. A retest can't reproduce such a finding, because retests carry no identity.
"""
from __future__ import annotations

from typing import Dict, List

from .checks.base import ScanContext
from .crawler import Crawler, Page
from .identity_login import _client
from .simulation.recon import _safe

MAX_POINTS = 20                      # inputs per scan, across identities: these tests send about a dozen requests each

class IdentityContext(ScanContext):
    """The scan's context, seen through one identity's session. Findings go to the scan's own list."""

    def __init__(self, ctx: ScanContext, ident, client):
        super().__init__(ctx.scan, client, ctx.cfg, ctx.target_url)
        self.ident = ident
        self.baseline, self.soft404, self.findings = ctx.baseline, ctx.soft404, ctx.findings
        self.current_module = "A05"

    def session_headers(self) -> Dict[str, str]:
        return dict(self.ident.headers)

    def add(self, **kw):
        role = f" ({self.ident.role})" if self.ident.role else ""
        kw["description"] = (kw.get("description") or "") + (f" Found signed in as the test identity '{self.ident.name}'{role}, on a page the "
                                                             "scan's own session did not reach.")
        kw["evidence"] = {**(kw.get("evidence") or {}), "identity": self.ident.name}
        return super().add(**kw)

async def run(ctx: ScanContext, identities: List, pages: List) -> Dict:
    """`pages`: (identity name, url, response) for pages only identities reached. Returns what was tested."""
    from .checks.a05_injection import A05
    out = {"identities": {}, "points": 0, "findings": 0}
    if not pages or ctx.cfg.max_injection_points <= 0:
        return out
    seen = {p.key for p in ctx.injection_points()}
    before = len(ctx.findings)
    by_name = {i.name: i for i in identities if i.headers}
    left = min(MAX_POINTS, ctx.cfg.max_injection_points)
    check = A05()
    for name, ident in by_name.items():
        mine = [(u, r) for n, u, r in pages if n == name]
        if not mine or left <= 0:
            continue
        live = getattr(ident, "live", None)
        client = live.client if live is not None else _client(ctx.client, ctx.target_url, ctx.cfg, ident.headers)
        try:
            view = IdentityContext(ctx, ident, client)
            crawler = Crawler(view)
            for url, resp in mine:
                crawler._record_params(url)
                if resp.is_html:
                    page = Page(url=url, depth=1, resp=resp)
                    crawler._parse(page)
                    for link in page.links:          # inputs in links, as long as following the link only reads
                        if _safe(link):
                            crawler._record_params(link)
            view.site = crawler.site
            points = [p for p in view.injection_points() if p.key not in seen][:left]
            seen |= {p.key for p in points}
            left -= len(points)
            out["identities"][name] = len(points)
            out["points"] += len(points)
            if points:
                ctx.log(f"Testing {len(points)} input(s) only '{name}' can reach", "info")
            for i in range(0, len(points), 4):
                await view.gather([check.test_point(view, p) for p in points[i:i + 4]])
        finally:
            if live is None:
                await client.close()
    out["findings"] = len(ctx.findings) - before
    return out
