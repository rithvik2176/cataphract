"""Shared check infrastructure: scan context, probing helpers, injection points."""
from __future__ import annotations

import asyncio
import difflib
import re
import secrets
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from ..models import CONFIRMED, INFORMATIONAL, NOT_ASSESSABLE, POTENTIAL, Finding
from ..net import BudgetExceeded, Resp, ScanCancelled, TargetError
from ..risk import V, cvss3_score, severity_from_score

__all__ = ["Check", "ScanContext", "CONFIRMED", "POTENTIAL", "NOT_ASSESSABLE", "INFORMATIONAL", "V",
           "InjectionPoint", "similarity", "rand_token"]


def rand_token(n: int = 6) -> str:
    return secrets.token_hex(n // 2 + 1)[:n]


def _norm(t: str) -> str:
    t = re.sub(r"<script[\s\S]*?</script>", " ", t[:60000], flags=re.I)
    t = re.sub(r"\s+", " ", t)
    return t[:6000]


def similarity(a: str, b: str) -> float:
    a, b = _norm(a), _norm(b)
    if not a and not b:
        return 1.0
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    if sm.real_quick_ratio() < 0.5:
        return sm.real_quick_ratio()
    return sm.ratio()


class Check:
    id = "A00"
    name = ""
    title = ""
    description = ""
    tests: List[str] = []
    not_assessable: List[str] = []

    async def run(self, ctx: "ScanContext"):  # pragma: no cover - interface
        raise NotImplementedError


@dataclass
class InjectionPoint:
    method: str
    url: str
    params: Dict[str, str]
    param: str
    source: str
    enctype: str = "application/x-www-form-urlencoded"

    @property
    def key(self):
        return (self.method, self.url, self.param)

    def label(self):
        return f"{self.method} {self.url} [{self.param}]"


TOKEN_NAMES = re.compile(r"csrf|xsrf|token|nonce|authenticity|__requestverification|_wpnonce|captcha|viewstate|eventvalidation", re.I)
SKIP_TYPES = {"submit", "button", "image", "reset", "file"}


def default_value(inp: Dict) -> str:
    t, v, n = inp.get("type", "text"), inp.get("value"), inp.get("name", "").lower()
    if v not in (None, "") and t in ("hidden", "submit", "checkbox", "radio", "select"):
        return v
    if t == "email" or "mail" in n:
        return "owaspscan@example.com"
    if t == "number" or n in ("id", "qty", "quantity", "page"):
        return v or "1"
    if t == "password":
        return "OwaspScan#Test1"
    if t in ("tel",):
        return "5550100"
    if t == "url":
        return "https://example.com"
    if t == "checkbox":
        return "on"
    return v or "test"


class ScanContext:
    def __init__(self, scan, client, cfg, target_url: str):
        self.scan = scan
        self.client = client
        self.cfg = cfg
        self.target_url = target_url
        sp = urlsplit(target_url)
        self.scheme = sp.scheme
        self.host = sp.hostname
        self.origin = urlunsplit((sp.scheme, sp.netloc, "", "", ""))
        self.is_https = sp.scheme == "https"
        self.site = None
        self.baseline: Optional[Resp] = None
        self.soft404: List[Resp] = []
        self.findings: Dict[Tuple, Finding] = {}
        self.passive_hits: Dict[Tuple[str, str], Dict] = {}
        self.canaries: Dict[str, InjectionPoint] = {}
        self.shared: Dict = {}
        self.current_module: str = ""

    def feature(self, capability: str) -> bool:
        """Plan-gated depth inside a module (scan_gate puts the org's granted features in scan.meta).
        An org-owned scan without that list gets nothing (fail closed); only scans that belong to no
        organisation (unit tests, self-hosted tooling) get everything."""
        f = (getattr(self.scan, "meta", None) or {}).get("features")
        if f is None:
            return not getattr(self.scan, "org_id", "")
        return capability in f

    # -- logging / findings --------------------------------------------------
    def log(self, msg: str, level: str = "info"):
        self.scan.log(msg, level, module=self.current_module)

    def add(self, *, check_id: str, owasp: str, title: str, status: str, description: str,
            severity: Optional[str] = None, vector: str = "", confidence: str = "firm",
            impact: str = "", remediation: str = "", url: str = "", parameter: str = "",
            cwe: str = "", references: Optional[List[str]] = None, evidence: Optional[Dict] = None,
            dedupe: str = "url") -> Finding:
        score = cvss3_score(vector) if vector else None
        if score is not None:
            severity = severity_from_score(score)  # keep severity consistent with CVSS
        elif severity is None:
            severity = "info"
        if status in (NOT_ASSESSABLE, INFORMATIONAL) and vector == "":
            score = None
        key = (check_id, url if dedupe == "url" else "", parameter if dedupe == "url" else "")
        if dedupe == "site":
            key = (check_id,)
        existing = self.findings.get(key)
        if existing:
            if url and url != existing.url and url not in existing.affected and len(existing.affected) < 100:
                existing.affected.append(url)
            return existing
        f = Finding(check_id=check_id, owasp=owasp, title=title, severity=severity, status=status,
                    confidence=confidence, description=description, impact=impact,
                    remediation=remediation, url=url, parameter=parameter, cwe=cwe,
                    cvss_vector=vector, cvss_score=score, references=references or [],
                    evidence=evidence or {})
        if url:
            f.affected.append(url)
        import hashlib
        # Site-wide findings are keyed by check only: their sample URL can differ between scans.
        basis = f"{check_id}|site" if dedupe == "site" else f"{check_id}|{urlsplit(url).path if url else ''}|{parameter}"
        f.fingerprint = hashlib.sha1(basis.encode()).hexdigest()[:16]
        self.findings[key] = f
        self.scan.on_finding(f)
        return f

    # -- HTTP helpers --------------------------------------------------------
    async def req(self, method: str, url: str, **kw) -> Optional[Resp]:
        try:
            return await self.client.request(method, url, **kw)
        except (ScanCancelled, BudgetExceeded):
            raise
        except (httpx.HTTPError, TargetError, ValueError) as e:
            self.scan.log(f"{method} {url} failed: {type(e).__name__}", "debug", module=self.current_module)
            return None

    async def get(self, url: str, **kw) -> Optional[Resp]:
        return await self.req("GET", url, **kw)

    async def gather(self, coros):
        results = await asyncio.gather(*coros, return_exceptions=True)
        for r in results:
            if isinstance(r, (ScanCancelled, BudgetExceeded)):
                raise r
        out = []
        for r in results:
            if isinstance(r, Exception):
                self.scan.log(f"subtask error: {type(r).__name__}: {r}", "warn", module=self.current_module)
                out.append(None)
            else:
                out.append(r)
        return out

    def url(self, path: str) -> str:
        return self.origin + (path if path.startswith("/") else "/" + path)

    def is_soft404(self, r: Resp) -> bool:
        if r.status != 200:
            return False
        for b in self.soft404:
            if b.status == 200 and similarity(b.text, r.text) > 0.88:
                return True
            if b.status == 200 and b.history and r.history and b.url == r.url:
                return True
        return False

    def session_headers(self) -> Dict[str, str]:
        """The scan's session headers: pasted ones (custom_headers) plus a recorded sign-in's token (login.py)."""
        return {**(getattr(self.cfg, "custom_headers", None) or {}), **(getattr(self.client, "auth_headers", None) or {})}

    def anonymous(self) -> Dict:
        """Request options that leave the scan's session out (pasted headers, a recorded sign-in's token and cookies),
        for checks that report something as reachable "without authentication". Empty for scans without a session."""
        keys = self.session_headers()
        if not keys and not getattr(self.cfg, "login", None):
            return {}
        return {"send_cookies": False, "headers": {k: None for k in keys}}

    async def probe(self, path: str, validator: Optional[Callable[[Resp], bool]] = None,
                    anonymous: bool = False) -> Tuple[str, Optional[Resp]]:
        """Return (state, resp) where state is confirmed|likely|protected|absent. `anonymous` sends no session."""
        r = await self.get(self.url(path), follow_redirects=False, max_body=300_000, **(self.anonymous() if anonymous else {}))
        if r is None:
            return "absent", None
        if r.status in (401, 403):
            return "protected", r
        if r.status in (301, 302, 303, 307, 308):
            loc = r.h("location").lower()
            if any(x in loc for x in ("login", "signin", "auth", "sso")):
                return "protected", r
            return "absent", r
        if r.status != 200 or not r.body:
            return "absent", r
        if validator is not None:
            try:
                return ("confirmed" if validator(r) else "absent"), r
            except Exception:
                return "absent", r
        if self.is_soft404(r):
            return "absent", r
        return "likely", r

    # -- injection points ----------------------------------------------------
    def injection_points(self, include_post: Optional[bool] = None) -> List[InjectionPoint]:
        if "points" in self.shared and include_post is None:
            return self.shared["points"]
        include_post = self.cfg.submit_forms if include_post is None else include_post
        pts: Dict[Tuple, InjectionPoint] = {}
        site = self.site
        for u in site.param_urls:
            sp = urlsplit(u)
            base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
            params = dict(parse_qsl(sp.query, keep_blank_values=True))
            for p in params:
                ip = InjectionPoint("GET", base, params, p, "query")
                pts.setdefault(ip.key, ip)
        for f in site.forms:
            if (urlsplit(f.action).hostname or "") != self.host:
                continue
            if f.method == "POST" and not include_post:
                continue
            if "multipart" in f.enctype:
                continue
            params = {i["name"]: default_value(i) for i in f.inputs if i.get("type") != "file"}
            for i in f.inputs:
                if i.get("type") in SKIP_TYPES or TOKEN_NAMES.search(i["name"]):
                    continue
                ip = InjectionPoint(f.method, f.action.split("?")[0] if f.method == "POST" else f.action.split("?")[0],
                                    params, i["name"], "form", f.enctype)
                pts.setdefault(ip.key, ip)
        out = list(pts.values())[: self.cfg.max_injection_points]
        self.shared["points"] = out
        return out

    async def send(self, pt: InjectionPoint, value: str, **kw) -> Optional[Resp]:
        params = dict(pt.params)
        params[pt.param] = value
        if pt.method == "GET":
            return await self.get(pt.url + "?" + urlencode(params), **kw)
        return await self.req("POST", pt.url, content=urlencode(params),
                              headers={"Content-Type": "application/x-www-form-urlencoded"}, **kw)
