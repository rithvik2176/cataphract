"""Network layer: URL validation, SSRF protection and a budgeted HTTP client.

SSRF defences
-------------
* Only http/https URLs, no embedded credentials.
* Every hostname is resolved and *all* resolved addresses must be globally
  routable (no loopback, RFC1918, link-local / cloud metadata, CGNAT,
  multicast, reserved, IPv4-mapped / NAT64 / 6to4 tunnels to such addresses).
* The connection is pinned to the validated IP (the URL is rewritten to the
  IP and the original host is sent via the Host header + TLS SNI), which
  defeats DNS-rebinding between the check and the connection.
* Redirects are followed manually and every hop is re-validated.
"""
from __future__ import annotations

import asyncio
import http.cookiejar
import ipaddress
import socket
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from . import config

BLOCKED_HOSTS = {
    "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
    "metadata", "metadata.google.internal", "instance-data",
    "instance-data.ec2.internal", "kubernetes.default", "kubernetes.default.svc",
}
BLOCKED_SUFFIXES = (
    ".localhost", ".local", ".internal", ".intranet", ".lan", ".home.arpa",
    ".corp", ".svc", ".cluster.local",
)
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class TargetError(Exception):
    """Target failed validation (bad URL, unreachable, non-public address)."""


class BudgetExceeded(Exception):
    pass


class ScanCancelled(Exception):
    pass


def _unwrap_ip(ip):
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip in NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.sixtofour:
            return ip.sixtofour
        if ip.teredo:
            return ip.teredo[1]
    return ip


def ip_allowed(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return False
    ip = _unwrap_ip(ip)
    if ip.is_multicast or ip.is_unspecified:
        return False
    # Link-local (169.254.0.0/16, fe80::/10) hosts cloud metadata services - never
    # reachable, even when private networks are allowed for lab scanning.
    if ip.is_link_local:
        return False
    if config.ALLOW_PRIVATE:
        return True
    return ip.is_global


def host_allowed(host: str) -> bool:
    if config.ALLOW_PRIVATE:
        return True
    h = host.lower().rstrip(".")
    return h not in BLOCKED_HOSTS and not h.endswith(BLOCKED_SUFFIXES)


def normalize_target(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise TargetError("Target URL is empty")
    if len(raw) > 2048:
        raise TargetError("Target URL is too long")
    if any(c in raw for c in "\r\n\t ") :
        raise TargetError("Target URL contains whitespace")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise TargetError("Only http:// and https:// targets are supported")
    if parts.username or parts.password:
        raise TargetError("URLs with embedded credentials are not allowed")
    host = parts.hostname
    if not host:
        raise TargetError("Target URL has no hostname")
    try:
        port = parts.port
    except ValueError:
        raise TargetError("Invalid port")
    try:
        host_idna = host.encode("idna").decode("ascii") if not _is_ip(host) else host
    except UnicodeError:
        raise TargetError("Invalid hostname")
    netloc = f"[{host_idna}]" if ":" in host_idna else host_idna
    if port:
        netloc += f":{port}"
    return urlunsplit((parts.scheme.lower(), netloc.lower(), parts.path or "/", parts.query, ""))


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


async def resolve_host(host: str, port: int) -> List[str]:
    if _is_ip(host):
        return [host]
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=8
        )
    except (socket.gaierror, asyncio.TimeoutError, UnicodeError) as e:
        raise TargetError(f"DNS resolution failed for {host}: {e}")
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise TargetError(f"{host} did not resolve to any address")
    # Prefer IPv4: many hosts publish AAAA records that are not actually reachable.
    # (All addresses are still validated against the SSRF policy by callers.)
    return sorted(ips, key=lambda a: ":" in a)


async def validate_url(url: str) -> Dict:
    """Validate a URL for outbound access. Raises TargetError."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise TargetError(f"Blocked scheme: {parts.scheme}")
    host = parts.hostname or ""
    if not host_allowed(host):
        raise TargetError(f"Host '{host}' is an internal/reserved name and is blocked")
    port = parts.port or default_port(parts.scheme)
    ips = await resolve_host(host, port)
    bad = [ip for ip in ips if not ip_allowed(ip)]
    if bad:
        raise TargetError(
            f"{host} resolves to non-public address(es) {', '.join(bad)} - blocked by SSRF protection"
        )
    return {"url": url, "host": host, "port": port, "scheme": parts.scheme, "ips": ips}


class PolicyBlocked(httpx.ConnectError):
    """The SSRF policy refused the address. Looks like any connection failure to callers, but trying again is pointless."""


class PinnedTransport(httpx.AsyncHTTPTransport):
    """For integration clients (Jira, container registries): every request's host is resolved and checked against the
    SSRF policy, and the connection goes to the address that was checked, so DNS cannot be re-pointed at an internal
    address between the check and the connect. TLS still verifies the certificate against the real host name."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        try:
            info = await validate_url(str(url))
        except TargetError as e:  # surfaces like any connection failure, so callers' httpx error handling applies
            raise PolicyBlocked(f"Blocked by network policy: {e}", request=request) from e
        if not _is_ip(url.host):
            request.url = url.copy_with(host=info["ips"][0])  # the Host header keeps the name
            if url.scheme == "https":
                request.extensions = {**request.extensions, "sni_hostname": url.host}
        return await super().handle_async_request(request)


# ---------------------------------------------------------------------------
@dataclass
class Resp:
    url: str
    method: str
    status: int
    headers: httpx.Headers
    body: bytes
    elapsed: float
    req_headers: Dict[str, str]
    req_body: Optional[str] = None
    history: List[Tuple[int, str]] = field(default_factory=list)
    truncated: bool = False
    _text: Optional[str] = None

    @property
    def text(self) -> str:
        if self._text is None:
            enc = "utf-8"
            ct = self.headers.get("content-type", "")
            if "charset=" in ct.lower():
                enc = ct.lower().split("charset=")[-1].split(";")[0].strip() or "utf-8"
            try:
                self._text = self.body.decode(enc, errors="replace")
            except LookupError:
                self._text = self.body.decode("utf-8", errors="replace")
        return self._text

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        ct = self.content_type
        return "html" in ct or (not ct and self.text.lstrip()[:15].lower().startswith(("<!doctype", "<html")))

    def h(self, name: str, default: str = "") -> str:
        return self.headers.get(name, default)

    @property
    def set_cookies(self) -> List[str]:
        return self.headers.get_list("set-cookie")

    def evidence(self, highlight: Optional[str] = None, max_body: int = 1500) -> Dict:
        body = self.text
        snippet = body[:max_body]
        if highlight:
            idx = body.find(highlight)
            if idx >= 0:
                start = max(0, idx - max_body // 2)
                snippet = ("..." if start else "") + body[start:start + max_body] + "..."
        sp = urlsplit(self.url)
        path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
        req = f"{self.method} {path} HTTP/1.1\n" + "\n".join(
            f"{k}: {_mask_header(k, v)}" for k, v in self.req_headers.items()
        )
        if self.req_body:
            req += "\n\n" + self.req_body[:1500]
        resp = f"HTTP/1.1 {self.status}\n" + "\n".join(
            f"{k}: {v}" for k, v in self.headers.multi_items()
        )
        out = {"request": req, "response": resp, "snippet": snippet, "url": self.url}
        if highlight and highlight in body:
            out["match"] = highlight[:300]  # the indicator the reproduction pass looks for again
        if self.history:
            out["redirected_from"] = [u for _, u in self.history][:5]  # the request shown is not the one that was sent first
        return out


def _mask_header(k: str, v: str) -> str:
    if k.lower() in ("cookie", "authorization") and len(v) > 12:
        return v[:8] + "…[masked]"
    return v


def parse_set_cookie(raw: str) -> Dict:
    parts = [p.strip() for p in raw.split(";")]
    name, _, value = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return {"name": name.strip(), "value": value.strip(), "attrs": attrs, "raw": raw}


class SafeClient:
    """Budgeted, throttled, SSRF-safe HTTP client bound to one scan."""

    def __init__(self, target_url: str, cfg, cancel_event: asyncio.Event,
                 on_response: Optional[Callable[[Resp], None]] = None):
        self.cfg = cfg
        self.cancel = cancel_event
        tp = urlsplit(target_url)
        self.target_host = tp.hostname
        self.target_scheme = (tp.scheme or "http").lower()
        self.target_port = tp.port or default_port(self.target_scheme)
        self.sem = asyncio.Semaphore(cfg.concurrency)
        self.count = 0
        self.errors = 0
        self.max = cfg.max_requests
        self._dns: Dict[Tuple[str, int], List[str]] = {}
        self.cookies: Dict[str, str] = {}
        # Session headers set by a recorded sign-in (login.Session), e.g. a bearer token; sent like custom_headers.
        self.auth_headers: Dict[str, str] = {}
        self.session = None   # login.Session: signs in again when a response shows the session ended
        self.cookie_log: List[Tuple[str, str]] = []
        self.on_response = on_response
        self._next = 0.0
        self._lock = asyncio.Lock()
        # httpx keeps a cookie jar of its own and resends what it stored, even on requests that ask for no cookies (checks
        # comparing with and without the session). self.cookies is the only jar: httpx's stores nothing.
        self.http = httpx.AsyncClient(
            verify=False, timeout=cfg.timeout_s, follow_redirects=False,
            limits=httpx.Limits(max_connections=cfg.concurrency * 2, max_keepalive_connections=cfg.concurrency),
        )
        self.http.cookies.jar.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))

    async def close(self):
        await self.http.aclose()

    def remaining(self) -> int:
        return self.max - self.count

    async def _resolve(self, host: str, port: int) -> List[str]:
        key = (host, port)
        if key not in self._dns:
            if not host_allowed(host):
                raise TargetError(f"Blocked host {host}")
            ips = await resolve_host(host, port)
            bad = [ip for ip in ips if not ip_allowed(ip)]
            if bad:
                raise TargetError(f"{host} resolves to blocked address {bad[0]}")
            self._dns[key] = ips
        return self._dns[key]

    def credentialed(self, scheme: str, host: str, port: int) -> bool:
        """May the customer's session (custom headers, caller-supplied headers, cookie jar) be sent here?
        Only to the scanned origin itself. An http->https upgrade on the same host is allowed (the default HTTPS
        port, or the target's own port); a downgrade to http, another port, or any other host is not, so a
        redirect off the origin (SSO, outbound links, an open redirect) never carries the test session."""
        if host != self.target_host:
            return False
        if scheme == self.target_scheme:
            return port == self.target_port
        return self.target_scheme == "http" and scheme == "https" and port in (443, self.target_port)

    async def _throttle(self):
        if self.cfg.delay_ms <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = self._next - now
            self._next = max(now, self._next) + self.cfg.delay_ms / 1000.0
        if wait > 0:
            await asyncio.sleep(wait)

    async def request(self, method: str, url: str, *, headers: Optional[Dict[str, str]] = None,
                      content: Optional[bytes | str] = None, follow_redirects: bool = True,
                      max_redirects: int = 5, max_body: int = 2_000_000,
                      send_cookies: bool = True, _login: bool = False) -> Resp:
        """One request (following redirects). With a recorded sign-in attached, a response that shows the session ended
        signs the client in again and the request is sent once more; `_login` marks the sign-in's own requests."""
        s = self.session
        seen = s.generation if s else 0
        kw = dict(headers=headers, content=content, follow_redirects=follow_redirects, max_redirects=max_redirects,
                  max_body=max_body, send_cookies=send_cookies)
        resp = await self._request(method, url, **kw)
        if s is not None and not _login and s.carries_session(headers, send_cookies):
            why = s.signed_out(resp)
            if why and await s.recover(seen, resp.url, why):
                resp = await self._request(method, url, **kw)
        return resp

    async def _request(self, method: str, url: str, *, headers: Optional[Dict[str, str]] = None,
                       content: Optional[bytes | str] = None, follow_redirects: bool = True,
                       max_redirects: int = 5, max_body: int = 2_000_000,
                       send_cookies: bool = True) -> Resp:
        history: List[Tuple[int, str]] = []
        cur, m, body = url, method.upper(), content
        if isinstance(body, str):
            body = body.encode()
        for _ in range(max_redirects + 1):
            if self.cancel.is_set():
                raise ScanCancelled()
            if self.count >= self.max:
                raise BudgetExceeded()
            self.count += 1
            parts = urlsplit(cur)
            scheme = parts.scheme.lower()
            if scheme not in ("http", "https"):
                raise TargetError(f"Blocked scheme {scheme}")
            host = parts.hostname or ""
            port = parts.port or default_port(scheme)
            ips = await self._resolve(host, port)
            ip = ips[0]
            ip_host = f"[{ip}]" if ":" in ip else ip
            pinned = urlunsplit((scheme, f"{ip_host}:{port}", parts.path or "/", parts.query, ""))
            h = {
                "User-Agent": config.USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.8",
            }
            own = self.credentialed(scheme, host, port)
            if own:  # the customer's session and the caller's headers stay on the scanned origin
                h.update(self.cfg.custom_headers)
                h.update(self.auth_headers)
                if headers:
                    h.update(headers)
                    # None removes a header (e.g. the session header, to compare a request without credentials)
                    h = {k: v for k, v in h.items() if v is not None}
            if not any(k.lower() == "host" for k in h):
                h["Host"] = host if port == default_port(scheme) else f"{host}:{port}"
            if send_cookies and own and self.cookies and not any(k.lower() == "cookie" for k in h):
                h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            ext = {"sni_hostname": host} if scheme == "https" and not _is_ip(host) else {}
            async with self.sem:
                if self.cancel.is_set():
                    raise ScanCancelled()
                await self._throttle()
                if self.cancel.is_set():
                    raise ScanCancelled()
                t0 = time.monotonic()
                try:
                    req = self.http.build_request(m, pinned, headers=h, content=body, extensions=ext)
                    r = await self.http.send(req, stream=True)
                except httpx.HTTPError:
                    self.errors += 1
                    raise
                chunks, size, truncated = [], 0, False
                try:
                    async for chunk in r.aiter_raw():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size >= max_body:
                            truncated = True
                            break
                    data = b"".join(chunks)
                    enc = r.headers.get("content-encoding", "").lower()
                    if enc and not truncated:
                        try:
                            data = _decode(data, enc)
                        except Exception:
                            pass
                finally:
                    await r.aclose()
                elapsed = time.monotonic() - t0
            resp = Resp(url=cur, method=m, status=r.status_code, headers=r.headers, body=data[:max_body],
                        elapsed=elapsed, req_headers=h,
                        req_body=body.decode(errors="replace") if body else None,
                        history=list(history), truncated=truncated)
            if host == self.target_host:
                for raw in resp.set_cookies:
                    self.cookie_log.append((cur, raw))
                    c = parse_set_cookie(raw)
                    if c["name"]:
                        if c["attrs"].get("max-age") == "0":
                            self.cookies.pop(c["name"], None)
                        else:
                            self.cookies[c["name"]] = c["value"]
            loc = r.headers.get("location")
            if follow_redirects and r.status_code in (301, 302, 303, 307, 308) and loc:
                history.append((r.status_code, cur))
                if self.on_response:
                    self.on_response(resp)
                cur = urljoin(cur, loc)
                if r.status_code == 303 or (r.status_code in (301, 302) and m == "POST"):
                    m, body = "GET", None
                continue
            if self.on_response:
                self.on_response(resp)
            return resp
        raise TargetError("Too many redirects")


def _decode(data: bytes, enc: str) -> bytes:
    import gzip
    import zlib
    for e in reversed([x.strip() for x in enc.split(",")]):
        if e in ("gzip", "x-gzip"):
            data = gzip.decompress(data)
        elif e == "deflate":
            try:
                data = zlib.decompress(data)
            except zlib.error:
                data = zlib.decompress(data, -zlib.MAX_WBITS)
        elif e == "br":
            try:
                import brotli  # type: ignore
                data = brotli.decompress(data)
            except ImportError:
                pass
    return data
