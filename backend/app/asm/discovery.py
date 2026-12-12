"""Attack surface discovery for a *verified* domain.

Scope rules
-----------
* Only hostnames equal to, or ending in "." + the verified domain, are ever resolved or probed.
* Every resolved IP must pass the SSRF policy (public unless CATAPHRACT_ALLOW_PRIVATE).
* Port probes are TCP connect only (no payloads), bounded per host, and limited to web
  ports for CDN-fronted hosts (the CDN's IPs belong to someone else).
"""
from __future__ import annotations

import asyncio
import datetime as dt
import re
import socket
import ssl
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set

import httpx

from .. import retry
from ..models import ScanConfig
from ..net import SafeClient, TargetError, ip_allowed

WORDLIST = ["www", "api", "app", "admin", "portal", "dev", "staging", "stage", "test", "qa", "uat", "beta", "demo", "mail", "smtp",
            "vpn", "remote", "git", "gitlab", "jenkins", "ci", "jira", "confluence", "grafana", "kibana", "prometheus", "status",
            "docs", "help", "support", "blog", "shop", "store", "cdn", "static", "assets", "img", "media", "files", "auth", "sso",
            "login", "id", "accounts", "m", "mobile", "internal", "intranet", "old", "legacy", "backup", "db", "sql", "redis",
            "search", "graphql", "gateway", "webhook", "monitor", "sandbox", "preprod", "v1", "v2"]
WEB_PORTS = [80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000, 9000]
SERVICE_PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap", 445: "smb", 1433: "mssql", 1521: "oracle",
                 2375: "docker-api", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5601: "kibana", 5900: "vnc", 6379: "redis",
                 9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb"}
DEFAULT_PORTS = sorted(set(WEB_PORTS) | set(SERVICE_PORTS))
CDN_MARKERS = re.compile(r"cloudflare|akamai|fastly|cloudfront|edgecast|incapsula|imperva|sucuri|stackpath|azurefd|googleusercontent", re.I)
# CNAME targets whose unclaimed resources can be taken over, with the "unclaimed" fingerprint.
TAKEOVER = {
    r"\.s3[.-][\w.-]*amazonaws\.com$|\.s3\.amazonaws\.com$": "NoSuchBucket",
    r"\.github\.io$": "There isn't a GitHub Pages site here",
    r"\.herokuapp\.com$|\.herokudns\.com$": "No such app",
    r"\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$": "404 Web Site not found",
    r"\.netlify\.app$|\.netlify\.com$": "Not Found - Request ID",
    r"\.ghost\.io$": "Domain error",
    r"\.zendesk\.com$": "Help Center Closed",
    r"\.myshopify\.com$": "Sorry, this shop is currently unavailable",
    r"\.wpengine\.com$": "The site you were looking for couldn't be found",
    r"\.surge\.sh$": "project not found",
    r"\.readme\.io$": "Project doesnt exist",
}
NONPROD = re.compile(r"(?:^|[.-])(dev|develop|staging|stage|test|qa|uat|sandbox|preprod|demo|old|legacy|backup|internal|intranet)(?:\d*)(?:[.-]|$)", re.I)


def in_scope(host: str, domain: str) -> bool:
    host = host.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


@dataclass
class HostInfo:
    name: str
    ips: List[str] = field(default_factory=list)
    cname: List[str] = field(default_factory=list)
    sources: Set[str] = field(default_factory=set)
    blocked: Optional[str] = None
    nxdomain: bool = False


# ------------------------------------------------------------------ pluggable sources
class Resolver:
    """dnspython-based resolver (A/AAAA/CNAME/TXT)."""

    def __init__(self, timeout: float = 4.0):
        import dns.resolver
        self.r = dns.resolver.Resolver()
        self.r.lifetime = timeout
        self.timeouts = 0

    def _q(self, name, rtype):
        import dns.exception
        import dns.resolver
        try:
            return [x.to_text() for x in self.r.resolve(name, rtype)]
        except dns.resolver.NXDOMAIN:
            raise LookupError("nxdomain")
        except dns.exception.Timeout:
            self.timeouts += 1
            return []
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return []

    def cname(self, name) -> List[str]:
        try:
            return [c.rstrip(".").lower() for c in self._q(name, "CNAME")]
        except LookupError:
            return []

    def addresses(self, name) -> List[str]:
        out = []
        for rt in ("A", "AAAA"):
            out += self._q(name, rt)
        if not out:  # fall back to the OS resolver (hosts file, mDNS, etc.)
            try:
                out = sorted({i[4][0] for i in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)})
            except socket.gaierror:
                raise LookupError("nxdomain")
        return out

    def txt(self, name) -> List[str]:
        try:
            return [t.strip('"') for t in self._q(name, "TXT")]
        except LookupError:
            return []


class SourceUnavailable(Exception):
    """A discovery source gave no answer. Not the same as "no names"."""


async def ct_names(domain: str, timeout: float = 25.0) -> List[str]:
    """Certificate Transparency names via crt.sh (public, passive). Only the verified domain is sent."""
    try:
        async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": "Cataphract-ASM"}) as c:
            r = await retry.send(lambda: c.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}))
            if r.status_code != 200:
                raise SourceUnavailable(f"crt.sh answered HTTP {r.status_code}")
            names = set()
            for row in r.json()[:5000]:
                for n in str(row.get("name_value", "")).split("\n"):
                    n = n.strip().lower().lstrip("*.")
                    if n and in_scope(n, domain):
                        names.add(n)
            return sorted(names)
    except (httpx.HTTPError, ValueError) as e:
        raise SourceUnavailable(f"crt.sh did not give a usable answer ({type(e).__name__})")


async def tcp_open(ip: str, port: int, timeout: float = 1.5) -> bool:
    try:
        fut = asyncio.open_connection(ip, port)
        _, w = await asyncio.wait_for(fut, timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass
        return True
    except (OSError, asyncio.TimeoutError):
        return False


def tls_cert(host: str, ip: str, port: int) -> Optional[Dict]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=5) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    from cryptography import x509
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return None
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    exp = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    verified = True
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=5) as s, vctx.wrap_socket(s, server_hostname=host):
            pass
    except ssl.SSLCertVerificationError:
        verified = False
    except (OSError, ssl.SSLError):
        pass
    return {"issuer": cert.issuer.rfc4514_string()[:200], "subject": cert.subject.rfc4514_string()[:200], "sans": sans[:100],
            "not_after": exp.timestamp(), "days_left": int((exp - dt.datetime.now(dt.timezone.utc)).total_seconds() // 86400),
            "trusted": verified}


# ------------------------------------------------------------------ discovery
class Discovery:
    def __init__(self, domain: str, settings: Dict, log: Callable[[str], None],
                 resolver=None, ct: Optional[Callable] = None, port_probe: Optional[Callable] = None,
                 fingerprint: Optional[Callable] = None, cert_fetch: Optional[Callable] = None):
        self.domain = domain.lower().rstrip(".")
        self.settings = settings
        self.log = log
        self.resolver = resolver or Resolver()
        self.ct = ct or ct_names
        self.port_probe = port_probe or tcp_open
        self.fingerprint = fingerprint or self._http_fingerprint
        self.cert_fetch = cert_fetch or tls_cert
        self.hosts: Dict[str, HostInfo] = {}
        self.services: Dict[str, Dict] = {}  # "host:port" -> data
        self.max_hosts = int(settings.get("max_hosts", 300))

    def _add(self, name: str, source: str):
        name = name.lower().rstrip(".")
        if not in_scope(name, self.domain) or "*" in name or len(self.hosts) >= self.max_hosts and name not in self.hosts:
            return
        self.hosts.setdefault(name, HostInfo(name)).sources.add(source)

    async def run(self) -> Dict:
        loop = asyncio.get_running_loop()
        self.incomplete: List[Dict] = []
        self._add(self.domain, "root")
        for s in self.settings.get("seeds", []):
            self._add(s, "seed")
        if self.settings.get("use_ct", True):
            try:
                names = await self.ct(self.domain)
                self.log(f"Certificate Transparency: {len(names)} name(s)")
            except SourceUnavailable as e:
                names = []
                self.incomplete.append({"part": "Certificate Transparency", "reason": str(e)})
                self.log(f"Certificate Transparency: {e}")
            for n in names:
                self._add(n, "ct")
        if self.settings.get("use_wordlist", True):
            for w in WORDLIST:
                self._add(f"{w}.{self.domain}", "wordlist")
        await self._resolve_all(loop)
        # drop wordlist guesses that do not exist
        self.hosts = {k: h for k, h in self.hosts.items() if not (h.nxdomain and h.sources == {"wordlist"})}
        await self._probe_all(loop)
        # TLS SANs may reveal more names: one extra round
        new = [n for svc in self.services.values() for n in (svc.get("tls") or {}).get("sans", []) if in_scope(n.lstrip("*."), self.domain)]
        before = set(self.hosts)
        for n in new:
            self._add(n.lstrip("*."), "tls-san")
        added = [h for h in self.hosts if h not in before]
        if added:
            self.log(f"TLS certificates revealed {len(added)} additional name(s)")
            await self._resolve_all(loop, only=added)
            await self._probe_all(loop, only=added)
        if getattr(self.resolver, "timeouts", 0):
            self.incomplete.append({"part": "DNS", "reason": f"{self.resolver.timeouts} lookups timed out"})
        return {"hosts": self.hosts, "services": self.services, "incomplete": self.incomplete}

    async def _resolve_all(self, loop, only: Optional[Iterable[str]] = None):
        sem = asyncio.Semaphore(20)

        async def one(h: HostInfo):
            async with sem:
                h.cname = await loop.run_in_executor(None, self.resolver.cname, h.name)
                try:
                    h.ips = await loop.run_in_executor(None, self.resolver.addresses, h.name)
                except LookupError:
                    h.nxdomain, h.ips = True, []
                bad = [ip for ip in h.ips if not ip_allowed(ip)]
                if bad:
                    h.blocked = f"resolves to non-public address {bad[0]} (not probed)"
        targets = [self.hosts[n] for n in (only or list(self.hosts))]
        await asyncio.gather(*(one(h) for h in targets))
        self.log(f"Resolved {sum(1 for h in targets if h.ips)} of {len(targets)} host(s)")

    async def _probe_all(self, loop, only: Optional[Iterable[str]] = None):
        ports = [int(p) for p in self.settings.get("ports", DEFAULT_PORTS)][:60]
        sem = asyncio.Semaphore(int(self.settings.get("concurrency", 40)))
        probed_ip_ports: Dict[tuple, bool] = {}

        async def probe(ip, port):
            key = (ip, port)
            if key not in probed_ip_ports:
                async with sem:
                    probed_ip_ports[key] = await self.port_probe(ip, port)
            return probed_ip_ports[key]

        for name in (only or list(self.hosts)):
            h = self.hosts[name]
            if not h.ips or h.blocked:
                continue
            ip = h.ips[0]
            web_first = [p for p in ports if p in (80, 443)]
            res = await asyncio.gather(*(probe(ip, p) for p in web_first))
            open_web = [p for p, ok in zip(web_first, res) if ok]
            fp = {}
            for p in open_web:
                fp[p] = await self.fingerprint(h.name, ip, p)
            cdn = any(CDN_MARKERS.search(" ".join(str(v) for v in (f or {}).values())) for f in fp.values()) or any(CDN_MARKERS.search(c) for c in h.cname)
            rest = [p for p in ports if p not in (80, 443) and (not cdn or p in WEB_PORTS)]
            res2 = await asyncio.gather(*(probe(ip, p) for p in rest))
            for p in [q for q, ok in zip(rest, res2) if ok]:
                if p in SERVICE_PORTS:
                    fp[p] = {"service": SERVICE_PORTS[p]}
                else:  # web port or unknown service: try HTTP(S)
                    fp[p] = await self.fingerprint(h.name, ip, p)
            for p, data in fp.items():
                data = dict(data or {})
                data.update(host=h.name, ip=ip, port=p, cdn=cdn)
                if p in (443, 8443) or data.get("scheme") == "https":
                    data["tls"] = await loop.run_in_executor(None, self.cert_fetch, h.name, ip, p)
                self.services[f"{h.name}:{p}"] = data

    async def _http_fingerprint(self, host: str, ip: str, port: int) -> Dict:
        for scheme in (("https", "http") if port in (443, 8443) else ("http", "https")):
            url = f"{scheme}://{host}:{port}/" if port not in (80, 443) else f"{scheme}://{host}/"
            cfg = ScanConfig(max_requests=50, concurrency=2, delay_ms=0, timeout_s=8)
            client = SafeClient(url, cfg, asyncio.Event())
            if ip_allowed(ip):  # pin to the IP the TCP probe actually reached
                client._dns[(host, port)] = [ip]
            try:
                r = await client.request("GET", url, follow_redirects=False, send_cookies=False, max_body=200_000)
            except (httpx.HTTPError, TargetError, OSError):
                continue
            finally:
                await client.close()
            title = re.search(r"<title[^>]*>([^<]{0,200})", r.text, re.I)
            tech = sorted({t for t, rx in (("WordPress", r"wp-content|wp-includes"), ("Drupal", r"Drupal"), ("Jenkins", r"X-Jenkins|Jenkins"),
                                          ("Grafana", r"grafana"), ("Kibana", r"kbn-name|kibana"), ("GitLab", r"gitlab"), ("phpMyAdmin", r"phpMyAdmin"),
                                          ("Swagger UI", r"swagger-ui"), ("Next.js", r"__NEXT_DATA__"), ("React", r"data-reactroot|react"),
                                          ("FastAPI", r"FastAPI"), ("Express", r"X-Powered-By: Express"))
                           if re.search(rx, r.text[:50000] + " " + " ".join(f"{k}: {v}" for k, v in r.headers.items()), re.I)})
            return {"scheme": scheme, "status": r.status, "title": (title.group(1).strip() if title else "")[:200],
                    "server": r.h("server")[:100], "powered_by": r.h("x-powered-by")[:100], "location": r.h("location")[:300],
                    "hsts": bool(r.h("strict-transport-security")), "tech": tech, "url": url,
                    "snippet": re.sub(r"\s+", " ", r.text[:1500])}
        return {"scheme": None, "status": None}


# ------------------------------------------------------------------ risk signals
def risks_for_host(h: HostInfo, services: List[Dict], takeover_body: Optional[str] = None) -> List[Dict]:
    out = []
    for rx, fingerprint in TAKEOVER.items():
        target = next((c for c in h.cname if re.search(rx, c)), None)
        if target and (h.nxdomain or (takeover_body and fingerprint.lower() in takeover_body.lower())):
            out.append({"id": "takeover", "severity": "high", "title": f"Possible subdomain takeover via dangling CNAME → {target}",
                        "detail": "The CNAME points to a third-party service whose resource appears unclaimed. An attacker could claim it and serve content on this hostname.",
                        "fix": "Remove the DNS record or re-claim the resource on the provider."})
    if NONPROD.search(h.name.split(".")[0]) and any(s.get("status") for s in services):
        out.append({"id": "nonprod", "severity": "medium", "title": "Non-production environment exposed to the internet",
                    "detail": f"{h.name} looks like a non-production host and answers HTTP.", "fix": "Restrict access (VPN / IP allow-list / SSO)."})
    return out


def risks_for_service(s: Dict) -> List[Dict]:
    out, p = [], s["port"]
    svc = SERVICE_PORTS.get(p)
    if svc in ("mysql", "postgresql", "mssql", "oracle", "mongodb", "redis", "memcached", "elasticsearch", "docker-api"):
        out.append({"id": "exposed-db", "severity": "critical" if svc in ("docker-api", "redis", "memcached", "elasticsearch", "mongodb") else "high",
                    "title": f"{svc} reachable from the internet (port {p})",
                    "detail": "Data stores and admin APIs should never be internet-facing; many are unauthenticated by default.",
                    "fix": "Bind to private interfaces and restrict with security groups / firewall rules."})
    elif svc in ("rdp", "vnc", "telnet", "smb", "ftp"):
        out.append({"id": "exposed-remote", "severity": "high", "title": f"{svc.upper()} exposed (port {p})",
                    "detail": "Remote-access and legacy file protocols are prime brute-force and exploit targets.", "fix": "Put behind VPN/zero-trust access."})
    elif svc == "ssh":
        out.append({"id": "ssh", "severity": "info", "title": "SSH exposed (port 22)", "detail": "Ensure key-only auth and rate limiting.", "fix": "Restrict source IPs where possible."})
    elif svc in ("kibana", "rabbitmq-mgmt"):
        out.append({"id": "exposed-admin", "severity": "high", "title": f"{svc} management UI exposed (port {p})", "detail": "Admin consoles should not be public.",
                    "fix": "Restrict network access and require SSO."})
    if s.get("status"):
        if s.get("scheme") == "http" and p == 80 and not str(s.get("location", "")).startswith("https://") and s["status"] < 400:
            out.append({"id": "no-https", "severity": "medium", "title": "Serves content over HTTP without redirecting to HTTPS",
                        "detail": f"http://{s['host']}/ returned {s['status']}.", "fix": "Redirect all HTTP to HTTPS and enable HSTS."})
        admin_tech = [t for t in s.get("tech", []) if t in ("Jenkins", "Grafana", "Kibana", "GitLab", "phpMyAdmin")]
        if admin_tech:
            out.append({"id": "admin-app", "severity": "medium", "title": f"{', '.join(admin_tech)} exposed on {s['host']}:{p}",
                        "detail": "Developer/ops tooling is internet-reachable.", "fix": "Restrict to internal networks or SSO."})
    tls = s.get("tls") or {}
    if tls:
        if tls.get("days_left") is not None and tls["days_left"] < 0:
            out.append({"id": "cert-expired", "severity": "high", "title": "TLS certificate expired", "detail": f"Expired {-tls['days_left']} day(s) ago.", "fix": "Renew the certificate."})
        elif tls.get("days_left") is not None and tls["days_left"] < 21:
            out.append({"id": "cert-expiring", "severity": "low", "title": f"TLS certificate expires in {tls['days_left']} days", "detail": tls.get("issuer", ""),
                        "fix": "Automate renewal (ACME)."})
        if tls.get("trusted") is False:
            out.append({"id": "cert-untrusted", "severity": "medium", "title": "Untrusted TLS certificate", "detail": tls.get("issuer", ""),
                        "fix": "Use a certificate from a public CA that matches the hostname."})
    return out
