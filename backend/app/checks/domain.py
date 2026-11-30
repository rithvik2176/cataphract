"""Email and domain security: can someone send mail as this domain, or get a certificate for it?

Passive DNS only (public TXT, CAA and DNSKEY records of the target's registrable domain); nothing is sent to the
target. Runs from the A02 module on public hostnames; IP addresses and private/test names are skipped.

  * SPF   (TXT v=spf1): missing, or ending in +all / ?all, lets anyone pass as the domain
  * DMARC (TXT at _dmarc.<domain>): missing, or p=none, means receivers aren't told to reject spoofed mail
  * CAA   : no record means any certificate authority may issue certificates for the domain
  * DNSSEC: no DNSKEY means DNS answers for the domain can be forged in transit
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Callable, Dict, List, Optional

from ..models import CONFIRMED, INFORMATIONAL, POTENTIAL

OW = "A02"
REF = ["https://www.cisa.gov/sites/default/files/publications/emailauthentication.pdf",
       "https://dmarc.org/overview/"]
# Common two-level public suffixes; enough to find the registrable domain without a full public-suffix list.
_SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "co.in", "net.in", "org.in", "firm.in",
                 "gen.in", "ind.in", "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "co.jp", "or.jp",
                 "ne.jp", "com.br", "com.sg", "com.my", "co.za", "com.mx", "com.tr", "com.cn", "com.hk", "co.kr", "co.il"}
_SKIP_TLDS = (".localhost", ".test", ".local", ".internal", ".example", ".invalid", ".lan", ".home")


def registrable(host: str) -> Optional[str]:
    host = (host or "").strip(".").lower()
    if not host or "." not in host or host.endswith(_SKIP_TLDS) or host in ("localhost",):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def evaluate(domain: str, txt: Callable[[str], List[str]], rtype: Callable[[str, str], List[str]]) -> List[Dict]:
    """Findings for a domain. `txt(name)` returns TXT strings; `rtype(name, type)` returns records of another type."""
    out: List[Dict] = []
    spf = [t for t in txt(domain) if t.lower().startswith("v=spf1")]
    if not spf:
        out.append(dict(check_id="DOM-SPF-MISSING", status=CONFIRMED, severity="medium", title="No SPF record",
                        description=f"{domain} publishes no SPF record (TXT v=spf1), so receiving mail servers can't tell "
                                    "which servers may send mail as the domain.",
                        remediation=f"Publish an SPF record listing your mail senders, e.g. \"v=spf1 include:_spf.google.com -all\"; "
                                    "for a domain that sends no mail, \"v=spf1 -all\".", evidence={"record": None}))
    elif len(spf) > 1:
        out.append(dict(check_id="DOM-SPF-MULTIPLE", status=CONFIRMED, severity="medium", title="Multiple SPF records",
                        description=f"{domain} publishes {len(spf)} SPF records. Receivers treat this as a permanent error, "
                                    "so SPF effectively fails for every message.",
                        remediation="Merge them into a single v=spf1 record.", evidence={"records": spf}))
    else:
        rec = spf[0]
        tail = re.search(r"([+?~-]?)all\b", rec.lower())
        if tail and tail.group(1) in ("", "+"):
            out.append(dict(check_id="DOM-SPF-PASS-ALL", status=CONFIRMED, severity="high", title="SPF allows every sender (+all)",
                            description=f"The SPF record of {domain} ends in '{tail.group(0)}', which authorizes every server on "
                                        "the internet to send mail as the domain.",
                            remediation="End the record with -all (or ~all while testing) after listing your real senders.",
                            evidence={"record": rec}))
        elif tail and tail.group(1) == "?":
            out.append(dict(check_id="DOM-SPF-NEUTRAL", status=CONFIRMED, severity="low", title="SPF is neutral (?all)",
                            description=f"The SPF record of {domain} ends in '?all', which tells receivers nothing about "
                                        "unauthorized senders.",
                            remediation="End the record with -all (or ~all) once your senders are listed.", evidence={"record": rec}))
    dmarc = [t for t in txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    if not dmarc:
        out.append(dict(check_id="DOM-DMARC-MISSING", status=CONFIRMED, severity="medium", title="No DMARC policy",
                        description=f"_dmarc.{domain} has no DMARC record, so receivers aren't asked to reject mail that fails "
                                    "SPF/DKIM and you get no reports of spoofing attempts.",
                        remediation=f"Publish \"v=DMARC1; p=none; rua=mailto:dmarc@{domain}\" to start collecting reports, then "
                                    "move to p=quarantine and p=reject.", evidence={"record": None}))
    else:
        p = re.search(r"\bp\s*=\s*(\w+)", dmarc[0], re.I)
        if not p or p.group(1).lower() == "none":
            out.append(dict(check_id="DOM-DMARC-NONE", status=CONFIRMED, severity="low", title="DMARC policy is monitor-only (p=none)",
                            description=f"The DMARC policy of {domain} is p=none: spoofed mail is reported but still delivered.",
                            remediation="After reviewing reports, move to p=quarantine and then p=reject.", evidence={"record": dmarc[0]}))
    if not rtype(domain, "CAA"):
        out.append(dict(check_id="DOM-CAA-MISSING", status=POTENTIAL, severity="low", title="No CAA record",
                        description=f"{domain} has no CAA record, so any certificate authority may issue certificates for it.",
                        remediation="Publish CAA records naming only the CAs you use, e.g. 0 issue \"letsencrypt.org\".",
                        evidence={"record": None}))
    if not rtype(domain, "DNSKEY"):
        out.append(dict(check_id="DOM-DNSSEC-OFF", status=INFORMATIONAL, severity="info", title="DNSSEC not enabled",
                        description=f"{domain} publishes no DNSKEY record, so DNS answers for it are unsigned and can be "
                                    "forged by an attacker on the network path.",
                        remediation="Enable DNSSEC at your DNS provider and publish the DS record at your registrar.",
                        evidence={"record": None}))
    return out


class _Dns:
    def __init__(self, timeout: float = 4.0):
        import dns.resolver
        self.r = dns.resolver.Resolver()
        self.r.lifetime = timeout

    def records(self, name: str, rtype: str) -> List[str]:
        import dns.exception
        import dns.resolver
        try:
            ans = self.r.resolve(name, rtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []
        if rtype == "TXT":
            return ["".join(p.decode(errors="replace") for p in r.strings) for r in ans]
        return [r.to_text() for r in ans]


async def run(ctx, resolver=None):
    domain = registrable(ctx.host)
    if not domain:
        return
    dns_ = resolver or _Dns()
    try:
        found = await asyncio.to_thread(evaluate, domain, lambda n: dns_.records(n, "TXT"), dns_.records)
    except Exception as e:  # DNS trouble never fails a scan
        ctx.log(f"Email and domain checks skipped: {type(e).__name__}", "warn")
        return
    ctx.log(f"Email and domain security for {domain}: {len(found)} issue(s)")
    for f in found:
        ctx.add(owasp=OW, url=f"dns://{domain}", confidence="certain", dedupe="site", cwe="",
                impact="Attackers can send convincing phishing mail as your domain, or obtain certificates for it, "
                       "without touching your servers.",
                references=REF, **f)
