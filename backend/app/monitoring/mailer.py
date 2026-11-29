"""E-mail alerts over SMTP (operator-configured server; recipients are per channel and encrypted at rest).

* TLS is required (STARTTLS or implicit TLS) unless CATAPHRACT_SMTP_TLS=none, which the production guard rejects.
* Header injection is impossible by construction: subjects are stripped of CR/LF and built with EmailMessage.
* Message bodies contain finding titles, severities and locations, never evidence or secrets.
"""
from __future__ import annotations

import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, parseaddr
from typing import Dict, List, Tuple

from .. import config

EMAIL_RX = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
LABELS = {"new": "New", "regressed": "Regressed (previously fixed)", "acceptance_expired": "Risk acceptance expired", "fixed": "Fixed"}


class MailError(Exception):
    pass


def configured() -> bool:
    return bool(config.SMTP_HOST)


def parse_recipients(raw: str) -> List[str]:
    out = []
    for part in re.split(r"[,;\s]+", raw or ""):
        part = part.strip()
        if not part:
            continue
        if not EMAIL_RX.match(part) or len(part) > 254:
            raise MailError(f"Invalid e-mail address: {part[:60]}")
        out.append(part.lower())
    out = list(dict.fromkeys(out))
    if not out:
        raise MailError("Add at least one recipient")
    if len(out) > 10:
        raise MailError("At most 10 recipients per channel")
    return out


def hint(recipients: List[str]) -> str:
    user, _, domain = recipients[0].partition("@")
    return f"{user[:1]}***@{domain}" + (f" (+{len(recipients) - 1})" if len(recipients) > 1 else "")


def _clean(s: str) -> str:
    return re.sub(r"[\r\n\t]+", " ", str(s or ""))[:200]


def compose(p: Dict) -> Tuple[str, str]:
    """(subject, plain-text body) for any alert payload."""
    ev = p.get("event")
    link = p.get("dashboard_url") or ""
    if ev == "monitor.test":
        return "Cataphract test alert", "This channel is connected. Cataphract will e-mail alerts here.\n"
    if ev == "intel.kev_added":
        cves = p.get("cves") or []
        lines = ["CVEs that affect your assets were added to the CISA Known Exploited Vulnerabilities catalog:", ""]
        for c in cves[:20]:
            lines.append(f"* {c['cve']} {c.get('name') or ''} (added {c.get('date_added')}, due {c.get('due_date')})"
                         + (" - known ransomware use" if c.get("ransomware") else ""))
            for a in c.get("affected", [])[:8]:
                lines.append(f"    - {a['kind']}: {_clean(a['title'])} ({_clean(a['id'])})")
        lines += ["", f"Open in Cataphract: {link}"]
        return _clean(f"[Cataphract] Actively exploited: {', '.join(c['cve'] for c in cves[:3])}" + (" …" if len(cves) > 3 else "")), "\n".join(lines) + "\n"
    m, run = p.get("monitor") or {}, p.get("run") or {}
    s = run.get("summary") or {}
    if ev == "monitor.scan_failed":
        return _clean(f"[Cataphract] Scheduled scan failed: {m.get('name')}"), f"The scheduled scan of {m.get('target')} failed: {s.get('error', 'unknown error')}\n\n{link}\n"
    lines = [f"Monitor: {m.get('name')} ({m.get('target')})", f"Grade {s.get('grade', '?')} · risk {s.get('risk_score', '?')}/100", ""]
    counts = []
    for kind, items in (p.get("findings") or {}).items():
        counts.append(f"{len(items)} {LABELS.get(kind, kind).lower()}")
        lines.append(f"{LABELS.get(kind, kind)} ({len(items)})")
        for f in items[:25]:
            lines.append(f"  [{str(f.get('severity', '')).upper()}] {_clean(f.get('title'))} - {_clean(f.get('url'))}")
        if len(items) > 25:
            lines.append(f"  …and {len(items) - 25} more")
        lines.append("")
    lines.append(f"Open in Cataphract: {link}")
    return _clean(f"[Cataphract] {m.get('name')}: {', '.join(counts) or 'update'}"), "\n".join(lines) + "\n"


def send(recipients: List[str], subject: str, text: str) -> None:
    """Blocking send (call via asyncio.to_thread)."""
    if not configured():
        raise MailError("SMTP is not configured (CATAPHRACT_SMTP_HOST)")
    msg = EmailMessage()
    msg["From"] = config.SMTP_FROM
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = _clean(subject)
    msg["Message-ID"] = make_msgid(domain=(parseaddr(config.SMTP_FROM)[1].partition("@")[2] or "cataphract.local"))
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    ctx = ssl.create_default_context()
    try:
        if config.SMTP_TLS == "ssl":
            server = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=15, context=ctx)
        else:
            server = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
        with server:
            server.ehlo()
            if config.SMTP_TLS == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            if config.SMTP_USER:
                server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.send_message(msg, from_addr=parseaddr(config.SMTP_FROM)[1] or None, to_addrs=recipients)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        raise MailError(f"{type(e).__name__}: {str(e)[:200]}")


__all__ = ["MailError", "configured", "parse_recipients", "hint", "compose", "send", "formataddr"]
