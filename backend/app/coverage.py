"""What a scan did not get to check.

A check that failed, stopped early or never ran found nothing, which looks exactly like "nothing is wrong". These helpers
keep the two apart: `incomplete` is what the console, reports and the CI gate show, and `covers` decides whether a finding
that was not seen again may be called fixed.
"""
from __future__ import annotations

from typing import Dict, List, Optional

# Findings only the headless browser can produce. They carry an OWASP category, but that category's own module never
# reports them, so the module finishing says nothing about them.
BROWSER_CHECKS = {"A05-DOM-XSS", "A05-XSS-EXECUTED", "A07-TOKEN-IN-STORAGE", "RECON-BROWSER-SURFACE"}


def tool_of(check_id: Optional[str]) -> Optional[str]:
    """The supplementary tool that produces this check, or None for the scanner's own modules."""
    cid = check_id or ""
    return "nuclei" if cid.startswith("NUCLEI-") else "browser" if cid in BROWSER_CHECKS else None


def note(extra: Dict, part: str, reason: str):
    """Record on a running scan that one part of it was not completed."""
    extra.setdefault("incomplete", []).append({"part": part, "reason": reason[:300]})


def incomplete(doc: Dict) -> List[Dict]:
    """[{part, reason}] for everything this scan was asked to check and did not finish."""
    out = [{"part": f"{m['id']} {m['name']}", "reason": m.get("error") or f"The check is marked {m['status']}"}
           for m in doc.get("modules") or [] if m.get("status") in ("partial", "failed", "cancelled")]
    return out + list((doc.get("extra") or {}).get("incomplete") or [])


def tools_completed(doc: Dict) -> set:
    extra = doc.get("extra") or {}
    return {t for t in ("nuclei", "browser") if extra.get(t) and extra[t].get("complete", True)}


def covers(doc: Dict, finding: Dict) -> bool:
    """Did this scan finish the check that reports `finding`? Only then does not seeing it again mean anything."""
    if doc.get("status") != "completed":
        return False
    tool = tool_of(finding.get("check_id"))
    if tool:
        return tool in tools_completed(doc)
    return any(m.get("id") == finding.get("owasp") and m.get("status") == "completed" for m in doc.get("modules") or [])
