"""Citation checks shared by remediation (code citations) and security intelligence (evidence citations), design
section 3.2 C10: an LLM's statement is kept only when what it cites is really there.

  excerpt_matches()   a code citation: the quoted excerpt appears within two lines of the cited line
  evidence_ok()       an evidence citation: the ID is one of the finding's evidence items and that item was verified
                      against the tree when it was recorded
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Set


def _squash(s: str) -> str:
    return " ".join((s or "").split())


def excerpt_matches(lines: List[str], line: int, excerpt: str, window: int = 2) -> bool:
    if not 1 <= int(line or 0) <= len(lines):
        return False
    text = _squash(excerpt)
    near = _squash("\n".join(lines[max(0, line - 1 - window):line + window]))
    return bool(text) and text[:80] in near


def verified_ids(evidence: Iterable[Dict]) -> Set[str]:
    return {e["id"] for e in evidence if e.get("id") and e.get("verified")}


def evidence_ok(cited: Iterable[str], evidence: Iterable[Dict]) -> bool:
    """True when the statement cites at least one item and every cited ID is verified evidence of this finding."""
    ok = verified_ids(evidence)
    ids = [c for c in cited if c]
    return bool(ids) and all(c in ok for c in ids)
