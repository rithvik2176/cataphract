"""False-positive reduction and evidence quality for finished findings.

1. Reproduction: confirmed findings whose proof is "this indicator appears in the response" are replayed once with
   the exact recorded request at the end of the scan. If the indicator does not come back, the finding is downgraded
   to potential with a note, never silently dropped. Findings proven by differential or timing tests are already
   repeated inside their checks and are not replayed again.
2. Confidence score: a 0-100 number from the status, the check's own confidence and the reproduction result, so
   lists can be sorted by how sure Cataphract is, separately from how bad the issue would be.
3. Reproduction steps: a minimal request (curl, with session headers replaced by placeholders) and what to look for.
"""
from __future__ import annotations

import shlex
from typing import Dict, List, Optional
from urllib.parse import urlsplit

REPLAYABLE = {"A05-XSS-REFLECTED", "A05-XSS-ATTR", "A05-XSS-FILTER-BYPASS", "A05-SQLI-ERROR", "A05-CMDI", "A05-SSTI",
              "A01-PATH-TRAVERSAL", "A05-NOSQLI-ERROR", "A01-SSRF"}
REPEATED_IN_CHECK = {"A05-SQLI-BOOLEAN", "A05-SQLI-TIME", "A06-RATE-LIMIT-BYPASS", "A01-CSRF-TOKEN-NOT-VALIDATED",
                     "A07-JWT-SIG-NOT-VERIFIED", "A07-JWT-SIG-STRIPPED", "A07-JWT-ALG-NONE-ACCEPTED", "A07-JWT-ALG-CONFUSION",
                     "A07-JWT-KID-INJECTION", "A07-JWT-EXP-NOT-VALIDATED", "A07-JWT-ISS-NOT-VALIDATED", "A07-JWT-AUD-NOT-VALIDATED",
                     "API1-BOLA", "API5-BFLA"}
SECRET_HEADERS = ("cookie", "authorization", "x-api-key", "api-key", "x-auth-token")


def parse_request(raw: str):
    """(method, path, headers, body) from the evidence's request text."""
    if not raw:
        return None
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    try:
        method, path, _ = lines[0].split(" ", 2)
    except ValueError:
        return None
    headers = {}
    for ln in lines[1:]:
        k, sep, v = ln.partition(": ")
        if sep:
            headers[k] = v
    return method, path, headers, body or None


async def reproduce(ctx, findings) -> Dict:
    stats = {"replayed": 0, "reproduced": 0, "downgraded": 0}
    for f in findings:
        if f.status != "confirmed" or f.check_id not in REPLAYABLE:
            continue
        ev = f.evidence or {}
        match, url = ev.get("match"), ev.get("url")
        parsed = parse_request(ev.get("request", ""))
        if not match or not url or not parsed or len(parsed[3] or "") >= 1500 or ev.get("redirected_from"):
            continue  # truncated body, or the evidence is the end of a redirect chain: no exact request to replay
        method, _, headers, body = parsed
        h = {k: v for k, v in headers.items() if k.lower() in ("content-type",)}
        try:
            r = await ctx.req(method, url, headers=h or None, content=body, follow_redirects=False)
        except Exception:
            r = None
        stats["replayed"] += 1
        if r is not None and match in r.text:
            ev["reproduced"] = True
            stats["reproduced"] += 1
        elif r is not None:
            ev["reproduced"] = False
            ev["reproduction_note"] = "The indicator did not appear when the recorded request was replayed; downgraded to potential."
            f.status = "potential"
            f.confidence = "tentative"
            stats["downgraded"] += 1
        f.evidence = ev
    return stats


def confidence_score(f: Dict) -> Optional[int]:
    st = f.get("status")
    if st not in ("confirmed", "potential"):
        return None
    s = 80 if st == "confirmed" else 45
    s += {"certain": 15, "firm": 5, "tentative": -15}.get(f.get("confidence"), 0)
    ev = f.get("evidence") or {}
    if ev.get("reproduced") is True:
        s += 5
    if f.get("check_id") in REPEATED_IN_CHECK:
        s += 3
    if (f.get("check_id") or "").startswith("NUCLEI"):
        s -= 10  # signature match from a third-party template
    return max(5, min(100, s))


def verification(f: Dict) -> str:
    ev = f.get("evidence") or {}
    if ev.get("reproduced") is True:
        return "reproduced"
    if ev.get("reproduced") is False:
        return "not_reproduced"
    if f.get("check_id") in REPEATED_IN_CHECK:
        return "repeated_in_test"
    if f.get("status") == "confirmed":
        return "single_observation"
    if f.get("status") == "potential":
        return "indicator"
    return "n/a"


def curl(ev: Dict, target: str = "") -> Optional[str]:
    p = parse_request(ev.get("request", ""))
    url = ev.get("url")
    if not p or not url:
        return None
    method, _, headers, body = p
    parts = ["curl", "-i", "-s"]
    if method != "GET":
        parts += ["-X", method]
    parts.append(url)
    for k, v in headers.items():
        lk = k.lower()
        if lk in ("host", "user-agent", "accept", "accept-language", "content-length"):
            continue
        if lk in SECRET_HEADERS:
            v = f"<your {k} value>"
        parts += ["-H", f"{k}: {v}"]
    if body:
        parts += ["--data-raw", body[:1500]]
    return " ".join(shlex.quote(x) for x in parts)


def repro_steps(f: Dict) -> List[str]:
    ev = f.get("evidence") or {}
    steps: List[str] = []
    c = curl(ev)
    if c:
        steps.append(f"Send the request: {c}")
    if ev.get("payload"):
        steps.append(f"The test value was: {str(ev['payload'])[:300]}")
    if ev.get("match"):
        steps.append(f"Look for this in the response: {str(ev['match'])[:200]}")
    if ev.get("how_detected"):
        steps.append(f"Comparison used: {ev['how_detected']}")
    if ev.get("timings"):
        steps.append("Compare response times: " + ", ".join(f"{k} {v}s" for k, v in ev["timings"].items()))
    if not steps and f.get("url"):
        steps.append(f"Open {f['url']}" + (f" and inspect parameter '{f['parameter']}'" if f.get("parameter") else ""))
    return steps


def annotate(findings: List[Dict]) -> None:
    """Add confidence_score, verification and reproduction steps to finding dicts (idempotent)."""
    for f in findings:
        f["confidence_score"] = confidence_score(f)
        f["verification"] = verification(f)
        if f.get("status") in ("confirmed", "potential") and not f.get("repro"):
            f["repro"] = repro_steps(f)


def chain_priority(findings, chains: List[Dict]) -> None:
    """Raise the priority of findings that are links in an attack chain (exploitability in context, not just severity)."""
    rank = {"critical": 12, "high": 8, "medium": 4, "low": 1}
    best: Dict[str, Dict] = {}
    for c in chains:
        for fp in c["findings"]:
            if fp not in best or rank.get(c["severity"], 0) > rank.get(best[fp]["severity"], 0):
                best[fp] = c
    for f in findings:
        c = best.get(f.fingerprint)
        if not c or not f.intel or f.status not in ("confirmed", "potential"):
            continue
        add = rank.get(c["severity"], 0) * (1.0 if c["status"] == "confirmed" else 0.5)
        if add <= 0:
            continue
        f.intel["score"] = round(min(100.0, (f.intel.get("score") or 0) + add), 1)
        f.intel.setdefault("reasons", []).append(f"+{add:g} link in attack chain “{c['title']}” ({c['status']}, {c['severity']})")
        from .intel.priority import tier_of
        f.intel["tier"] = tier_of(f.intel["score"], bool(f.intel.get("kev")), True)


