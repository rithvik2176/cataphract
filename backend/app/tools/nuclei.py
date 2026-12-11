"""Nuclei integration: curated, non-intrusive template runs for known exposures, misconfigurations and CVEs.

Runs only when the operator installs Nuclei (CATAPHRACT_NUCLEI_BIN, a path or a command such as
"docker run --rm projectdiscovery/nuclei:v3.3.7") and the org's plan includes `web.nuclei`, on Advanced and
Authenticated web scans. Safety choices:
  * template selection by tag allow-list (exposure, misconfig, cve, default-login is NOT included) with every
    intrusive class excluded: intrusive, dos, fuzz, bruteforce, osint, oast-dependent templates (-no-interactsh, so no
    third-party callback service ever sees the target)
  * scope: exactly the scan target URL (-u), redirects disabled, rate limit and concurrency bounded, global timeout
  * no template updates at run time (-duc), no update of the binary
  * the target was already validated by the SSRF policy; the residual risk is DNS changing between that validation
    and Nuclei's own resolution (Nuclei does not use Cataphract's pinned client). Run workers on an egress-filtered
    network in production (see ARCHITECTURE.md).
Results are signature matches made by a third-party tool, so they are reported as POTENTIAL (never CONFIRMED) with
the template ID and the matched request as evidence; technology detections are informational.
"""
from __future__ import annotations

import asyncio
import json
import os
import shlex
from typing import Dict, List, Optional, Tuple

from .. import config

TAGS = "exposure,misconfig,cve,tech,exposed-panels,takeover,ssl"
EXCLUDE_TAGS = "intrusive,dos,fuzz,bruteforce,brute-force,osint,oast,default-login,rce-blind"
SEV_MAP = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info", "unknown": "info"}
OWASP_FOR_TAG = (("cve", "A03"), ("exposure", "A02"), ("misconfig", "A02"), ("ssl", "A04"), ("takeover", "A02"), ("tech", "A02"))


MAX_OUTPUT = 64_000_000
MAX_RESULTS = 500


def available() -> bool:
    return bool(config.NUCLEI_BIN)


def _argv(cmd: str) -> List[str]:
    """Split the configured command; on Windows keep backslashes in paths and drop surrounding quotes."""
    if os.name == "nt":
        return [t[1:-1] if len(t) > 1 and t[0] == t[-1] and t[0] in "\"'" else t for t in shlex.split(cmd, posix=False)]
    return shlex.split(cmd)


def command(target: str, timeout_s: int, rate: int) -> List[str]:
    return _argv(config.NUCLEI_BIN) + [
        "-u", target, "-jsonl", "-silent", "-nc", "-duc", "-no-interactsh", "-disable-redirects",
        "-tags", TAGS, "-etags", EXCLUDE_TAGS, "-severity", "info,low,medium,high,critical",
        "-rl", str(rate), "-c", "5", "-bs", "5", "-timeout", "10", "-retries", "0",
        "-mhe", "5", "-H", f"User-Agent: {config.USER_AGENT}"] + (["-t", config.NUCLEI_TEMPLATES] if config.NUCLEI_TEMPLATES else [])


async def _collect(stream, into: bytearray):
    """Read to the end, keeping at most MAX_OUTPUT bytes. The rest is still read, so the process never blocks on it."""
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return
        into += chunk[:max(0, MAX_OUTPUT - len(into))]


async def run(target: str, timeout_s: int = 600, rate: int = 20, log=lambda m, lvl="info": None) -> Tuple[List[Dict], Optional[str]]:
    """Returns (matches, problem). `problem` says why the run is incomplete, and is None when it finished normally.
    Matches printed before a timeout or a crash are kept."""
    cmd = command(target, timeout_s, rate)
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except (FileNotFoundError, PermissionError) as e:
        log(f"Nuclei could not start: {type(e).__name__}", "warn")
        return [], "Nuclei could not start"
    out, err, problem = bytearray(), bytearray(), None
    try:
        await asyncio.wait_for(asyncio.gather(_collect(proc.stdout, out), _collect(proc.stderr, err), proc.wait()), timeout=timeout_s)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        problem = f"Nuclei was stopped after {timeout_s} seconds"
    except asyncio.CancelledError:   # the scan was stopped: never leave the process sending requests
        if proc.returncode is None:
            proc.kill()
        raise
    if not problem and proc.returncode != 0:
        problem = f"Nuclei ended with an error (exit code {proc.returncode})"
        log(f"Nuclei error output: {err.decode(errors='replace')[-300:]}", "warn")
    if not problem and (len(out) >= MAX_OUTPUT):
        problem = "Nuclei produced more output than is kept"
    results = []
    for line in out.decode(errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            results.append(json.loads(line))
        except ValueError:
            continue
    if not problem and len(results) > MAX_RESULTS:
        problem = f"Nuclei reported {len(results)} matches; only the first {MAX_RESULTS} are kept"
    if problem:
        log(problem, "warn")
    return results[:MAX_RESULTS], problem


def to_findings(results: List[Dict], target_host: str) -> List[Dict]:
    """Normalize Nuclei JSONL into ctx.add() keyword arguments. Matches outside the target host are dropped."""
    from urllib.parse import urlsplit
    from ..models import INFORMATIONAL, POTENTIAL
    out = []
    for r in results:
        info = r.get("info") or {}
        matched = r.get("matched-at") or r.get("host") or ""
        host = (urlsplit(matched).hostname or matched.split(":")[0] or "").lower()
        if host and host != target_host.lower():
            continue
        tags = [t.strip() for t in (info.get("tags") if isinstance(info.get("tags"), list) else str(info.get("tags") or "").split(","))]
        cls = info.get("classification") or {}
        sev = SEV_MAP.get(str(info.get("severity", "info")).lower(), "info")
        owasp = next((o for t, o in OWASP_FOR_TAG if t in tags), "A02")
        cves = [c.upper() for c in (cls.get("cve-id") or []) if c]
        cwe = ",".join(str(c).upper() for c in (cls.get("cwe-id") or []) if c)
        tech = "tech" in tags and sev == "info"
        out.append({
            "check_id": f"NUCLEI-{r.get('template-id', 'unknown')}"[:80], "owasp": owasp, "url": matched[:2000],
            "status": INFORMATIONAL if tech else POTENTIAL, "confidence": "firm" if cves else "tentative", "severity": sev,
            "title": f"{info.get('name') or r.get('template-id')}" + (f" ({', '.join(cves[:3])})" if cves else ""),
            "description": (info.get("description") or "").strip()[:2000] + (
                "" if tech else " Reported by a Nuclei template signature match; not independently verified by Cataphract."),
            "remediation": (info.get("remediation") or "Review the matched component and apply the vendor's fix.")[:1500],
            "cwe": cwe, "references": [u for u in (info.get("reference") or []) if isinstance(u, str)][:6],
            "evidence": {"tool": "nuclei", "template": r.get("template-id"), "template_path": r.get("template-path"),
                         "matcher": r.get("matcher-name"), "extracted": (r.get("extracted-results") or [])[:5],
                         "request": (r.get("request") or "")[:3000], "response_excerpt": (r.get("response") or "")[:1500],
                         "cves": cves},
        })
    return out


def capability_available() -> Optional[str]:
    return None if available() else "Nuclei is not installed on this instance (CATAPHRACT_NUCLEI_BIN)."
