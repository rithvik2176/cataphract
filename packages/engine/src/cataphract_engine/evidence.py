"""Evidence adapters: every finding shape Cataphract produces today, turned into Evidence records without changing the
producers (M2_SECURITY_INTELLIGENCE_DESIGN.md, C4).

Shapes handled (`shape_of`):
  code        rules, taint, Semgrep, secrets and IaC findings (code_findings.py / sast.py / secrets_scan.py / iac.py)
  dep         dependency advisories (intel/sca.py, check SCA-VULN-DEP)
  web         dynamic findings (models.Finding as a dict; net.Response.evidence() request/response records)
  simulation  web findings proven by the attack simulation (evidence.simulation.probes)
  cloud       AWS posture findings (cloud/checks.py)
Attack-path steps from pentest/engine.py go through `for_path_step`.

What is evidence and what is not:
  * a claim becomes Evidence only with a locator: a code span, an HTTP exchange, a cloud resource, an advisory ID;
  * "static match, not proven at runtime", "the trace stops at an unresolved call" and the like are Assumptions;
  * what would settle the question but is not available (a data flow for a pattern match, runtime proof, whether a
    vulnerable function is called) is Missing.

`texts` (path -> file text) lets code locators be verified while they are made: the excerpt is read from the tree,
hashed, and `verified` is set only if the finding's own code line is found there. Without `texts`, the finding's
recorded code is used and `verified` stays False; verify_code() can check it later against a snapshot or worktree.
Credentials never get an excerpt or an excerpt hash: the line holds the secret.
"""
from __future__ import annotations

import hashlib
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from . import ENGINE_VERSION
from .intel_schema import (MAX_EXCERPT_LINES, Assumption, Evidence, EvidenceBundle, Locator, Missing, excerpt_sha256,
                           normalize_excerpt)

# Structural rules report a synthesized description ("GET /orders/<id> -> get_order()"), not a source line, as `code`.
STRUCTURAL_RULES = {"route-missing-auth", "object-without-ownership-check", "admin-route-without-role-check",
              "role-check-skipped-without-session"}
CORROBORATING = {"semgrep": "Semgrep", "rules": "Cataphract", "taint": "Taint analysis", "structural": "Structural", "iac": "IaC"}


# ---------------------------------------------------------------------------------------------------------- helpers
def redact(text: Optional[str]) -> Optional[str]:
    """Mask anything the secret signatures recognise before it is stored as an excerpt."""
    if not text:
        return text
    from .secrets_scan import _matches
    from .signatures import mask
    out = text
    for _kind, value, _pos in _matches(text):
        if value:
            out = out.replace(value, mask(value))
    return out


def _sha(text: Optional[str]) -> Optional[str]:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest() if text else None


def _lines(texts: Optional[Dict[str, str]], file: str, start: int, end: int) -> Optional[str]:
    if not texts or file not in texts:
        return None
    lines = texts[file].replace("\r\n", "\n").split("\n")
    if not 1 <= start <= len(lines):
        return None
    end = max(start, min(end, len(lines), start + MAX_EXCERPT_LINES - 1))
    return "\n".join(lines[start - 1:end])


def _contains(window: str, code: str) -> bool:
    w, c = " ".join(window.split()), " ".join((code or "").split())
    return bool(c) and c[:120] in w


def code_locator(file: str, start: int, end: Optional[int] = None, code: str = "", texts: Optional[Dict[str, str]] = None,
                 commit: Optional[str] = None, hash_excerpt: bool = True):
    """(locator, excerpt, verified) for a code span. The excerpt is the tree's text when `texts` has the file."""
    start = int(start or 0)
    end = int(end or start)
    window = _lines(texts, file, start, end) if start else None
    if window is not None:
        verified = _contains(window, code) if code else True
        excerpt = window
    else:
        verified = False
        excerpt = code or None
    loc = Locator("code", file=file, start=start, end=max(start, end), commit=commit,
                  excerpt_sha256=excerpt_sha256(excerpt) if (hash_excerpt and excerpt) else None)
    return loc, (redact(excerpt) if hash_excerpt else None), verified


def verify_code(ev: Evidence, texts: Dict[str, str]) -> bool:
    """Re-check a code locator against a tree: the file exists, the span exists and (when hashed) the text is unchanged."""
    loc = ev.locator
    if loc.kind != "code":
        return False
    window = _lines(texts, loc.file or "", loc.start or 0, loc.end or loc.start or 0)
    if window is None:
        return False
    if loc.excerpt_sha256 is None:
        return True
    return excerpt_sha256(window) == loc.excerpt_sha256


def _ev(kind: str, claim: str, *args, **kw) -> Evidence:
    """Every claim an adapter writes can quote finding data (a matched indicator, a title): mask secrets in it too."""
    return Evidence(kind, redact(claim) or claim, *args, **kw)


def shape_of(f: Dict) -> str:
    if (f.get("check_id") or "") == "SCA-VULN-DEP" or f.get("source") == "dep":
        return "dep"
    if f.get("service") and f.get("resource"):
        return "cloud"
    if (f.get("check_id") or "").startswith("SIM-") or (f.get("evidence") or {}).get("simulation"):
        return "simulation"
    if f.get("file") is not None and (f.get("engine") or f.get("engines")):
        return "code"
    return "web"


def for_finding(f: Dict, texts: Optional[Dict[str, str]] = None, commit: Optional[str] = None,
                scan_id: Optional[str] = None, assessment_id: Optional[str] = None) -> EvidenceBundle:
    shape = shape_of(f)
    if shape == "code":
        return _code(f, texts, commit)
    if shape == "dep":
        return _dep(f, texts, commit)
    if shape == "cloud":
        return _cloud(f, assessment_id)
    return _web(f, scan_id, simulation=shape == "simulation")


# ---------------------------------------------------------------------------------------------------------- code
_KIND_BY_NOTE = (("Request parameter", "source"), ("Untrusted input", "source"), ("Parameter '", "source"),
                 ("Sanitised", "sanitizer"), ("Validated", "sanitizer"), ("Passed to", "call_edge"), ("Enters", "call_edge"),
                 ("Reaches", "sink"))


def _step_kind(note: str) -> str:
    for prefix, kind in _KIND_BY_NOTE:
        if (note or "").startswith(prefix):
            return kind
    return "propagation"


def _engines(f: Dict) -> List[str]:
    return [e for e in (f.get("engines") or [f.get("engine")]) if e]


def _code(f: Dict, texts, commit) -> EvidenceBundle:
    ref = f.get("fingerprint")
    engines = _engines(f)
    b = EvidenceBundle(ref, "code")
    file, line = f.get("file") or "", int(f.get("line") or 0)
    engine = "+".join(engines) or "code"
    if f.get("test_code"):
        b.assume(Assumption("The match is in test, fixture or example code, which is usually not deployed.", "lowers", "reachability"))

    if "secrets" in engines or f.get("secret"):
        loc, _, ok = code_locator(file, max(line, 1), line, texts=texts, commit=commit or (f.get("secret") or {}).get("commit"),
                                  hash_excerpt=False)
        if (f.get("secret") or {}).get("commit") and not texts:
            ok = False
        kind = (f.get("secret") or {}).get("kind") or "credential"
        b.add(_ev("credential", f"A {kind.lower()} is present at {file}:{line}"
                       + (f" in commit {(f.get('secret') or {}).get('commit', '')[:10]}" if (f.get('secret') or {}).get('commit') else "") + ".",
                       loc, "deterministic", engine, ENGINE_VERSION, ref, None, [], ok))
        b.lack(Missing("Whether the credential is still valid", "A revoked credential cannot be used; a live one can be used "
                       "directly against its service.", "Check it with its issuer, then rotate it either way."))
        return b

    trace = f.get("trace") or []
    if trace:
        prev: List[str] = []
        entry = f.get("entrypoint") or None
        if entry and entry.get("file"):
            loc, ex, ok = code_locator(entry["file"], int(entry.get("line") or 1), None, "", texts, commit)
            methods = ", ".join(entry.get("methods") or [])
            e = b.add(_ev("entrypoint", f"{methods} {entry.get('path')} is handled by {entry.get('handler')}()".strip(),
                               loc, "deterministic", "taint", ENGINE_VERSION, ref, ex, [], ok))
            prev = [e.id]
        for s in trace:
            sline = int(s.get("line") or 0)
            if not s.get("file") or sline < 1:
                continue
            loc, ex, ok = code_locator(s["file"], sline, sline, s.get("code") or "", texts, commit)
            e = b.add(_ev(_step_kind(s.get("note", "")), s.get("note") or "Data flows through this line", loc,
                               "deterministic", "taint", ENGINE_VERSION, ref, ex, prev, ok))
            prev = [e.id]
        if not any(e.kind == "source" for e in b.evidence):
            b.assume(Assumption("The trace starts inside the application; its source was not located.", "lowers", "exploitability"))
    else:
        kind = "config" if "iac" in engines else "pattern_match"
        rule = f.get("rule") or f.get("check_id") or "rule"
        code = "" if rule in STRUCTURAL_RULES else (f.get("code") or "")
        loc, ex, ok = code_locator(file, max(line, 1), int(f.get("end_line") or line or 1), code, texts, commit)
        b.add(_ev(kind, f"{f.get('title') or 'Weakness'} (rule {rule}) matches {file}:{line}.", loc, "deterministic",
                       engine, ENGINE_VERSION, ref, ex, [], ok))
        if "iac" not in engines:
            b.lack(Missing("A data flow from attacker-controlled input to this line",
                           "A pattern match shows the weakness exists, not that an attacker's data reaches it.",
                           "Python taint analysis covers request data; for other languages, runtime testing can prove it."))
    for c in f.get("corroborated_by") or []:
        # Another engine matched the same weakness on the same line: evidence, re-verified against the tree like the rest.
        cline = int(c.get("line") or line or 1)
        rule = c.get("rule") or c.get("engine")
        code = "" if rule in STRUCTURAL_RULES else (c.get("code") or "")
        loc, ex, ok = code_locator(file, max(cline, 1), cline, code, texts, commit)
        b.add(_ev("pattern_match", f"{CORROBORATING.get(c.get('engine'), c.get('engine'))} rule {rule} independently matches "
                                   f"{file}:{cline}.", loc, "deterministic", c.get("engine") or "code", ENGINE_VERSION, ref, ex, [], ok))
    if len(engines) > 1:
        b.assume(Assumption(f"Reported independently by {', '.join(engines)}.", "raises", "detection"))
    if f.get("status") != "confirmed":
        b.assume(Assumption("Static analysis only: the weakness has not been exercised at runtime.", "neutral", "exploitability"))
        b.lack(Missing("Runtime proof", "Only a request that exercises the weakness shows it is exploitable as deployed.",
                       "Link the deployed asset to this repository and run a web scan."))
    return b


# ---------------------------------------------------------------------------------------------------------- dependencies
def _dep(f: Dict, texts, commit) -> EvidenceBundle:
    ref = f.get("fingerprint")
    b = EvidenceBundle(ref, "dep")
    ev = f.get("evidence") or {}
    decl = None
    if ev.get("file"):
        loc, ex, ok = code_locator(ev["file"], int(ev.get("line") or 1), None, "", texts, commit)
        decl = b.add(_ev("config", f"{f.get('parameter') or 'The package'} is declared in {ev['file']}"
                              + (f":{ev['line']}" if ev.get("line") else "") + (" (direct dependency)." if ev.get("direct") else " (transitive dependency)."),
                              loc, "deterministic", "sca", ENGINE_VERSION, ref, ex, [], ok and bool(ev.get("line"))))
    for adv in (ev.get("advisories") or [])[:40]:
        if not adv.get("id"):
            continue
        b.add(_ev("advisory", f"{adv['id']}: {adv.get('summary') or 'advisory'}", Locator("external", source="osv", ref=adv["id"]),
                       "external", "sca", ENGINE_VERSION, ref, None, [decl.id] if decl else [], True))
    reach = (f.get("intel") or {}).get("reachable")
    if reach is False:
        b.assume(Assumption("No import of this package was found in the code (import-level heuristic).", "lowers", "reachability"))
    elif reach is True:
        b.assume(Assumption("The package is imported by the code; whether the vulnerable function is called is not known.",
                            "neutral", "reachability"))
    b.lack(Missing("Whether the vulnerable functions of the package are called",
                   "An advisory applies to specific code in the package; unused code cannot be exploited through this application.",
                   None))
    return b


# ---------------------------------------------------------------------------------------------------------- web
def _http_locator(url: str, scan_id: Optional[str], request: Optional[str], response: Optional[str]) -> Locator:
    method = (request or "").split(" ", 1)[0] if request else None
    return Locator("http", scan_id=scan_id, url=url, method=method if method and method.isupper() else None,
                   request_sha256=_sha(request), response_sha256=_sha(response))


def _web(f: Dict, scan_id: Optional[str], simulation: bool) -> EvidenceBundle:
    ref = f.get("fingerprint")
    b = EvidenceBundle(ref, "web")
    ev = f.get("evidence") or {}
    url = ev.get("url") or f.get("url") or ""
    path = urlsplit(url).path or "/"
    status = f.get("status")
    if url and (ev.get("request") or ev.get("response") or ev.get("snippet") or ev.get("match") or ev.get("payload")):
        if ev.get("how_detected"):
            claim = f"{path}: {ev['how_detected']}"
        elif ev.get("match"):
            claim = f"The response from {path} contained the indicator {str(ev['match'])[:80]!r}"
        else:
            claim = f"Response recorded from {path} for {f.get('title') or f.get('check_id')}"
        excerpt = redact(str(ev.get("match"))[:500]) if ev.get("match") else None
        recorded = bool(ev.get("request") and ev.get("response"))
        b.add(_ev("runtime_response", claim, _http_locator(url, scan_id, ev.get("request"), ev.get("response")),
                       "runtime", "web", ENGINE_VERSION, ref, excerpt, [], recorded))
        if ev.get("reproduced") is True:
            b.assume(Assumption("The indicator came back when the recorded request was replayed.", "raises", "detection"))
        elif ev.get("reproduced") is False:
            b.assume(Assumption("The indicator did not come back when the recorded request was replayed.", "lowers", "detection"))
    sim = ev.get("simulation") or {}
    probes = sim.get("probes") or ev.get("probes") or []
    prev: List[str] = []
    for p in probes[:20]:
        if not p.get("url"):
            continue
        basis = f"{p.get('method')}|{p.get('url')}|{p.get('identity')}|{p.get('status')}|{p.get('length')}"
        loc = Locator("http", scan_id=scan_id, url=p["url"], method=p.get("method"), response_sha256=_sha(basis))
        who = p.get("identity") or "anonymous"
        claim = f"{p.get('label') or 'Probe'}: {p.get('method') or 'GET'} {urlsplit(p['url']).path or '/'} as {who} returned " \
                f"HTTP {p.get('status')}" + (f" ({p['note']})" if p.get("note") else "")
        e = b.add(_ev("runtime_response", claim, loc, "runtime", "simulation", ENGINE_VERSION, ref, None, prev, True))
        prev = [e.id]
    if not b.evidence and url:
        b.add(_ev("runtime_response", f"{f.get('title') or f.get('check_id')} observed at {path}",
                       _http_locator(url, scan_id, None, None), "runtime", "web", ENGINE_VERSION, ref, None, [], False))
        b.assume(Assumption("No request and response were recorded with this finding.", "lowers", "detection"))
    if status == "potential":
        b.assume(Assumption("The scanner saw an indicator, not a demonstrated exploit.", "neutral", "exploitability"))
        b.lack(Missing("A source-level root cause", "Linking the finding to code shows whether the indicator reflects a real data flow.",
                       "Link this asset to its repository."))
    if simulation and status == "confirmed":
        b.assume(Assumption("Confirmed by contrasting identities (the simulation requires a contrast before confirming).",
                            "raises", "detection"))
    return b


# ---------------------------------------------------------------------------------------------------------- cloud
def _cloud(f: Dict, assessment_id: Optional[str]) -> EvidenceBundle:
    ref = f.get("fingerprint")
    b = EvidenceBundle(ref, "cloud")
    ev = f.get("evidence") or {}
    api = ev.get("api") if isinstance(ev, dict) else None
    loc = Locator("cloud", assessment_id=assessment_id, api=api or f"{f.get('service')}:Describe", resource=str(f.get("resource")))
    b.add(_ev("config", f"{f.get('title')} ({f.get('resource')})", loc, "runtime", "cloud", ENGINE_VERSION, ref, None, [], True))
    return b


# ---------------------------------------------------------------------------------------------------------- attack paths
def for_path_step(step: Dict, pentest_id: str, origin: str = "", finding_ref: Optional[str] = None,
                  derived_from: Iterable[str] = ()) -> Optional[Evidence]:
    """A pentest step that was attempted becomes runtime evidence; one that was not is not evidence at all."""
    if not step.get("attempted", True):
        return None
    ev = step.get("evidence") or {}
    url = ev.get("url") or origin
    if not url:
        return None
    claim = f"{step.get('title')}: {'demonstrated' if step.get('proven') else 'attempted, not demonstrated'}"
    return _ev("runtime_response", claim, _http_locator(url, pentest_id, ev.get("request"), ev.get("response")), "runtime",
                    "pentest", ENGINE_VERSION, finding_ref, None, list(derived_from), bool(step.get("proven")))


def llm_note(claim: str, cites: List[Evidence], finding_ref: Optional[str], model: str) -> Evidence:
    """An LLM statement is only stored attached to code it cited; it is never verified evidence on its own."""
    code = next((e for e in cites if e.locator.kind == "code"), None)
    if code is None:
        raise ValueError("an LLM note must cite code evidence")
    return _ev("llm_note", claim, code.locator, "llm", model, "", finding_ref, None, [e.id for e in cites], False)


__all__ = ["for_finding", "for_path_step", "llm_note", "verify_code", "code_locator", "shape_of", "redact", "normalize_excerpt"]
