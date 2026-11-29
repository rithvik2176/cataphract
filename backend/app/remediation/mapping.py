"""Finding → source-code root cause mapping (deterministic part of the Vulnerability Analyst).

Classification (never fabricated - every location comes from the AST/Semgrep):
  confirmed_source  runtime finding + mapped route + taint path from that parameter into a sink of the same class
  static_potential  matching weakness found by static analysis but not linked to this runtime finding
  runtime_only      vulnerability observed at runtime; no corresponding source-level evidence found
  unmappable        finding type cannot be attributed to application source code
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional
from urllib.parse import urlsplit

TRACEABLE = {"sqli", "xss", "cmdi", "path", "redirect", "ssti", "deser", "code"}
SEMGREP_ONLY = {"cors", "cookie", "secret"}
CONFIG_LEVEL = {"header", "dependency", "exposed", "crlf", "host"}


def vclass_of(check_id: str) -> Optional[str]:
    c = check_id.upper()
    table = [
        ("A05-SQLI", "sqli"), ("A05-XSS", "xss"), ("A05-DOM-XSS", "xss"), ("A05-CMDI", "cmdi"), ("A05-SSTI", "ssti"),
        ("A01-PATH-TRAVERSAL", "path"), ("A01-OPEN-REDIRECT", "redirect"), ("A01-CORS", "cors"),
        ("A07-COOKIE", "cookie"), ("A04-COOKIE", "cookie"), ("A08-DESERIALIZATION", "deser"), ("A04-SECRET", "secret"),
        ("A02-HDR", "header"), ("A02-CSP", "header"), ("A03-VULN-COMPONENT", "dependency"), ("A03-MANIFEST", "exposed"),
        ("A02-EXPOSED-FILE", "exposed"), ("A05-CRLF", "crlf"), ("A05-HOST-HEADER", "host"), ("A09-DEBUG", "header"),
        ("A10-STACK-TRACE", "header"),
        ("API-SQLI", "sqli"), ("API7-SSRF", "ssrf"), ("API8-CORS", "cors"), ("API8-VERBOSE", "header"),
        ("API1-BOLA", "authz"), ("API5-BFLA", "authz"), ("API2-NO-AUTH", "authz"),
        ("API3-EXCESSIVE", "exposure"), ("API3-MASS", "massassign"),
    ]
    for prefix, v in table:
        if c.startswith(prefix):
            return v
    return None


VCLASS_LABEL = {"sqli": "SQL injection", "xss": "Cross-site scripting", "cmdi": "OS command injection", "path": "Path traversal",
                "redirect": "Open redirect", "ssti": "Template injection", "deser": "Insecure deserialization", "code": "Code injection",
                "cors": "CORS misconfiguration", "cookie": "Insecure cookie flags", "secret": "Hard-coded secret",
                "header": "Missing security header / debug configuration", "dependency": "Vulnerable dependency",
                "exposed": "Exposed file", "crlf": "Header injection", "host": "Host header injection",
                "ssrf": "Server-side request forgery", "authz": "Missing authorization check",
                "exposure": "Excessive data exposure", "massassign": "Mass assignment"}
HANDLER_LEVEL = {"authz", "exposure", "massassign"}
AUTH_MARKERS = re.compile(r"current_user|get_current_\w+|request\.user|login_required|Depends\(\s*\w*auth|permission|role|owner|user_id\s*[!=]=|\.user\.id|is_admin", re.I)
OWNERSHIP_MARKERS = re.compile(r"owner|user_id\s*[!=]=|\.user_id\s*!?=|filter\([^)]*user|where[^\n]*user_id|== *user\[?[\"']?id|role\s*[!=]=|is_admin", re.I)
QUERY_HINTS = {"sqli": "sql query execute cursor select where", "xss": "html response render template escape",
               "cmdi": "subprocess system shell exec command", "path": "open file path read send_file",
               "redirect": "redirect url next location", "ssti": "template render string", "deser": "pickle yaml loads",
               "cors": "cors origin access control allow", "cookie": "set_cookie cookie session httponly secure",
               "secret": "key secret token password", "header": "middleware header security csp frame debug",
               "dependency": "requirements package dependencies version", "exposed": "static files mount directory"}


def investigate(ci, finding: Dict) -> Dict:
    vcls = vclass_of(finding.get("check_id", ""))
    url = finding.get("url") or ""
    path = urlsplit(url).path or "/"
    param = (finding.get("parameter") or "").strip()
    steps: List[str] = []
    out: Dict = {"vclass": vcls, "vclass_label": VCLASS_LABEL.get(vcls or "", "Unclassified"), "endpoint": path,
                 "parameter": param, "routes": [], "primary": None, "related": [], "semgrep": [], "config_candidates": [],
                 "investigation": steps}
    if vcls is None:
        out["classification"] = "unmappable"
        out["explanation"] = (f"Findings of type {finding.get('check_id')} describe transport, server or deployment behaviour "
                              "that cannot be attributed to application source code.")
        steps.append("Finding type is not mappable to source code.")
        return out

    # 1. endpoint → route handler
    routes = ci.find_routes(path) if url else []
    out["routes"] = routes
    steps.append(f"1. Endpoint {path}: " + (f"mapped to {len(routes)} route handler(s): " + ", ".join(
        f"{r.get('handler') or r['framework']} ({r['file']}:{r['line']})" for r in routes) if routes else "no matching route definition found in the repository."))

    if vcls in HANDLER_LEVEL:
        return _handler_level(ci, finding, out, routes, vcls, steps)

    # 2-6. taint traces of the same class
    same = [h for h in ci.hits if h.vclass == vcls]
    matched = []
    for h in same:
        if h.origin != "request" or not h.route:
            continue
        if not re.match(h.route["regex"], path.rstrip("/") or "/"):
            continue
        if param and param not in h.labels and not any(l.lower() == param.lower() for l in h.labels):
            continue
        matched.append(h)
    if param:
        steps.append(f"2. Request parameter '{param}' " + ("is consumed by the handler." if any(param in r.get("params", []) for r in routes) else
                                                         "was not found among statically declared handler parameters."))
    sg = [r for r in ci.semgrep.get("results", []) if r.get("vclass") == vcls]
    out["semgrep"] = sg[:30]
    if matched:
        h = matched[0]
        out["classification"] = "confirmed_source"
        out["primary"] = _hit(h, ci)
        steps.append(f"3. Traced '{', '.join(h.labels)}' through {len(h.steps)} step(s) to {h.sink}() at {h.file}:{h.line}.")
        steps.append(f"4. Root cause: {_why(vcls, h)}")
        out["explanation"] = (f"The runtime {VCLASS_LABEL[vcls]} finding on {path} is explained by source code: request parameter "
                              f"'{', '.join(h.labels)}' flows {'via ' + h.via_call + ' ' if h.via_call else ''}into {h.sink}() at {h.file}:{h.line}. {_why(vcls, h)}")
    else:
        if vcls in TRACEABLE:
            out["classification"] = "runtime_only"
            why = ("the mapped handler does not pass this parameter into a recognised sink" if routes else
                   "no route in the repository matches this endpoint (it may be served by another service, a proxy, or framework code the tracer does not model)")
            out["explanation"] = (f"The vulnerability was observed at runtime, but no source-level path was found: {why}. "
                                  "Cataphract will not guess a location; manual investigation or the LLM analyst (if enabled) is required.")
            steps.append("3. No taint path from this parameter to a matching sink was found.")
        elif vcls in SEMGREP_ONLY and sg:
            out["classification"] = "static_potential"
            out["primary"] = {"file": sg[0]["file"], "line": sg[0]["line"], "sink": sg[0]["rule"], "code": sg[0]["code"],
                              "steps": [], "labels": [], "context": ci.numbered(sg[0]["file"], sg[0]["line"] - 6, sg[0]["end_line"] + 6)}
            out["explanation"] = f"Static analysis rule {sg[0]['rule']} matches the reported {VCLASS_LABEL[vcls]} pattern; the link to the runtime finding is inferred, not traced."
            steps.append(f"3. Semgrep located {len(sg)} candidate location(s).")
        else:
            out["classification"] = "runtime_only"
            cands = _config_candidates(ci, vcls)
            out["config_candidates"] = cands
            out["explanation"] = ("This is a configuration/deployment-level issue observed at runtime. "
                                  + (f"Candidate configuration locations: {', '.join(c['file'] + ':' + str(c['line']) for c in cands[:4])}." if cands
                                     else "No relevant configuration was found in the repository."))
            steps.append(f"3. Searched configuration and middleware: {len(cands)} candidate location(s).")

    # 7. other locations with the same weakness
    prim = out.get("primary") or {}
    for h in same:
        if (h.file, h.line) == (prim.get("file"), prim.get("line")):
            continue
        out["related"].append({**_hit(h, ci, context=False), "classification": "static_potential",
                               "reason": "request-bound taint on another route" if h.origin == "request" else "built from function parameters (caller-dependent)"})
    for r in sg:
        if not any(x["file"] == r["file"] and x["line"] == r["line"] for x in out["related"]) and (r["file"], r["line"]) != (prim.get("file"), prim.get("line")):
            out["related"].append({"file": r["file"], "line": r["line"], "sink": r["rule"], "code": r["code"], "classification": "static_potential",
                                   "reason": f"Semgrep {r['rule']}", "labels": [], "steps": []})
    steps.append(f"5. Same underlying weakness elsewhere: {len(out['related'])} location(s).")
    return out


def _handler_level(ci, finding: Dict, out: Dict, routes: List[Dict], vcls: str, steps: List[str]) -> Dict:
    """Authorization / property-exposure flaws live in the route handler. The handler is located
    precisely, but *why* it is wrong is inferred from its code → static_potential, never confirmed."""
    func = None
    for r in routes:
        func = next((f for f in ci.py.funcs if f.file == r["file"] and f.line == r["line"]), None)
        if func:
            break
    if not func:
        out["classification"] = "runtime_only"
        out["explanation"] = ("The API behaviour was confirmed at runtime, but the handler for this endpoint was not found in the repository "
                              "(it may be generated, proxied, or written in an unsupported framework).")
        steps.append("2. No handler located.")
        return out
    # inspect code only: comments/docstrings (e.g. "# no ownership check") must not count as evidence
    src = re.sub(r"(?m)#.*$", "", ci.snippet(func.file, func.line, func.end_line))
    src = re.sub(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'', "", src)
    deps = " ".join(func.decorators) + " " + src
    has_auth = bool(AUTH_MARKERS.search(deps))
    has_owner = bool(OWNERSHIP_MARKERS.search(src))
    returns_raw = bool(re.search(r"return\s+(?:\w+\.)?(?:get|query|objects|USERS|\w+)\b[^\n]*$", src, re.M)) and not re.search(r"response_model|schema|serializ|public\(|dump\(|to_dict\(", deps)
    if vcls == "authz":
        why = ("the handler authenticates the caller but never compares the requested object's owner (or the caller's role) with the caller"
               if has_auth and not has_owner else
               "the handler does not reference the authenticated caller at all" if not has_auth else
               "the handler references ownership/role data, but the check does not cover this request path; review the condition")
        fix = "Scope the lookup to the caller (owner_id == current_user.id) or check the required role, and return 404/403 otherwise."
    elif vcls == "exposure":
        why = ("the handler returns the stored object (or a filtered copy of it) instead of an explicit response model"
               if returns_raw or "items()" in src else "sensitive fields are included in the serialised response")
        fix = "Return an explicit allow-listed response model containing only the fields clients need."
    else:
        why = "the request body is bound/applied without restricting which properties the client may set"
        fix = "Bind the body to an input model listing only client-writable fields; never copy arbitrary keys onto the stored object."
    out["classification"] = "static_potential"
    out["primary"] = {"file": func.file, "line": func.line, "sink": func.qualname, "code": ci.snippet(func.file, func.line, func.line).strip(),
                      "labels": [], "function": func.qualname, "route": func.route.__dict__ if func.route else None, "origin": "handler",
                      "steps": [{"file": func.file, "line": func.line, "code": (func.decorators[0] if func.decorators else "")[:200],
                                 "note": f"Route handler {func.qualname}() serves {out['endpoint']}"}],
                      "context": ci.numbered(func.file, max(1, func.line - len(func.decorators) - 1), func.end_line + 1)}
    out["explanation"] = (f"The runtime {VCLASS_LABEL[vcls].lower()} on {out['endpoint']} was located in {func.qualname}() at "
                          f"{func.file}:{func.line}. Static inspection suggests {why}. {fix}")
    steps.append(f"2. Handler {func.qualname}() located; caller-auth reference: {'yes' if has_auth else 'no'}; ownership/role check: {'yes' if has_owner else 'no'}.")
    steps.append("3. Authorization intent cannot be proven statically, so this is reported as static_potential.")
    return out


def _hit(h, ci, context=True) -> Dict:
    d = {"file": h.file, "line": h.line, "sink": h.sink, "code": h.code, "labels": h.labels, "function": h.function,
         "route": {k: v for k, v in (h.route or {}).items() if k != "regex"} or None, "origin": h.origin, "steps": h.steps,
         "via_call": h.via_call, "call_pos": list(h.call_pos), "arg_pos": list(h.arg_pos) if h.arg_pos else None}
    if context:
        d["context"] = ci.numbered(h.file, max(1, h.line - 8), h.line + 6)
    return d


def _why(vcls: str, h) -> str:
    return {
        "sqli": "The query is assembled with string formatting/concatenation instead of bound parameters, so input can alter SQL syntax.",
        "xss": "Untrusted input is interpolated into HTML without contextual output encoding.",
        "cmdi": "Input is passed to a shell, so metacharacters can inject additional commands.",
        "path": "Input is used to build a filesystem path without canonicalisation or an allow-list.",
        "redirect": "The redirect target comes directly from the request and is not restricted to same-site paths.",
        "ssti": "User input is compiled as a template.",
        "deser": "Untrusted bytes are deserialized with a gadget-capable deserializer.",
        "code": "Input is evaluated as code.",
    }.get(vcls, "")


def _config_candidates(ci, vcls: str) -> List[Dict]:
    cats = ci.inv.get("catalogs", {})
    out = []
    if vcls in ("header", "host", "crlf"):
        for e in cats.get("security_middleware", []):
            out += [{"file": l["file"], "line": l["line"], "label": e["label"]} for l in e["locations"]]
        for a in ci.py.app_objects:
            out.append({"file": a["file"], "line": a["line"], "label": f"{a['kind']} application object"})
    if vcls == "dependency":
        out += [{"file": m["path"], "line": 1, "label": f"{m['ecosystem']} manifest"} for m in ci.inv.get("manifests", [])]
    if vcls == "exposed":
        out += [{"file": c, "line": 1, "label": "deployment/config file"} for c in ci.inv.get("config_files", [])[:10]]
        out += [{"file": h["file"], "line": h["line"], "label": "static file route/mount"} for h in ci.grep(r"StaticFiles\(|send_from_directory|express\.static|FileResponse", 10)]
    return out[:20]


def retrieval_query(finding: Dict, analysis: Dict) -> str:
    seg = " ".join(re.split(r"[/_\-.]", analysis.get("endpoint", "")))
    return f"{seg} {analysis.get('parameter', '')} {QUERY_HINTS.get(analysis.get('vclass') or '', '')} {finding.get('title', '')}"
