"""SARIF 2.1.0 for code findings, shared by the server's reports and the CLI's local scan."""
from __future__ import annotations

import json


def code_sarif(findings, information_uri: str = "") -> str:
    """SARIF 2.1.0 for repository code findings, with file/line regions and taint traces as codeFlows, so GitHub and
    GitLab code scanning show them inline on the source."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    sec = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
    rules, seen, results = [], {}, []
    for f in findings:
        cid = f.get("check_id") or f.get("rule") or "CATAPHRACT"
        if cid not in seen:
            seen[cid] = len(rules)
            rules.append({"id": cid, "name": cid.replace("-", ""), "shortDescription": {"text": (f.get("title") or "")[:200]},
                          "fullDescription": {"text": (f.get("description") or "")[:1000]},
                          "help": {"text": ((f.get("remediation") or "") + ("\n\nSecure example:\n" + f["secure_example"] if f.get("secure_example") else ""))[:3000]},
                          **({"helpUri": f["references"][0]} if f.get("references") else {}),
                          "properties": {"tags": ["security", f.get("owasp", "")] + ([f["cwe"]] if f.get("cwe") else []),
                                         "security-severity": str(sec.get(f.get("severity"), 0.0))}})
        loc = {"physicalLocation": {"artifactLocation": {"uri": f.get("file") or ""},
                                    **({"region": {"startLine": int(f["line"]), "endLine": int(f.get("end_line") or f["line"])}} if f.get("line") else {})}}
        r = {"ruleId": cid, "ruleIndex": seen[cid], "level": level.get(f.get("severity"), "note"),
             "message": {"text": (f.get("title") or "") + (f" — {f['description']}" if f.get("description") else "")[:900]},
             "locations": [loc], "partialFingerprints": {"cataphract/v1": f.get("fingerprint", "")},
             "properties": {"engines": f.get("engines") or [f.get("engine")], "confidence": f.get("confidence"),
                            "baseline": f.get("baseline", "new")}}
        a = f.get("assessment") or {}
        if a:   # SI-S4: the assessment's verdicts, when the finding has one
            pr = a.get("priority") or {}
            r["properties"].update({"exploitability": (a.get("exploitability") or {}).get("verdict"),
                                    "reachability": (a.get("reachability") or {}).get("verdict"),
                                    "priorityScore": pr.get("score"), "tier": pr.get("tier")})
            r["properties"] = {k: v for k, v in r["properties"].items() if v is not None}
        if f.get("trace"):
            r["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": s.get("file") or ""},
                                                   "region": {"startLine": int(s.get("line") or 1)}},
                              "message": {"text": s.get("note") or s.get("code") or ""}}} for s in f["trace"]]}]}]
        results.append(r)
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Cataphract Code", **({"informationUri": information_uri} if information_uri else {}), "rules": rules}},
        "results": results}]}, indent=1)
