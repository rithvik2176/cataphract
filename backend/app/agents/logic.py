"""Business-logic testing on customer-described workflows (Business Logic Testing Agent).

Automated scanners cannot know what a workflow is supposed to enforce, so the customer describes the flows that
matter (checkout, approval, transfer...) as ordered requests made with a test account. The agent then:
  * replays the full flow to get a baseline for the final step
  * step skipping: sends the final step on its own (no preceding steps). If it succeeds like the full flow did, the
    server is not enforcing the sequence (e.g. confirming an order without paying)
  * value tampering: on the final step's JSON body, sets numeric business fields (price, amount, quantity, discount…)
    to 0 and to a negative value. If the server accepts and echoes the tampered value, it trusts client values
All requests go through the SSRF-guarded client and must stay on the target origin. These tests send writes, so the
workflow only runs after an org admin approves the "business logic writes" checkpoint. Use test accounts and
synthetic data.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlsplit

from ..checks.base import similarity
from ..models import POTENTIAL

NUMERIC_FIELDS = re.compile(r"^(price|unit_?price|amount|total|subtotal|quantity|qty|discount|fee|cost|credit|balance|points)$", re.I)
MAX_WORKFLOWS, MAX_STEPS = 5, 8


def validate_workflows(workflows: List[Dict], target: str) -> List[Dict]:
    origin = urlsplit(target)
    out = []
    for w in (workflows or [])[:MAX_WORKFLOWS]:
        steps = []
        for s in (w.get("steps") or [])[:MAX_STEPS]:
            method = str(s.get("method", "GET")).upper()
            if method not in ("GET", "POST", "PUT", "PATCH"):
                raise ValueError("workflow steps may use GET, POST, PUT or PATCH (never DELETE)")
            url = urljoin(target, str(s.get("path") or s.get("url") or "/"))
            u = urlsplit(url)
            if (u.scheme, u.netloc) != (origin.scheme, origin.netloc):
                raise ValueError("workflow steps must stay on the target origin")
            body = s.get("body")
            if body is not None and not isinstance(body, (dict, list, str)):
                raise ValueError("step body must be JSON or a string")
            steps.append({"method": method, "url": url, "body": body, "content_type": s.get("content_type")})
        if len(steps) >= 1:
            out.append({"name": str(w.get("name") or f"workflow {len(out) + 1}")[:80], "steps": steps})
    return out


async def _send(client, step: Dict, headers: Dict[str, str], body_override=None):
    body = step["body"] if body_override is None else body_override
    h = dict(headers)
    content = None
    if body is not None:
        if isinstance(body, (dict, list)):
            content = json.dumps(body)
            h["Content-Type"] = step.get("content_type") or "application/json"
        else:
            content = str(body)
            h["Content-Type"] = step.get("content_type") or "application/x-www-form-urlencoded"
    return await client.request(step["method"], step["url"], content=content, headers=h, follow_redirects=False, max_body=200_000)


def _ok(r) -> bool:
    return r is not None and 200 <= r.status < 300


async def test_workflow(client, wf: Dict, headers: Dict[str, str], add) -> Dict:
    steps = wf["steps"]
    out = {"workflow": wf["name"], "steps": len(steps), "baseline": None, "skip": None, "tamper": []}
    last = None
    for s in steps:
        last = await _send(client, s, headers)
    if not _ok(last):
        out["baseline"] = f"final step returned {last.status if last else 'no response'}; tests need a successful baseline"
        return out
    out["baseline"] = last.status
    final = steps[-1]
    if len(steps) > 1:
        solo = await _send(client, final, headers)
        sim = similarity(last.text, solo.text) if _ok(solo) else 0.0
        out["skip"] = {"status": solo.status if solo else None, "similarity": round(sim, 2)}
        if _ok(solo) and sim >= 0.85:
            add(check_id="BL-STEP-SKIP", owasp="A06", url=final["url"], parameter=wf["name"], status=POTENTIAL, confidence="firm",
                severity="high", title=f"Workflow '{wf['name']}': final step succeeds without the preceding steps",
                description=f"The workflow has {len(steps)} steps. Sending only the last one ({final['method']} {final['url']}) returned "
                            f"HTTP {solo.status} with a response {int(sim * 100)}% similar to the complete flow's, so the server does not "
                            "appear to enforce the sequence. Confirm whether the skipped steps (e.g. payment, approval) were bypassed.",
                impact="Users can complete a business process without satisfying its earlier conditions.",
                remediation="Track workflow state server-side and verify every precondition in the final step.",
                cwe="CWE-841", evidence={"full_flow_final_status": last.status, "solo_status": solo.status, "similarity": round(sim, 2),
                                         "solo_response_excerpt": solo.text[:600]})
    if isinstance(final.get("body"), dict):
        for k, v in final["body"].items():
            if not NUMERIC_FIELDS.match(str(k)) or not isinstance(v, (int, float)) or isinstance(v, bool):
                continue
            for bad in (0, -1):
                body = {**final["body"], k: bad}
                r = await _send(client, final, headers, body_override=body)
                echoed = _ok(r) and re.search(r'["\']?%s["\']?\s*[:=]\s*%s(?:\.0+)?\b' % (re.escape(k), re.escape(str(bad))), r.text or "")
                out["tamper"].append({"field": k, "value": bad, "status": r.status if r else None, "echoed": bool(echoed)})
                if echoed:
                    add(check_id="BL-VALUE-TAMPER", owasp="A06", url=final["url"], parameter=k, status=POTENTIAL, confidence="firm",
                        severity="high", title=f"Workflow '{wf['name']}': server accepted {k}={bad}",
                        description=f"Setting {k} to {bad} in the final step was accepted (HTTP {r.status}) and the response reflects the "
                                    "tampered value, so the server appears to trust a client-supplied business value.",
                        impact="Free or negative-price orders, unauthorized credits or balance changes.",
                        remediation="Derive prices, totals and balances on the server and validate ranges on every write.",
                        cwe="CWE-472", evidence={"field": k, "value": bad, "status": r.status, "response_excerpt": r.text[:600]})
                    break
    return out
