"""Attack-chain correlation, control-effectiveness states, reproduction and confidence scoring, and the catalog's
handling of the new capabilities."""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app import catalog, chains, controls, validation  # noqa: E402
from app.models import Finding  # noqa: E402


def F(cid, status="confirmed", sev="medium", **kw):
    return {"check_id": cid, "status": status, "severity": sev, "title": cid, "fingerprint": cid.lower(), "url": "https://x/a", **kw}


def test_low_findings_combine_into_a_higher_chain():
    fs = [F("A05-XSS-REFLECTED", sev="medium"), F("A07-COOKIE-HTTPONLY", sev="low")]
    out = chains.correlate(fs)
    c = next(c for c in out if c["rule"] == "session_hijack")
    assert c["severity"] == "high" and c["escalates"] and c["status"] == "hypothesis"  # victim step is a hypothesis
    assert c["findings"] == ["a05-xss-reflected", "a07-cookie-httponly"]
    assert any(s["status"] == "hypothesis" for s in c["steps"])


def test_hypothesis_chains_are_never_critical_and_evidence_is_explicit():
    out = chains.correlate([F("A07-JWT-SIG-NOT-VERIFIED", sev="high")])
    c = next(c for c in out if c["rule"] == "token_forgery")
    assert c["status"] == "hypothesis" and c["severity"] == "high" and c["validate_with"] == "attack_path"
    assert chains.correlate([F("A02-HDR-CLICKJACK")]) == []  # no state-changing form, no chain


def test_chain_ids_are_stable_and_findings_annotated():
    fs = [F("API1-BOLA", sev="high"), F("API3-EXCESSIVE-DATA", sev="medium")]
    a, b = chains.correlate(fs), chains.correlate(list(reversed(fs)))
    assert [c["id"] for c in a] == [c["id"] for c in b]
    chains.apply_to_findings(fs, a)
    assert fs[0]["chains"] == [a[0]["id"]] and a[0]["severity"] == "high"


def test_controls_states_from_findings_and_shared_records():
    fs = [F("A01-CORS-REFLECT", sev="high"), F("A06-RATE-LIMIT-BYPASS", sev="medium")]
    shared = {"rate_limit": {"state": "bypassed", "tests": [{"name": "header:X-Forwarded-For", "result": "bypassed"}]},
              "jwt": {"state": "tested", "tests": [{"name": "alg_none", "result": "rejected"}], "endpoint": "https://x/api/me"}}
    out = controls.build(fs, ["A01", "A02", "A04", "A05", "A06", "A07", "A10"], shared,
                         {"forms": [{"method": "POST", "action": "https://x/p"}]}, active=True, authenticated=True)
    st = {c["id"]: c["state"] for c in out["controls"]}
    assert st["cors"] == "bypassed" and st["rate_limit"] == "bypassed" and st["authentication_tokens"] == "tested"
    assert st["mfa"] == "not_testable" and st["csrf"] == "present" and st["output_encoding"] == "tested"
    assert out["controls"][0]["state"] == "bypassed"  # worst first
    out2 = controls.build([], ["A02"], {}, {}, active=False)
    assert {c["id"]: c["state"] for c in out2["controls"]}["query_safety"] == "not_testable"  # module did not run


def test_reproduction_downgrades_findings_that_do_not_reproduce():
    class Ctx:
        def __init__(self, body):
            self.body = body

        async def req(self, method, url, **kw):
            return SimpleNamespace(text=self.body)

    def mk():
        return Finding(check_id="A05-SQLI-ERROR", owasp="A05", title="t", severity="critical", status="confirmed", confidence="firm",
                       description="", evidence={"url": "https://x/p?id=1'", "match": "SQLSTATE[42000]",
                                                 "request": "GET /p?id=1' HTTP/1.1\nHost: x"})
    f = mk()
    stats = asyncio.run(validation.reproduce(Ctx("...SQLSTATE[42000] syntax..."), [f]))
    assert stats == {"replayed": 1, "reproduced": 1, "downgraded": 0} and f.evidence["reproduced"] is True
    g = mk()
    asyncio.run(validation.reproduce(Ctx("all fine"), [g]))
    assert g.status == "potential" and g.confidence == "tentative" and "downgraded" in g.evidence["reproduction_note"]
    d = g.to_dict()
    validation.annotate([d, f.to_dict()])
    assert d["verification"] == "not_reproduced" and d["confidence_score"] < validation.confidence_score(f.to_dict())
    assert any("curl" in s for s in validation.repro_steps(f.to_dict()))


def test_curl_masks_session_headers():
    c = validation.curl({"url": "https://x/a", "request": "POST /a HTTP/1.1\nCookie: sid=abcdef…[masked]\nContent-Type: application/json\n\n{\"a\":1}"})
    assert "<your Cookie value>" in c and "sid=" not in c and "--data-raw" in c


def test_new_capabilities_on_free_and_saved_catalogs_gain_them():
    free = catalog.DEFAULT_CATALOG["divisions"]["web"]["free"]["capabilities"]
    pro = catalog.DEFAULT_CATALOG["divisions"]["web"]["professional"]["capabilities"]
    assert {"web.sast", "web.control_validation", "web.attack_chains"} <= set(free)
    assert "web.sast_deep" in pro and "web.sast_deep" not in free
    for k in ("web.sast", "web.sast_deep", "web.control_validation", "web.attack_chains"):
        assert catalog.CAPABILITIES[k]["implemented"] is True
    import copy
    old = copy.deepcopy(catalog.DEFAULT_CATALOG)
    for t in old["divisions"]["web"].values():
        t["capabilities"] = [c for c in t["capabilities"] if c not in ("web.sast", "web.sast_deep", "web.attack_chains")]
    old["divisions"]["web"]["enterprise"]["capabilities"].append("web.attack_chains")  # an admin decided: only Enterprise
    doc = catalog.with_new_capabilities(catalog.validate(old))
    w = doc["divisions"]["web"]
    assert "web.sast" in w["free"]["capabilities"] and "web.sast_deep" in w["professional"]["capabilities"]
    assert "web.attack_chains" not in w["free"]["capabilities"]  # the admin's decision is kept
