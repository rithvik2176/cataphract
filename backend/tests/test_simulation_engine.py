"""Attack simulation end-to-end through the real engine/planner/probes against the sim_lab.

The vulnerable lab must yield confirmed SIM findings backed by recorded requests; the hardened twin
must yield none (no false positives). Confirmations come only from real traffic, never mocked.
"""
import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "testlab"))

from app.checks.base import ScanContext  # noqa: E402
from app.models import CONFIRMED, POTENTIAL, ApiIdentity  # noqa: E402
from app.net import Resp  # noqa: E402
from app.simulation import engine  # noqa: E402
from sim_lab import build_app  # noqa: E402

T = "http://sim.test"


class FakeClient:
    def __init__(self, app, cfg):
        from fastapi.testclient import TestClient
        self.tc = TestClient(app, base_url=T, raise_server_exceptions=False)
        self.cfg = cfg
        self.count, self.max = 0, 100000

    def remaining(self):
        return self.max - self.count

    async def request(self, method, url, *, headers=None, content=None, follow_redirects=True, max_body=2_000_000,
                      send_cookies=True, **kw):
        self.count += 1
        h = dict(self.cfg.custom_headers)
        h.update(headers or {})
        h = {k: v for k, v in h.items() if v is not None}
        t0 = time.monotonic()
        r = self.tc.request(method, url, content=content, headers=h, follow_redirects=follow_redirects)
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers),
                    body=r.content, elapsed=time.monotonic() - t0, req_headers=h, req_body=None)

    async def close(self):
        pass


class FakeScan:
    def __init__(self, site_summary, features=None):
        self.findings = []
        self.site_summary = site_summary
        self.meta = {"features": features} if features is not None else {}

    def on_finding(self, f):
        self.findings.append(f)

    def log(self, *a, **k):
        pass


def _summary():
    def ep(path, params=()):
        return {"url": T + path, "params": list(params)}
    return {
        "pages": [{"url": T + "/", "status": 200, "title": "Sim Shop"}],
        "endpoints": [ep("/orders/1"), ep("/orders/2"), ep("/admin/panel"), ep("/api/report")],
        "js_endpoints": [], "forms": [],
    }


def _ctx(vulnerable, seed_findings=(), features=None):
    idents = [ApiIdentity(name="alice", role="user", headers={"Cookie": "sid=sid-alice"}),
              ApiIdentity(name="bob", role="user", headers={"Cookie": "sid=sid-bob"}),
              ApiIdentity(name="root", role="admin", headers={"Cookie": "sid=sid-root"})]
    cfg = SimpleNamespace(custom_headers={}, identities=idents, submit_forms=False, max_injection_points=40,
                          timeout_s=5, max_requests=100000)
    scan = FakeScan(_summary(), features)
    ctx = ScanContext(scan, FakeClient(build_app(vulnerable), cfg), cfg, T + "/")
    for f in seed_findings:
        ctx.add(**f)
    return ctx, scan, idents


def _run(coro):
    return asyncio.run(coro)


def _ids(scan):
    return {f.check_id for f in scan.findings}


def test_vulnerable_lab_confirms_access_control_flaws():
    ctx, scan, idents = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=idents))

    ids = _ids(scan)
    assert "SIM-IDOR-CONFIRMED" in ids
    assert "SIM-UNAUTH-ACCESS" in ids
    assert "SIM-PRIV-ESC-VERTICAL" in ids

    # every SIM finding is confirmed and carries recorded request evidence
    for f in scan.findings:
        if f.check_id.startswith("SIM-"):
            assert f.status == CONFIRMED
            assert f.evidence.get("probes"), "a confirmation must carry recorded requests"
            assert len(f.evidence["probes"]) >= 2

    # the model and confirmed/hypothetical split are reported
    assert result["model"]["counts"]["identities"] == 4   # anonymous + 3
    assert result["counts"]["confirmed"] >= 3
    assert all(r["outcome"]["result"] == "confirmed" for r in result["confirmed"])
    assert result["requests"] > 0


def test_hardened_lab_has_no_false_positives():
    ctx, scan, idents = _ctx(vulnerable=False)
    result = _run(engine.run_simulation(ctx, identities=idents))
    assert not any(f.check_id.startswith("SIM-") for f in scan.findings)
    assert result["counts"]["confirmed"] == 0
    # the surface model is still produced
    assert result["model"]["counts"]["routes"] >= 3


def test_confirmed_idor_upgrades_existing_indicator():
    seed = [dict(check_id="A01-IDOR", owasp="A01", title="Sequential object identifier accessible (possible IDOR)",
                 status=POTENTIAL, description="Indicator only.", url=T + "/orders/1", parameter="oid",
                 confidence="tentative")]
    ctx, scan, idents = _ctx(vulnerable=True, seed_findings=seed)
    _run(engine.run_simulation(ctx, identities=idents))
    idor = [f for f in scan.findings if f.check_id == "A01-IDOR"][0]
    assert idor.status == CONFIRMED and idor.confidence == "certain"
    assert idor.evidence.get("simulation")
    # the upgrade replaces the separate SIM-IDOR finding for that route
    assert "SIM-IDOR-CONFIRMED" not in _ids(scan)


def test_no_identities_builds_model_only():
    ctx, scan, _ = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=[]))
    assert not any(f.check_id.startswith("SIM-") for f in scan.findings)
    assert result["requests"] == 0
    assert result["model"]["counts"]["routes"] >= 3


def test_agents_and_paths_and_regression():
    from app.simulation import agents, paths, regression
    from app.simulation.model import build_model

    idents = [ApiIdentity(name="alice", role="user", headers={"Cookie": "sid=sid-alice"}),
              ApiIdentity(name="bob", role="user", headers={"Cookie": "sid=sid-bob"}),
              ApiIdentity(name="root", role="admin", headers={"Cookie": "sid=sid-root"})]
    m = build_model(T, _summary(), findings=[], identities=idents)

    # agents raise hypotheses of all three kinds; code agent boosts route priority
    hyps = agents.collect_hypotheses(m, code_findings=[{"check_id": "SAST-MISSING-AUTH", "route": "/admin/panel"}])
    kinds = {h.kind for h in hyps}
    assert {"unauth_access", "cross_identity", "vertical_escalation"} <= kinds
    boosted = [h for h in hyps if "/admin/panel" in h.route_template and "Repository analysis" in h.rationale]
    assert boosted

    # confirmed outcomes rank into scored attack paths (vertical esc outranks unauth)
    vuln_ctx, scan, _ = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(vuln_ctx, identities=idents))
    assert result["paths"] and result["paths"][0]["score"] >= result["paths"][-1]["score"]
    assert any(p["kind"] == "vertical_escalation" for p in result["paths"])

    # regression replay: recipes from the vulnerable run still regress on the vulnerable app,
    # and report as fixed against the hardened app
    recipes = regression.recipes_from(result)
    assert recipes
    again_vuln, _, _ = _ctx(vulnerable=True)
    rv = _run(regression.replay(again_vuln, recipes, idents))
    assert rv["regressions"] >= 3 and rv["fixed"] == 0
    hardened, _, _ = _ctx(vulnerable=False)
    rh = _run(regression.replay(hardened, recipes, idents))
    assert rh["fixed"] >= 3 and rh["regressions"] == 0
