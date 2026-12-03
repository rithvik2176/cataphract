"""Attack simulation end-to-end through the real engine/recon/planner/probes against testlab/sim_lab.py.

The vulnerable lab must yield confirmed SIM findings backed by recorded requests. The hardened twin must yield none,
and the false-positive traps (a public API, a user's own dashboard, a shared catalogue, an administrator reading
everyone's orders) must never be confirmed in either mode. Confirmations come only from real traffic, never mocked.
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
ALICE = ApiIdentity(name="alice", role="user", headers={"Cookie": "sid=sid-alice"})
BOB = ApiIdentity(name="bob", role="user", headers={"Cookie": "sid=sid-bob"})
ROOT_ADMIN = ApiIdentity(name="root", role="admin", headers={"Cookie": "sid=sid-root"})


class FakeClient:
    """Routes the scan client's requests into the in-process lab (headers and None-removal as SafeClient does)."""
    def __init__(self, app, cfg):
        from fastapi.testclient import TestClient
        self.tc = TestClient(app, base_url=T, raise_server_exceptions=False)
        self.cfg = cfg
        self.count, self.max = 0, 100000
        self.log = []

    def remaining(self):
        return self.max - self.count

    async def request(self, method, url, *, headers=None, content=None, follow_redirects=True, max_body=2_000_000,
                      send_cookies=True, **kw):
        self.count += 1
        h = dict(self.cfg.custom_headers)
        h.update(headers or {})
        h = {k: v for k, v in h.items() if v is not None}
        self.log.append((method, url, h.get("Cookie")))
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


def _summary(*extra):
    """What a crawl of the lab surfaces: listing pages plus one sample object URL per object route."""
    paths = ["/", "/orders", "/dashboard", "/catalog", "/admin/panel", "/api/report", "/api/products",
             "/orders/1", "/catalog/10", *extra]
    return {"pages": [{"url": T + "/", "status": 200, "title": "Sim Shop"}],
            "endpoints": [{"url": T + p, "params": []} for p in paths], "js_endpoints": [], "forms": []}


def _ctx(vulnerable, seed_findings=(), summary=None, app=None):
    cfg = SimpleNamespace(custom_headers={}, identities=[], submit_forms=False, max_injection_points=40,
                          timeout_s=5, max_requests=100000)
    scan = FakeScan(summary or _summary())
    ctx = ScanContext(scan, FakeClient(app or build_app(vulnerable), cfg), cfg, T + "/")
    for f in seed_findings:
        ctx.add(**f)
    return ctx, scan


def _run(coro):
    return asyncio.run(coro)


def _sim_ids(scan):
    return sorted(f.check_id for f in scan.findings if f.check_id.startswith("SIM-"))


def test_vulnerable_lab_confirms_each_flaw_with_evidence():
    ctx, scan = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    by = {f.check_id: f for f in scan.findings}
    assert set(_sim_ids(scan)) == {"SIM-IDOR-CONFIRMED", "SIM-UNAUTH-ACCESS", "SIM-PRIV-ESC-VERTICAL"}
    assert by["SIM-IDOR-CONFIRMED"].url.endswith("/orders/1")          # an order shown only to alice, read by bob
    assert by["SIM-UNAUTH-ACCESS"].url.endswith("/api/report")         # bob/alice refused, anonymous served
    assert by["SIM-PRIV-ESC-VERTICAL"].url.endswith("/admin/panel")    # alice gets root's admin view
    for f in scan.findings:
        if f.check_id.startswith("SIM-"):
            assert f.status == CONFIRMED and len(f.evidence["probes"]) >= 3
    assert result["model"]["counts"]["owned_objects"] == 2            # /orders/1 (alice), /orders/2 (bob)
    assert result["counts"]["confirmed"] == 3 and result["requests"] > 0
    assert all(r["outcome"]["result"] == "confirmed" for r in result["confirmed"])


def test_hardened_lab_and_traps_confirm_nothing():
    ctx, scan = _ctx(vulnerable=False)
    result = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    assert _sim_ids(scan) == []
    assert result["counts"]["confirmed"] == 0
    detail = {r["hypothesis"]["route"]: r["outcome"]["result"] for r in result["hypothetical"]}
    assert detail["/api/products"] == "inconclusive"                   # public by design: never confirmed


def test_public_api_is_never_unauthenticated_access():
    """Audit P0-2a: a public API route answered everyone alike and was reported as a confirmed high."""
    for vulnerable in (True, False):
        ctx, scan = _ctx(vulnerable, summary=_summary())
        _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
        assert not [f for f in scan.findings if f.check_id == "SIM-UNAUTH-ACCESS" and f.url.endswith("/api/products")]


def test_users_own_dashboard_is_never_escalation():
    """Audit P0-2b: a signed-in user's own /dashboard was reported as vertical privilege escalation."""
    from fastapi import FastAPI, Request
    from fastapi.responses import HTMLResponse
    app = FastAPI()

    @app.get("/dashboard")
    def dash(request: Request):
        if request.cookies.get("sid") != "sid-alice":
            return HTMLResponse("<h1>Please log in</h1><input type=password>", status_code=401)
        return HTMLResponse("<h1>Your dashboard</h1><p>alice's own orders</p>")
    summary = {"pages": [], "endpoints": [{"url": T + "/dashboard", "params": []}], "js_endpoints": [], "forms": []}
    ctx, scan = _ctx(True, summary=summary, app=app)
    _run(engine.run_simulation(ctx, identities=[ALICE]))
    assert _sim_ids(scan) == []


def test_admin_identity_is_never_the_idor_attacker():
    """Audit P0-2c: identities [alice, root] on the hardened lab produced SIM-IDOR-CONFIRMED (root may read all)."""
    for vulnerable in (True, False):
        ctx, scan = _ctx(vulnerable)
        result = _run(engine.run_simulation(ctx, identities=[ALICE, ROOT_ADMIN]))
        assert "SIM-IDOR-CONFIRMED" not in _sim_ids(scan)
        assert any("two non-administrative identities" in n for n in result["notes"])


def test_shared_objects_are_not_tested_as_idor():
    """Catalogue items every user is shown have no single owner, so they are never probed as IDOR."""
    ctx, scan = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    probed = [r["hypothesis"]["route"] for r in result["confirmed"] + result["hypothetical"]]
    assert "/catalog/{id}" not in probed


def test_escalation_needs_an_admin_baseline():
    ctx, scan = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=[ALICE, BOB]))
    assert "SIM-PRIV-ESC-VERTICAL" not in _sim_ids(scan)
    assert "SIM-IDOR-CONFIRMED" in _sim_ids(scan)                      # the users-only flaw is still found
    assert any("administrative role" in n for n in result["notes"])


def test_confirmed_idor_upgrades_existing_indicator_once():
    """Audit P1-1: the upgraded indicator was appended to the scan's findings a second time."""
    seed = [dict(check_id="A01-IDOR", owasp="A01", title="Sequential object identifier accessible (possible IDOR)",
                 status=POTENTIAL, description="Indicator only.", url=T + "/orders/1", parameter="oid",
                 confidence="tentative")]
    ctx, scan = _ctx(vulnerable=True, seed_findings=seed)
    _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    idor = [f for f in scan.findings if f.check_id == "A01-IDOR"]
    assert len(idor) == 1
    assert idor[0].status == CONFIRMED and idor[0].confidence == "certain" and idor[0].evidence.get("simulation")
    assert "SIM-IDOR-CONFIRMED" not in _sim_ids(scan)                  # upgraded instead of duplicated


def test_no_identities_builds_model_only():
    ctx, scan = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=[]))
    assert _sim_ids(scan) == [] and result["requests"] == 0 and result["skipped"] == "no_identities"
    assert result["model"]["counts"]["routes"] >= 5


def test_budget_exhaustion_is_reported_not_silent():
    ctx, scan = _ctx(vulnerable=True)
    ctx.client.max = ctx.client.count + 12          # less than the simulation's minimum allowance
    result = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    assert result["skipped"] == "budget" and result["requests"] == 0


def test_probes_never_leave_the_origin():
    from app.simulation import probes
    ctx, _ = _ctx(vulnerable=True)
    before = ctx.client.count
    assert _run(probes.request_as(ctx, "GET", "http://other.test/collect", ALICE, {})) is None
    assert _run(probes.request_as(ctx, "GET", "https://sim.test/orders/1", ALICE, {})) is None   # other scheme
    assert ctx.client.count == before


def test_agents_paths_and_regression_replay():
    from app.simulation import agents, regression
    from app.simulation.model import build_model

    m = build_model(T, _summary(), findings=[], identities=[ALICE, BOB, ROOT_ADMIN])
    assert not m.routes["/dashboard"].is_admin and m.routes["/admin/panel"].is_admin
    hyps = agents.collect_hypotheses(m, code_findings=[{"check_id": "SAST-MISSING-AUTH", "route": "/admin/panel"}])
    assert {"unauth_access", "vertical_escalation"} <= {h.kind for h in hyps}
    assert not [h for h in hyps if h.kind == "cross_identity"]          # no ownership evidence yet
    assert [h for h in hyps if "/admin/panel" in h.route_template and "Repository analysis" in h.rationale]
    m.owned_objects = {"alice": {T + "/orders/1"}}
    idor = [h for h in agents.collect_hypotheses(m) if h.kind == "cross_identity"]
    assert idor and idor[0].params["owner"] == "alice" and idor[0].params["attacker"] == "bob"

    ctx, scan = _ctx(vulnerable=True)
    result = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    assert result["paths"] and result["paths"][0]["score"] >= result["paths"][-1]["score"]

    recipes = regression.recipes_from(result)
    assert len(recipes) == 3
    again, _ = _ctx(vulnerable=True)
    rv = _run(regression.replay(again, recipes, [ALICE, BOB, ROOT_ADMIN]))
    assert rv["regressions"] == 3 and rv["fixed"] == 0
    hardened, _ = _ctx(vulnerable=False)
    rh = _run(regression.replay(hardened, recipes, [ALICE, BOB, ROOT_ADMIN]))
    assert rh["fixed"] == 3 and rh["regressions"] == 0
