"""Full-audit fixes: control/simulation consistency, fail-closed plan gating, identities need the simulation plan,
cross-org cancel, background tasks, regression recipes, idle sessions, fair queuing, pinned integration clients and
the named signing-key rule."""
import asyncio
import gc
import json
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import background, catalog, config, controls, db, entitlements, security, store, taskqueue  # noqa: E402
from app.checks.base import ScanContext as Ctx  # noqa: E402
from app.codeintel import sast  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ScanConfig  # noqa: E402
from app.net import PinnedTransport  # noqa: E402
from app.scan_gate import plan_scan, web_features  # noqa: E402
from app.simulation import engine as sim_engine  # noqa: E402


def new_org(plan=None):
    store.init()
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "T", time.time(), "{}"))
    if plan:
        entitlements.set_subscription(oid, plan, "active", provider="manual")
    return oid


def member(org, role="owner"):
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, time.time()))
    tc = TestClient(app)
    token = security.create_session(uid, org, "127.0.0.1", "pytest")
    tc.cookies.set(security.SESSION_COOKIE, token)
    tc.headers[security.CSRF_HEADER] = "1"
    return tc, uid, token


@pytest.fixture
def billing_on(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    catalog.invalidate()
    yield
    catalog.invalidate()


def F(cid, status="confirmed", sev="high"):
    return {"check_id": cid, "status": status, "severity": sev, "title": cid, "fingerprint": cid.lower(), "url": "https://x/a"}


# ------------------------------------------------------------------ the control map agrees with the simulation
@pytest.mark.parametrize("cid", ["SIM-UNAUTH-ACCESS", "SIM-IDOR-CONFIRMED", "SIM-PRIV-ESC-VERTICAL"])
def test_simulation_confirmation_marks_access_control_bypassed(cid):
    out = controls.build([F(cid)], ["A01"], {}, {}, active=True, authenticated=True)
    assert {c["id"]: c["state"] for c in out["controls"]}["access_control"] == "bypassed"


def test_confirmed_indicator_is_bypass_but_potential_one_is_weak():
    st = lambda fs: {c["id"]: c["state"] for c in controls.build(fs, ["A01"], {}, {}, active=True)["controls"]}["access_control"]  # noqa: E731
    assert st([F("A01-IDOR")]) == "bypassed"
    assert st([F("A01-IDOR", status="potential")]) == "weak"


# ------------------------------------------------------------------ plan gating fails closed
class _Scan:
    def __init__(self, org_id, meta):
        self.org_id, self.meta = org_id, meta


def _ctx(org_id, meta):
    return Ctx(_Scan(org_id, meta), None, ScanConfig(), "https://x.test/")


def test_feature_gate_fails_closed_for_org_scans_without_a_feature_list():
    assert _ctx("org_1", {}).feature("web.attack_chains") is False
    assert _ctx("org_1", {"features": ["web.attack_chains"]}).feature("web.attack_chains") is True
    assert _ctx("", {}).feature("web.attack_chains") is True  # no organization: unit tests and self-hosted tooling


def test_plan_scan_records_features_and_refuses_identities_without_simulation(billing_on):
    free = new_org()
    out = plan_scan(free, ScanConfig())
    assert out["features"] == web_features(free) and "web.attack_simulation" not in out["features"]
    with pytest.raises(HTTPException) as e:
        plan_scan(free, ScanConfig(identities=[{"name": "alice", "role": "user", "headers": {"Cookie": "s=1"}}]))
    assert e.value.status_code == 402
    pro = new_org("web:professional")
    assert "web.attack_simulation" in plan_scan(pro, ScanConfig())["features"]


# ------------------------------------------------------------------ cancel does not reveal other organizations' scans
def test_cancelling_another_orgs_scan_is_404():
    org_a, org_b = new_org(), new_org()
    sid = store.new_id("scn")
    db.save({"id": sid, "target": "https://x.test", "status": "running", "created": time.time(), "org_id": org_b})
    tc, _, _ = member(org_a)
    assert tc.post(f"/api/scans/{sid}/cancel").status_code == 404
    assert tc.post("/api/scans/does-not-exist/cancel").status_code == 404


# ------------------------------------------------------------------ background tasks survive garbage collection
def test_spawned_task_runs_to_completion_without_a_caller_reference():
    done = []

    async def work():
        await asyncio.sleep(0.05)
        done.append(1)

    async def main():
        background.spawn(work(), name="t")  # result deliberately dropped
        gc.collect()
        assert background.running() >= 1
        for _ in range(50):
            if done:
                break
            await asyncio.sleep(0.01)

    asyncio.run(main())
    assert done == [1] and background.running() == 0


def test_spawned_task_failure_is_logged_not_lost(caplog):
    async def boom():
        raise RuntimeError("kaput")

    async def main():
        background.spawn(boom(), name="boom")
        await asyncio.sleep(0.02)

    asyncio.run(main())
    assert "background task boom failed" in caplog.text


# ------------------------------------------------------------------ regression recipes come from the same asset only
def test_previous_recipes_pick_the_latest_earlier_scan_of_the_same_asset():
    org = new_org()
    sim = {"confirmed": [{"hypothesis": {"kind": "idor", "route": "/orders/{id}", "title": "IDOR on /orders"},
                          "outcome": {"evidence": [{"label": "owner", "identity": "alice", "url": "https://x.test/orders/1"}]}}]}

    def scan(asset, created, status="completed", simulation=sim):
        sid = store.new_id("scn")
        db.save({"id": sid, "target": "https://x.test", "status": status, "created": created, "org_id": org,
                 "asset_id": asset, "meta": {"asset_id": asset}, "extra": {"simulation": simulation}})
        return sid

    old = scan("ast_1", 100)
    scan("ast_2", 200)                      # another asset
    scan("ast_1", 300, status="failed")     # not completed
    current = scan("ast_1", 400, simulation={})
    recipes = sim_engine.previous_recipes(org, "ast_1", current)
    assert [r["scan_id"] for r in recipes] == [old] and recipes[0]["kind"] == "idor"
    assert sim_engine.previous_recipes(org, None, current) == []
    assert sim_engine.previous_recipes(new_org(), "ast_1", current) == []  # other organizations' scans never leak in


# ------------------------------------------------------------------ idle sessions end
def test_idle_session_is_signed_out(monkeypatch):
    org = new_org()
    tc, _, token = member(org)
    assert tc.get("/api/auth/state").json()["authenticated"] is True
    store.x("UPDATE sessions SET last_seen=? WHERE token_hash=?", (time.time() - config.SESSION_IDLE_MINUTES * 60 - 5, security._th(token)))
    assert tc.get("/api/auth/state").json()["authenticated"] is False
    assert store.q("SELECT 1 AS x FROM sessions WHERE token_hash=?", (security._th(token),), one=True) is None


# ------------------------------------------------------------------ fair queuing across organizations
def test_claim_skips_organizations_at_their_cap_and_prefers_the_idle_one(monkeypatch):
    monkeypatch.setattr(config, "MAX_TASKS_PER_ORG", 1)
    store.init()
    taskqueue.init()
    store.x("UPDATE tasks SET status='done' WHERE status IN ('queued','running')")
    busy, idle = new_org(), new_org()
    taskqueue.enqueue("noop", busy, "r1", {})
    taskqueue.enqueue("noop", busy, "r2", {})
    taskqueue.enqueue("noop", idle, "r3", {})
    first = taskqueue.claim()
    assert first["org_id"] == busy and first["ref_id"] == "r1"
    second = taskqueue.claim()
    assert second["org_id"] == idle  # busy is at its cap even though its r2 is older
    assert taskqueue.claim() is None
    taskqueue.finish(first, "done")
    assert taskqueue.claim()["ref_id"] == "r2"
    store.x("UPDATE tasks SET status='done' WHERE status IN ('queued','running')")


def test_simultaneous_claims_respect_the_cap(monkeypatch):
    """Eight workers claiming at the same moment must not put more than the cap of one organization's tasks into
    "running" (they did on PostgreSQL before claims took turns: all eight)."""
    import threading
    monkeypatch.setattr(config, "MAX_TASKS_PER_ORG", 2)
    store.init()
    taskqueue.init()
    store.x("UPDATE tasks SET status='done' WHERE status IN ('queued','running')")
    org = new_org()
    for i in range(40):
        taskqueue.enqueue("noop", org, f"r{i}", {})
    go, lock, state = threading.Barrier(8), threading.Lock(), {"now": 0, "peak": 0, "done": 0}

    def worker():   # claim, work briefly, finish: claims overlap as running tasks finish, which is what broke the count
        go.wait()
        deadline = time.time() + 60
        while state["done"] < 40 and time.time() < deadline:
            t = taskqueue.claim()
            if not t:
                time.sleep(0.005)
                continue
            with lock:
                state["now"] += 1
                state["peak"] = max(state["peak"], state["now"])
            time.sleep(0.02)
            with lock:
                state["now"] -= 1
                state["done"] += 1
            taskqueue.finish(t, "done")
    threads = [threading.Thread(target=worker) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    try:
        assert state["peak"] <= 2, f"{state['peak']} tasks of one organization ran at once; the cap is 2"
        assert state["done"] == 40
    finally:
        store.x("UPDATE tasks SET status='done' WHERE status IN ('queued','running')")


# ------------------------------------------------------------------ integration clients connect only to checked addresses
def test_pinned_transport_refuses_internal_addresses():
    async def main():
        async with httpx.AsyncClient(transport=PinnedTransport(), timeout=5) as c:
            for url in ("http://127.0.0.1:1/", "http://localhost:1/", "http://169.254.169.254/latest/meta-data/"):
                with pytest.raises(httpx.ConnectError, match="network policy"):
                    await c.get(url)
    asyncio.run(main())


# ------------------------------------------------------------------ signing keys in custom-named variables
@pytest.mark.parametrize("line,hit", [
    ('SESSION_SECRET = "acme-shop-dev-signing-key-2024"', True),
    ("const jwtSecret = 'my-very-secret-jwt-key-123';", True),
    ('JWT_SECRET_ENV = "JWT_SECRET"', False),               # the name of an environment variable, not a value
    ('SESSION_SECRET = os.environ.get("SESSION_SECRET", "")', False),
    ('secretName = "projects/p/secrets/s/versions/latest"', False),
    ('token_secret = "short"', False),
])
def test_named_signing_key_rule(line, hit):
    found = sast.scan({"app/config.py": line + "\n"})
    assert any(f.get("rule_id") == "named-signing-key" or "named-signing-key" in json.dumps(f) for f in found) is hit
