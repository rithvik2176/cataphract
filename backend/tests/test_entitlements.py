"""Phase 3 Milestone 1: catalog validation, tier differentiation, server-side gates, credits, trial, assets, admin."""
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import assets, catalog, config, entitlements, security, store  # noqa: E402
from app.models import ApiIdentity, ApiOptions, LlmOptions, ScanConfig  # noqa: E402
from app.scan_gate import plan_scan  # noqa: E402


@pytest.fixture()
def billing_on(monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    store.init()
    catalog.invalidate()
    yield
    catalog.invalidate()


def fresh_ip():
    """A network no earlier test run has used (trial claims persist, and a network may start 3 trials a month)."""
    import secrets
    return "100.64." + ".".join(str(secrets.randbelow(256)) for _ in range(2)) + f"#{secrets.token_hex(4)}"


def new_org(plan=None, status="active"):
    oid = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (oid, "T", time.time(), "{}"))
    if plan:
        entitlements.set_subscription(oid, plan, status, provider="manual")
    return oid


# ------------------------------------------------------------------ catalog
def test_default_catalog_is_valid_and_depth_is_monotonic():
    catalog.validate(catalog.DEFAULT_CATALOG)
    bad = catalog.validate(catalog.DEFAULT_CATALOG)
    bad["divisions"]["web"]["enterprise"]["capabilities"].remove("web.active_scan")
    with pytest.raises(catalog.CatalogError):
        catalog.validate(bad)
    bad = catalog.validate(catalog.DEFAULT_CATALOG)
    bad["divisions"]["web"]["free"]["capabilities"].append("ai.llm_testing")  # cross-division
    with pytest.raises(catalog.CatalogError):
        catalog.validate(bad)
    bad = catalog.validate(catalog.DEFAULT_CATALOG)
    bad["credit_costs"]["autonomous_pentest"] = -1
    with pytest.raises(catalog.CatalogError):
        catalog.validate(bad)


def test_public_catalog_marks_unimplemented_capabilities():
    pub = catalog.public(catalog.DEFAULT_CATALOG)
    assert pub["capabilities"]["web.nuclei"]["implemented"] is False
    assert pub["capabilities"]["web.autonomous_pentest"]["implemented"] is True


def test_admin_saved_catalog_changes_plans_without_code(billing_on):
    doc = catalog.validate(catalog.current())
    doc["credit_costs"]["passive_scan"] = 2
    doc["divisions"]["web"]["free"]["limits"]["scans_per_month"] = 9
    v = catalog.save(doc, "usr_admin", "test")
    try:
        assert catalog.version() == v and catalog.current()["credit_costs"]["passive_scan"] == 2
        assert entitlements.limit(new_org(), "web", "scans_per_month") == 9
    finally:
        store.x("DELETE FROM catalog WHERE saved_by='usr_admin'")  # back to the code defaults
        catalog.invalidate()


# ------------------------------------------------------------------ tier differentiation (methods, not volume)
TIER_PLANS = {"free": None, "essential": "web:essential", "professional": "web:professional", "enterprise": "web:enterprise"}


def test_tiers_unlock_different_testing_methods(billing_on):
    caps = {t: set(entitlements.entitlements(new_org(p))["capabilities"]) for t, p in TIER_PLANS.items()}
    # Free matches the basics (one active scan a month via credits, dependencies, licences, IaC, images, weekly rescans)
    assert {"web.passive_scan", "web.active_scan", "web.dependency_scan", "web.license_risk", "web.iac_scan",
            "web.container_scan", "web.scheduled_scans"} <= caps["free"]
    assert not ({"web.api_basic", "web.asm_discovery", "web.authenticated_scan", "web.autonomous_pentest"} & caps["free"])
    assert {"web.active_scan", "web.api_basic", "web.dependency_scan", "web.scheduled_scans", "web.asm_discovery"} <= caps["essential"]
    assert not ({"web.authenticated_scan", "web.autonomous_pentest", "web.api_advanced", "web.remediation_assisted"} & caps["essential"])
    assert {"web.authenticated_scan", "web.api_advanced", "web.autonomous_pentest", "web.remediation_assisted",
            "web.source_correlation", "web.continuous_monitoring"} <= caps["professional"]
    assert "web.pentest_high_impact" in caps["enterprise"] and "web.pentest_high_impact" not in caps["professional"]
    assert "platform.sso" in caps["enterprise"] and "platform.sso" not in caps["professional"]
    # each step adds methods, not just volume
    for lo, hi in zip(catalog.TIERS, catalog.TIERS[1:]):
        assert caps[hi] > caps[lo], (lo, hi)


def test_free_defaults_to_basic_with_advanced_opt_in_and_api_refused(billing_on):
    org = new_org()
    cfg = ScanConfig()
    out = plan_scan(org, cfg)
    assert out["profile"] == "basic" and set(cfg.modules) <= set(assets.PASSIVE_MODULES) and cfg.max_injection_points == 0
    assert plan_scan(org, ScanConfig(), "advanced")["profile"] == "advanced"   # opt-in; credits cover about one a month
    assert plan_scan(new_org("web:essential"), ScanConfig())["profile"] == "advanced"   # paid plans default to Advanced
    with pytest.raises(HTTPException) as e:          # API testing starts at Essential
        plan_scan(org, ScanConfig(api=ApiOptions(spec_url="https://x.test/openapi.json")))
    assert e.value.status_code == 402 and "Essential" in e.value.detail
    with pytest.raises(HTTPException):   # credentials = authenticated profile, a Professional capability
        plan_scan(org, ScanConfig(custom_headers={"Cookie": "s=1"}))


def test_api_and_ai_depth_gates(billing_on):
    ess = new_org("web:essential")
    plan_scan(ess, ScanConfig(api=ApiOptions(spec_url="https://x.test/openapi.json")))
    two = ApiOptions(spec_url="https://x.test/o.json", identities=[ApiIdentity(name="a"), ApiIdentity(name="b")])
    with pytest.raises(HTTPException) as e:
        plan_scan(ess, ScanConfig(api=two))          # cross-user BOLA/BFLA needs Professional
    assert e.value.status_code == 402
    assert plan_scan(new_org("web:professional"), ScanConfig(api=two))["profile"] == "api_multi_identity"
    free = new_org()
    assert plan_scan(free, ScanConfig(llm=LlmOptions(max_probes=10)))["op"] == "ai_assessment"
    with pytest.raises(HTTPException):               # probe budget is a plan limit
        plan_scan(free, ScanConfig(llm=LlmOptions(max_probes=100)))
    with pytest.raises(HTTPException):               # indirect injection / RAG is Professional
        plan_scan(free, ScanConfig(llm=LlmOptions(max_probes=10, url_ingestion=True)))
    pro_ai = new_org("ai:professional")
    assert plan_scan(pro_ai, ScanConfig(llm=LlmOptions(max_probes=100, url_ingestion=True)))["op"] == "ai_redteam"


def test_monthly_quota_and_concurrency(billing_on):
    org = new_org()
    for _ in range(10):                   # free: 10 web scans a month
        plan_scan(org, ScanConfig())
        entitlements.count_scan(org, "web")
    with pytest.raises(HTTPException) as e:
        plan_scan(org, ScanConfig())
    assert e.value.status_code == 402


# ------------------------------------------------------------------ credits
def test_credits_spend_refund_grant_and_exhaustion(billing_on):
    org = new_org("web:essential")
    bal = entitlements.credits(org)
    assert bal["allowance"] == 100 + 2 + 6 and bal["remaining"] == bal["allowance"]  # web essential + cloud free + ai free
    assert entitlements.spend(org, "advanced_web_scan") == 5
    entitlements.refund(org, "advanced_web_scan", 5)
    assert entitlements.credits(org)["used"] == 0
    while entitlements.credits(org)["remaining"] >= 10:
        entitlements.spend(org, "remediation_agent")
    with pytest.raises(HTTPException) as e:
        entitlements.spend(org, "remediation_agent")
    assert e.value.status_code == 402 and "remaining" in e.value.detail
    entitlements.grant(org, 50, "credit_pack")
    entitlements.spend(org, "remediation_agent")
    assert [r["op"] for r in entitlements.ledger(org)][:2] == ["remediation_agent", "credit_pack"]


def test_concurrent_spends_never_overdraw(billing_on):
    org = new_org()                       # free: 10 + 2 + 6 = 18 credits
    ok, refused = [], []

    def worker():
        try:
            entitlements.spend(org, "advanced_web_scan")
            ok.append(1)
        except HTTPException:
            refused.append(1)
    ts = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(ok) == 3 and entitlements.credits(org)["used"] == 15   # 18 // 5 = 3 spends, never more


# ------------------------------------------------------------------ trial
def test_trial_grants_professional_then_downgrades_keeping_data(billing_on):
    org = new_org()
    asset = assets.register(org, "usr_t", "website", "site", "https://trial.example.test")
    out = entitlements.start_trial(org, "usr_t", f"Owner.Name{org}+x@gmail.com", fresh_ip())
    assert out["trial"]["days_left"] == 14 and out["credits"]["allowance"] == catalog.current()["trial"]["credits"]
    assert entitlements.has(org, "web.autonomous_pentest") and entitlements.has(org, "ai.agent_security")
    with pytest.raises(HTTPException):                       # one trial per org
        entitlements.start_trial(org, "usr_t", "other@lab.test")
    other = new_org()                                         # same mailbox in a different spelling
    with pytest.raises(HTTPException):
        entitlements.start_trial(other, "usr_o", f"owner.name{org}+y@googlemail.com")
    later = time.time() + 15 * 86400
    assert entitlements.subscription(org, now=later)["status"] == "free"
    assert entitlements.expire_trials(now=later) >= 1
    assert entitlements.subscription(org)["status"] == "free" and not entitlements.has(org, "web.autonomous_pentest")
    assert assets.get(org, asset["id"]) is not None          # data preserved
    assert "billing.downgraded_to_free" in [a["action"] for a in store.audit_list(org)]
    assert entitlements.trial_eligibility(org, "new@lab.test") is not None  # cannot restart after expiry


def test_trial_network_cap(billing_on):
    ip = fresh_ip()
    started = 0
    for i in range(5):
        try:
            entitlements.start_trial(new_org(), "u", f"net{i}{store.new_id('u')}@corp.test", ip)
            started += 1
        except HTTPException:
            pass
    assert started == 3


# ------------------------------------------------------------------ assets
def test_asset_limits_churn_guard_and_tenant_isolation(billing_on):
    org, other = new_org(), new_org()
    a = assets.register(org, "u", "website", "Main", "https://one.example.test/path")
    assert a["origin"] == "https://one.example.test" and a["division"] == "web"
    with pytest.raises(HTTPException) as e:                   # free: 1 web asset
        assets.register(org, "u", "website", "Two", "https://two.example.test")
    assert e.value.status_code == 402
    assert assets.resolve_for_scan(org, "u", "website", "https://one.example.test/other")["id"] == a["id"]
    assert assets.get(other, a["id"]) is None and assets.list_assets(other) == []
    for i in range(2):                                        # archive/re-register churn is capped
        assets.archive(org, assets.list_assets(org)[0]["id"], "u")
        assets.register(org, "u", "website", "x", f"https://churn{i}.example.test")
    assets.archive(org, assets.list_assets(org)[0]["id"], "u")
    with pytest.raises(HTTPException) as e:
        assets.register(org, "u", "website", "x", "https://churn9.example.test")
    assert e.value.status_code == 429


# ------------------------------------------------------------------ HTTP: server-side enforcement and admin
def client_for(org, role="owner", email=None):
    from fastapi.testclient import TestClient
    from app.main import app
    uid = store.new_id("usr")
    email = email or f"{uid}@lab.test"
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, email, "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, time.time()))
    tc = TestClient(app, base_url="http://testserver")
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
    tc.headers[security.CSRF_HEADER] = "1"
    return tc


def test_api_scan_start_is_gated_and_metered(billing_on, monkeypatch):
    import app.main as main
    started = []

    async def ok_url(url):
        return None
    monkeypatch.setattr(main, "validate_url", ok_url)
    monkeypatch.setattr(security, "client_ip", lambda request: fresh_ip())  # fresh trial network
    monkeypatch.setattr(main, "get_manager", lambda: SimpleNamespace(
        start=lambda url, cfg, org, uid, meta=None: started.append((cfg, meta)) or SimpleNamespace(id="scan_x", target=url)))
    org = new_org()
    tc = client_for(org)
    r = tc.post("/api/scans", json={"target": "https://shop.example.test", "authorized": True})
    assert r.status_code == 201 and r.json()["profile"] == "basic" and r.json()["credits_charged"] == 1
    assert started[-1][1]["division"] == "web" and started[-1][1]["asset_id"] == r.json()["asset_id"]
    r = tc.post("/api/scans", json={"target": "https://shop.example.test", "authorized": True, "profile": "advanced"})
    assert r.status_code == 201 and r.json()["credits_charged"] == 5     # Free's monthly Advanced scan
    r = tc.post("/api/scans", json={"target": "https://second.example.test", "authorized": True})
    assert r.status_code == 402                                          # second web asset on Free
    assert tc.get("/api/org/billing").json()["credits"]["used"] == 6
    tc.post("/api/scans/x/pentest", json={"authorized": True})            # (not found / gated; never 500)
    assert tc.post("/api/org/billing/trial").status_code == 200
    r = tc.post("/api/scans", json={"target": "https://shop.example.test", "authorized": True, "profile": "advanced"})
    assert r.status_code == 201 and r.json()["credits_charged"] == 5


def test_viewer_cannot_start_trial_and_catalog_is_public(billing_on):
    from fastapi.testclient import TestClient
    from app.main import app
    org = new_org()
    assert client_for(org, role="viewer").post("/api/org/billing/trial").status_code == 403
    pub = TestClient(app).get("/api/catalog")
    assert pub.status_code == 200 and "bundles" in pub.json() and "capabilities" in pub.json()


def test_admin_api_is_invisible_to_customers_and_audited(billing_on, monkeypatch):
    org = new_org()
    customer = client_for(org, role="owner")
    assert customer.get("/api/admin/overview").status_code == 404
    assert customer.put("/api/admin/catalog", json={"doc": {}}).status_code == 404
    admin_email = f"ops{store.new_id('u')}@cataphract.test"
    monkeypatch.setattr(config, "PLATFORM_ADMINS", {admin_email})
    admin = client_for(new_org(), email=admin_email)
    assert admin.get("/api/admin/overview").status_code == 200
    assert admin.put("/api/admin/catalog", json={"doc": {"divisions": {}}}).status_code == 422
    r = admin.put(f"/api/admin/orgs/{org}/subscription", json={"plan": "web:professional", "note": "contract #1"})
    assert r.status_code == 200 and r.json()["divisions"]["web"]["tier"] == "professional"
    assert admin.post(f"/api/admin/orgs/{org}/credits", json={"amount": 25, "reason": "goodwill"}).json()["bonus"] == 25
    acts = [a["action"] for a in store.audit_list(org)]
    assert "admin.subscription_set" in acts and "admin.credits_granted" in acts
    assert admin.put(f"/api/admin/orgs/{org}/subscription", json={"plan": "web:professional",
                                                                  "extra_capabilities": ["web.active_scan"]}).status_code == 400


# ------------------------------------------------------------------ history window (advertised as "N-day history")
def test_history_window_hides_old_results_without_deleting_them(billing_on):
    from fastapi.testclient import TestClient
    from app import db
    from app.main import app, scan_doc
    org = new_org()                                              # free: 30-day web history
    now = time.time()
    old = {"id": "scanold" + store.new_id("x")[-10:], "target": "https://old.example.test/", "status": "completed",
           "created": now - 60 * 86400, "org_id": org, "division": "web", "findings": [], "summary": {}}
    new = dict(old, id="scannew" + store.new_id("x")[-10:], created=now - 86400)
    for d in (old, new):
        db.save(d)
    assert entitlements.history_cutoff(org, "web") == pytest.approx(now - 30 * 86400, abs=5)
    with pytest.raises(HTTPException) as e:
        scan_doc(org, old["id"])
    assert e.value.status_code == 402 and "30-day history" in e.value.detail
    assert scan_doc(org, new["id"])["id"] == new["id"]
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@example.test", "H", "x", now))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "owner", now))
    tc = TestClient(app)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "t"))
    ids = [s["id"] for s in tc.get("/api/scans").json()]
    assert new["id"] in ids and old["id"] not in ids
    entitlements.set_subscription(org, "web:professional", "active", provider="manual")   # 365 days: visible again
    assert old["id"] in [s["id"] for s in tc.get("/api/scans").json()]
    assert scan_doc(org, old["id"])["id"] == old["id"]


def test_history_unlimited_when_self_hosted(monkeypatch):
    monkeypatch.setattr(config, "BILLING", False)
    catalog.invalidate()
    assert entitlements.history_cutoff(new_org(), "web") is None
