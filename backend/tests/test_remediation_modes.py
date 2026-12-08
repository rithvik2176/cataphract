"""Remediation modes: suggestion / assisted / autonomous (draft PR only when the fix is proven; never merged)."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, entitlements, store  # noqa: E402
from app.remediation import orchestrator as orch  # noqa: E402
from app.repos import policy  # noqa: E402


def test_policy_mode_validation():
    assert policy.get({"meta": {}})["mode"] == "assisted"
    assert policy.validate({"mode": "autonomous"}) == {"mode": "autonomous"}
    with pytest.raises(ValueError):
        policy.validate({"mode": "yolo"})


@pytest.fixture()
def jm(monkeypatch):
    store.init()
    published = []
    m = orch.JobManager.__new__(orch.JobManager)
    monkeypatch.setattr(m, "publish", lambda doc, draft=True: published.append(draft) or doc.update(pr_url="https://git.test/pr/1"), raising=False)
    monkeypatch.setattr(m, "_log", lambda doc, agent, msg, level="info": doc.setdefault("log", []).append(msg), raising=False)
    return m, published


def setup_org(monkeypatch, plan, mode="autonomous", delivery="pull_request"):
    monkeypatch.setattr(config, "BILLING", True)
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "R", time.time(), "{}"))
    entitlements.set_subscription(org, plan, "active", provider="manual")
    monkeypatch.setattr(orch.providers, "load_repo", lambda o, r: {"meta": {"policy": {"mode": mode, "delivery": delivery}}})
    return org


def test_autonomous_publishes_draft_only_for_low_risk_fixes(jm, monkeypatch):
    """Phase 4D (P6): a proven fix is not enough. Only the server's `auto` decision (low tier: deterministic playbook,
    small diff, passing sandboxed tests, proven by its regression test) publishes without a person."""
    m, published = jm
    org = setup_org(monkeypatch, "web:enterprise")
    doc = {"id": "job1", "org_id": org, "repo_id": "r", "tests": {"fix_verified": True}, "decision": "auto", "tier": {"tier": "low"}}
    m._maybe_autopublish(doc)
    assert published == [True] and "draft pull request opened" in doc["outcome"]          # draft, never merged
    assert "remediation.auto_published" in [a["action"] for a in store.audit_list(org)]
    published.clear()
    proven_but_medium = {"id": "job2", "org_id": org, "repo_id": "r", "tests": {"fix_verified": True}, "decision": "approval",
                         "tier": {"tier": "medium"}, "events": []}
    m._maybe_autopublish(proven_but_medium)
    assert published == []                                                                  # medium risk waits for a human
    m._maybe_autopublish({"id": "job3", "org_id": org, "repo_id": "r", "tests": {"fix_verified": False}, "events": []})
    assert published == []                                                                  # no decision: never automatic


def test_autonomous_needs_enterprise_and_pull_request_delivery(jm, monkeypatch):
    m, published = jm
    org = setup_org(monkeypatch, "web:professional")
    m._maybe_autopublish({"id": "j", "org_id": org, "repo_id": "r", "tests": {"fix_verified": True}, "decision": "auto", "events": []})
    assert published == []
    org2 = setup_org(monkeypatch, "web:enterprise", delivery="branch_only")
    m._maybe_autopublish({"id": "j", "org_id": org2, "repo_id": "r", "tests": {"fix_verified": True}, "decision": "auto", "events": []})
    assert published == []
    org3 = setup_org(monkeypatch, "web:enterprise", mode="assisted")
    m._maybe_autopublish({"id": "j", "org_id": org3, "repo_id": "r", "tests": {"fix_verified": True}, "decision": "auto", "events": []})
    assert published == []
