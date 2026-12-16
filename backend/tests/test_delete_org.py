"""Deleting one of two organizations leaves nothing of it and everything of the other; and no table is forgotten."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, db, delete_org, retention, store  # noqa: E402
from tests.test_tenant_sweep import add, rows_of, seed, web_node  # noqa: E402,F401  (web_node: autouse, cleans up after itself)

GLOBAL = {"scans": "its own rule", "code_analyses": "its own rule", "schema_migrations": "", "catalog": "", "contact_requests": "its own rule",
          "leases": "", "ops_events": "", "license_cache": "", "nvd_cache": "", "rate_counters": "", "intel_epss": "", "intel_feeds": "", "intel_kev": "", "intel_osv": ""}


def ready(mark):
    """A seeded organization with files on disk, nothing running, and no provider billing it."""
    ids, _ = seed(mark)
    org = ids["org_id"]
    for base in (config.REPO_DIR, config.WORK_DIR):
        (base / org / "repo").mkdir(parents=True)
        (base / org / "repo" / "app.py").write_text("x")
    store.x("INSERT INTO agent_steps (run_id, seq, agent, tool, status, attempts, started) VALUES (?,1,'a','t','done',1,?)", (ids["run_id"], time.time()))
    add("cli_tokens", org, device_id=ids["device_id"], kind="access", secret_hash=store.new_id("h"), expires=time.time() + 99)
    add("billing_payments", org, provider="razorpay", kind="subscription", amount=1, currency="INR", status="captured")
    return ids


def test_one_organization_goes_and_the_other_is_untouched():
    gone, stays = ready("CONTROL"), ready("ATTACKER")
    org, other = gone["org_id"], stays["org_id"]
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, stays["user_id"], "member", time.time()))
    before = rows_of(other)
    seen = delete_org.count(org)
    assert seen["agent_steps"] == 1 and seen["cli_tokens"] == 1 and seen["credentials"] >= 1 and seen["users"] == 2
    assert rows_of(org)["repositories"]                                    # counting changed nothing

    removed = delete_org.delete(org)
    d = db.database()
    left = {t: len(d.query(f"SELECT 1 AS x FROM {t} WHERE org_id=?", (org,))) for t in delete_org.org_tables(d)}
    assert {t: n for t, n in left.items() if n} == {"billing_payments": 1}  # accounting, kept on purpose
    assert removed["users"] == 2 and not store.q("SELECT 1 AS x FROM users WHERE id IN (?,?)", (gone["user_id"], gone["other_user"]))
    assert not store.q("SELECT 1 AS x FROM agent_steps WHERE run_id=?", (gone["run_id"],))
    assert not store.q("SELECT 1 AS x FROM cli_tokens WHERE device_id=?", (gone["device_id"],))
    assert not (config.REPO_DIR / org).exists() and not (config.WORK_DIR / org).exists()

    assert rows_of(other) == before and (config.REPO_DIR / other / "repo" / "app.py").exists()
    assert store.q("SELECT 1 AS x FROM users WHERE id=?", (stays["user_id"],))   # was a member of both
    trace = store.q("SELECT org_id, detail FROM audit WHERE action='platform.organization_deleted' AND target=?", (org,), one=True)
    assert trace["org_id"] is None and "CONTROL" not in trace["detail"]

    assert delete_org.count(org) == {}                                      # running it again finds nothing
    delete_org.delete(org, payments=True)
    assert not store.q("SELECT 1 AS x FROM billing_payments WHERE org_id=?", (org,))


def test_running_work_is_stopped_first():
    org = ready("CONTROL")["org_id"]
    add("tasks", org, kind="scan", ref_id="r", payload="", status="running", attempts=1)
    with pytest.raises(delete_org.Refused) as e:
        delete_org.delete(org)
    assert e.value.code == 3 and store.q("SELECT name FROM orgs WHERE id=?", (org,))
    assert not store.q("SELECT 1 AS x FROM sessions WHERE org_id=?", (org,))
    assert store.q("SELECT cancel_requested AS c FROM tasks WHERE org_id=?", (org,), one=True)["c"] == 1
    store.x("UPDATE tasks SET status='cancelled' WHERE org_id=?", (org,))
    delete_org.delete(org)
    assert not store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org,))


def test_refusals_and_the_command(capsys):
    org = ready("CONTROL")["org_id"]
    from app import entitlements
    entitlements.set_subscription(org, "business", "active", provider="stripe")
    assert delete_org.main([org, "--confirm", "CONTROL org"]) == 1 and "still bills" in capsys.readouterr().err
    entitlements.set_subscription(org, "free", "free", provider="stripe")
    assert delete_org.main([org, "--confirm", "Wrong name"]) == 1
    assert delete_org.main([org]) == 0 and "Nothing was changed" in capsys.readouterr().out
    assert store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org,))
    assert delete_org.main(["../../etc", "--confirm", "x"]) == 1
    assert delete_org.main([org, "--confirm", "CONTROL org"]) == 0 and "Backups keep" in capsys.readouterr().out
    assert not store.q("SELECT 1 AS x FROM orgs WHERE id=?", (org,))


def test_a_failure_part_way_removes_no_rows(monkeypatch):
    org = ready("CONTROL")["org_id"]
    real = store.x

    def fail(sql, args=()):
        if "DELETE FROM orgs" in sql:
            raise RuntimeError("connection lost")
        return real(sql, args)
    monkeypatch.setattr(store, "x", fail)
    with pytest.raises(RuntimeError):
        delete_org.delete(org)
    monkeypatch.undo()
    assert store.q("SELECT 1 AS x FROM findings WHERE org_id=?", (org,)) and store.q("SELECT 1 AS x FROM memberships WHERE org_id=?", (org,))


def test_every_table_is_accounted_for():
    d = db.database()
    ruled = {t for _, t, _, _ in retention._rules(time.time())} | set(retention.RUNS)
    kept = {t for group in retention.KEPT_WHILE_IN_USE.values() for t in group}
    every = set(delete_org.tables(d))
    assert every - ruled - kept - set(GLOBAL) == {"alert_deliveries", "audit"} & (every - ruled), \
        "a new table needs a retention rule (RUNS / _rules) or a reason in KEPT_WHILE_IN_USE"
    unowned = every - set(delete_org.org_tables(d)) - set(delete_org.CHILDREN) - set(delete_org.USER_ROWS) - set(GLOBAL)
    assert unowned == {"orgs", "users", "agency_clients"}, "delete_org must know how this table belongs to an organization"


def test_old_runs_are_removed_and_recent_ones_kept(monkeypatch):
    org = ready("CONTROL")["org_id"]
    monkeypatch.setitem(config.RETENTION_DAYS, "CATAPHRACT_RETENTION_SCAN_DAYS", 30)
    now = time.time()
    for t in retention.RUNS:
        store.x(f"UPDATE {t} SET finished=? WHERE org_id=?", (now - 40 * 86400, org))
    store.x("UPDATE dep_scans SET finished=? WHERE org_id=?", (now - 86400, org))
    store.x("UPDATE image_scans SET finished=NULL WHERE org_id=?", (org,))
    retention.sweep(now=now)
    left = {t for t in retention.RUNS if store.q(f"SELECT 1 AS x FROM {t} WHERE org_id=?", (org,))}
    assert left == {"dep_scans", "image_scans"}
    assert not store.q("SELECT 1 AS x FROM agent_steps WHERE run_id NOT IN (SELECT id FROM agent_runs)")
