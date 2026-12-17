"""Production readiness: config validation, versioned migrations, observability, key rotation, retention,
the test sandbox's network, e-mail verification."""
import json
import secrets
import logging
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, db, deploy, migrations, observability, store  # noqa: E402
from app.main import app  # noqa: E402


# ------------------------------------------------------------------ config validation
def test_config_problems_name_the_variable(monkeypatch):
    monkeypatch.setattr(config, "CONFIG_ERRORS", ["CATAPHRACT_MAX_SCANS must be a whole number (got 'lots')"])
    monkeypatch.setattr(config, "ROLE", "scheduler")
    monkeypatch.setattr(config, "MASTER_KEY", "not-a-key")
    monkeypatch.setattr(config, "DATABASE_URL", "mysql://x")
    probs = deploy.config_problems()
    assert any("CATAPHRACT_MAX_SCANS" in p for p in probs)
    assert any("CATAPHRACT_ROLE" in p for p in probs)
    assert any("CATAPHRACT_MASTER_KEY" in p and "not-a-key" not in p for p in probs)  # never echoes the secret
    assert any("CATAPHRACT_DATABASE_URL" in p for p in probs)
    with pytest.raises(SystemExit):
        deploy.enforce_production_safety()


def test_config_parse_helpers_collect_errors(monkeypatch):
    errs = []
    monkeypatch.setattr(config, "CONFIG_ERRORS", errs)
    monkeypatch.setenv("CATAPHRACT_X_TEST", "12x")
    assert config._int("CATAPHRACT_X_TEST", default="5") == 5
    monkeypatch.setenv("CATAPHRACT_Y_TEST", "true")
    assert config._flag("CATAPHRACT_Y_TEST") is False
    assert len(errs) == 2 and "CATAPHRACT_X_TEST" in errs[0] and "0 or 1" in errs[1]


def test_production_refuses_distributed_sqlite_and_unverifiable_signup(monkeypatch):
    monkeypatch.setattr(config, "PRODUCTION", True)
    monkeypatch.setattr(config, "ROLE", "api")
    monkeypatch.setattr(config, "DATABASE_URL", "")
    monkeypatch.setattr(config, "EMAIL_VERIFICATION", True)
    monkeypatch.setattr(config, "SMTP_HOST", "")
    probs = deploy.production_problems()
    assert any("CATAPHRACT_DATABASE_URL" in p for p in probs)
    assert any("verification" in p.lower() for p in probs)


# ------------------------------------------------------------------ migrations
def test_fresh_database_is_at_head():
    store.init()
    assert migrations.pending() == []
    assert set(migrations.applied()) >= {migrations.BASELINE, *(v for v, _, _ in migrations.MIGRATIONS)}
    assert "email_verified" in db.database().columns("users")


def test_existing_database_without_version_table_is_adopted():
    """A database created before versioned migrations: baseline recorded, numbered ones applied, data untouched."""
    store.init()
    d = db.database()
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", ("org_legacy", "Legacy", time.time(), "{}"))
    d.execute("DROP TABLE schema_migrations")
    assert migrations.BASELINE in migrations.pending()
    ran = migrations.upgrade()
    assert migrations.BASELINE in ran and migrations.pending() == []
    assert store.q("SELECT name FROM orgs WHERE id='org_legacy'", one=True)["name"] == "Legacy"


def test_migrations_run_once_and_concurrent_upgrades_serialize(monkeypatch):
    store.init()
    calls = []

    def m99(d):
        calls.append(threading.get_ident())
        time.sleep(0.05)
        d.add_column("orgs", "m99_probe TEXT")
    monkeypatch.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS + [(99, "probe", m99)])
    monkeypatch.setattr(migrations, "HEAD", 99)
    try:
        errors = []

        def run():
            try:
                migrations.upgrade()
            except Exception as e:  # pragma: no cover
                errors.append(e)
        ts = [threading.Thread(target=run) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert not errors and len(calls) == 1
        assert 99 in migrations.applied()
    finally:
        db.database().execute("DELETE FROM schema_migrations WHERE version=99")


def test_no_auto_migrate_refuses_when_behind(monkeypatch):
    store.init()
    monkeypatch.setattr(config, "AUTO_MIGRATE", False)
    monkeypatch.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS + [(98, "not yet", lambda d: None)])
    with pytest.raises(SystemExit):
        migrations.startup()
    monkeypatch.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:-1])
    migrations.startup()  # current: starts


def test_an_older_release_refuses_a_newer_database(monkeypatch, capsys):
    """4.4: after an upgrade, the release before it must not start (or migrate) on the new schema."""
    from app import migrate
    store.init()
    monkeypatch.setattr(migrations, "HEAD", migrations.HEAD - 1)
    for auto in (True, False):
        monkeypatch.setattr(config, "AUTO_MIGRATE", auto)
        with pytest.raises(SystemExit, match="newer than this release"):
            migrations.startup()
    with pytest.raises(SystemExit, match="newer than this release"):
        migrations.upgrade()
    assert "newer than this release" in deploy.readiness()[1]["checks"]["schema"]
    assert migrate.main(["migrate", "status"]) == 1 and "NEWER" in capsys.readouterr().out
    monkeypatch.undo()
    store.init()
    migrations.startup()


def test_a_backup_runs_before_every_migration():
    import yaml
    root = Path(__file__).resolve().parents[2]
    svc = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert svc["migrate"]["depends_on"]["pre-migrate-backup"]["condition"] == "service_completed_successfully"
    pre = svc["pre-migrate-backup"]
    assert pre["environment"]["BACKUP_ONCE"] == "1" and pre["restart"] == "no"
    assert "BACKUP_LABEL" in (root / "deploy" / "backup.sh").read_text()


def test_readyz_reports_schema():
    store.init()
    ok, body = deploy.readiness()
    assert body["checks"]["schema"] == "ok"


# ------------------------------------------------------------------ observability
def test_request_id_and_metrics():
    store.init()
    tc = TestClient(app)
    r = tc.get("/healthz", headers={"X-Request-ID": "trace-abc-12345"})
    assert r.headers["x-request-id"] == "trace-abc-12345"
    r = tc.get("/healthz", headers={"X-Request-ID": "bad id\nwith newline"})
    assert len(r.headers["x-request-id"]) == 16  # malformed IDs are replaced, not reflected
    tc.get("/api/scans/does-not-exist")
    m = tc.get("/metrics")
    assert m.status_code == 200
    assert 'cataphract_http_requests_total{method="GET",route="/healthz",status="200"}' in m.text
    assert 'route="/api/scans/{scan_id}"' in m.text and "does-not-exist" not in m.text  # templates, not raw paths
    assert "cataphract_schema_version" in m.text and "cataphract_database_up 1" in m.text


def test_metrics_report_what_the_alerts_watch(monkeypatch):
    """4.3: live workers, the oldest queued task, stuck tasks, the last backup and free disk."""
    from app import taskqueue
    store.init()
    d = db.database()
    d.execute("DELETE FROM leases WHERE name LIKE 'worker:%'")
    gauge = lambda name: float(next(ln.split()[-1] for ln in observability.METRICS.render().splitlines() if ln.startswith(name + " ")))  # noqa: E731
    assert gauge("cataphract_workers_live") == 0
    taskqueue.worker_alive()
    assert gauge("cataphract_workers_live") == 1
    taskqueue.worker_gone()
    assert gauge("cataphract_workers_live") == 0
    now = time.time()
    t_old, t_stuck = store.new_id("tk"), store.new_id("tk")
    store.x("INSERT INTO tasks (id, kind, ref_id, org_id, payload, status, attempts, created) VALUES (?,?,?,?,?,?,?,?)",
            (t_old, "scan", "s", "org_m", "{}", "queued", 0, now - 1200))
    store.x("""INSERT INTO tasks (id, kind, ref_id, org_id, payload, status, attempts, created, started, heartbeat, worker_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (t_stuck, "scan", "s2", "org_m", "{}", "running", 1, now - 900, now - 900, now - 600, "w#1"))
    try:
        assert gauge("cataphract_task_oldest_queued_seconds") >= 1200 and gauge("cataphract_tasks_stuck") >= 1
    finally:
        store.x("DELETE FROM tasks WHERE id IN (?,?)", (t_old, t_stuck))
    d.execute("DELETE FROM ops_events WHERE name='backup'")
    assert "cataphract_backup_last_success_timestamp" not in observability.METRICS.render()
    store.x("INSERT INTO ops_events (name, ts, detail) VALUES ('backup', ?, 'x.dump')", (now,))
    assert abs(gauge("cataphract_backup_last_success_timestamp") - now) < 2
    assert "cataphract_offsite_last_success_timestamp" not in observability.METRICS.render()   # optional: no series
    store.x("INSERT INTO ops_events (name, ts, detail) VALUES ('offsite', ?, 'restic') ON CONFLICT (name) DO UPDATE SET ts=excluded.ts",
            (now - 60,))
    assert abs(gauge("cataphract_offsite_last_success_timestamp") - (now - 60)) < 2
    assert 0 < gauge("cataphract_data_disk_free_ratio") <= 1


def test_every_alert_has_a_test():
    import yaml
    root = Path(__file__).resolve().parents[2] / "deploy" / "alerts"
    rules = {r["alert"] for g in yaml.safe_load((root / "cataphract.rules.yml").read_text())["groups"] for r in g["rules"]}
    tested = {c["alertname"] for t in yaml.safe_load((root / "cataphract.test.yml").read_text())["tests"]
              for c in t["alert_rule_test"] if c.get("exp_alerts")}
    assert rules == tested, f"alerts with no firing test: {sorted(rules - tested)}"


def test_metrics_closed_to_proxied_requests_and_wrong_tokens(monkeypatch):
    tc = TestClient(app)
    assert tc.get("/metrics", headers={"X-Forwarded-For": "203.0.113.9"}).status_code == 404
    monkeypatch.setattr(config, "METRICS_TOKEN", "s3cret-token")
    assert tc.get("/metrics").status_code == 404
    assert tc.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 404
    assert tc.get("/metrics", headers={"Authorization": "Bearer s3cret-token"}).status_code == 200


def test_json_log_lines_carry_request_id():
    rec = logging.LogRecord("cataphract.test", logging.INFO, __file__, 1, "hello %s", ("world",), None)
    rec.request_id = "rid-123456"
    rec.route = "/api/x"
    out = json.loads(observability.JsonFormatter().format(rec))
    assert out["msg"] == "hello world" and out["request_id"] == "rid-123456" and out["route"] == "/api/x"


def test_error_reports_are_scrubbed():
    ev = {"request": {"headers": {"Cookie": "cataphract_session=abc", "Authorization": "Bearer ctph_x", "Accept": "*/*"},
                      "cookies": {"a": "b"}, "data": {"password": "x"}, "query_string": "token=y"},
          "user": {"email": "a@b.c", "ip_address": "1.2.3.4"}}
    out = observability.scrub_event(ev)
    s = json.dumps(out)
    for secret in ("cataphract_session=abc", "ctph_x", "password", "token=y", "a@b.c", "1.2.3.4"):
        assert secret not in s
    assert out["request"]["headers"]["Accept"] == "*/*"


# ------------------------------------------------------------------ key rotation
def test_master_key_rotation_without_downtime(monkeypatch):
    from cryptography.fernet import Fernet
    from app import rotate_keys, security
    store.init()
    old_key = security.primary_key()
    org = store.new_id("org")
    cid = security.put_secret(org, "test", "hunter2-old")
    stray = store.new_id("cred")  # written under a key nobody configured: must be reported, never touched
    blob = Fernet(Fernet.generate_key()).encrypt(b"x")
    store.x("INSERT INTO credentials (id, org_id, kind, ciphertext, meta, created) VALUES (?,?,?,?,?,?)",
            (stray, org, "test", blob, "{}", time.time()))
    new_key = Fernet.generate_key().decode()
    try:
        monkeypatch.setattr(config, "MASTER_KEY", new_key)
        monkeypatch.setattr(config, "MASTER_KEYS_PREVIOUS", [old_key])
        security.reset_keys()
        assert security.get_secret(org, cid) == "hunter2-old"          # old data still readable
        cid2 = security.put_secret(org, "test", "fresh")                # new data under the new key
        dry = rotate_keys.rotate(dry_run=True)["credentials.ciphertext"]
        assert dry["rotated"] >= 1 and dry["unreadable"] == 1
        rep = rotate_keys.rotate()["credentials.ciphertext"]
        assert rep["rotated"] >= 1 and rep["unreadable"] == 1
        assert rotate_keys.rotate(dry_run=True)["credentials.ciphertext"]["rotated"] == 0
        monkeypatch.setattr(config, "MASTER_KEYS_PREVIOUS", [])         # old key retired
        security.reset_keys()
        assert security.get_secret(org, cid) == "hunter2-old" and security.get_secret(org, cid2) == "fresh"
        assert bytes(store.q("SELECT ciphertext FROM credentials WHERE id=?", (stray,), one=True)["ciphertext"]) == blob
    finally:
        store.x("DELETE FROM credentials WHERE id=?", (stray,))
        monkeypatch.setattr(config, "MASTER_KEY", old_key)              # rotate the shared test database back
        monkeypatch.setattr(config, "MASTER_KEYS_PREVIOUS", [new_key])
        security.reset_keys()
        rotate_keys.rotate()
        monkeypatch.undo()
        security.reset_keys()


def test_oauth_state_signing_uses_the_current_key_only():
    from app import security
    assert security.sign("state-1") == security.sign("state-1") and len(security.sign("x")) == 64


# ------------------------------------------------------------------ sandbox network
def test_repository_tests_run_without_network(monkeypatch, tmp_path):
    import subprocess
    from app.remediation import testing
    (tmp_path / "requirements.txt").write_text("requests\n")
    monkeypatch.setattr(config, "TEST_SANDBOX", "docker")
    monkeypatch.setattr(testing, "_docker_ok", True)
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "1 passed", "")
    monkeypatch.setattr(testing.subprocess, "run", fake_run)
    for fw in ("pytest", "npm"):
        calls.clear()
        res = testing.run_tests(tmp_path, fw)
        assert res["ran"] and res["mode"] == "docker"
        runs = [c for c in calls if c[:2] == ["docker", "run"]]
        test_run = runs[-1]
        assert test_run[test_run.index("--network") + 1] == "none"          # customer code: no network
        for c in runs[:-1]:                                                   # installer: network, but read-only source
            assert any(a.endswith(":/src:ro") for a in c) and "-m pytest" not in c[-1]
        assert all("--network" in c for c in runs)
    deps = [a for c in calls for a in c if isinstance(a, str) and a.endswith(":/deps:ro")]
    assert not deps or not Path(deps[0].rsplit(":/deps", 1)[0]).exists()     # scratch dependency dir removed


# ------------------------------------------------------------------ retention
def _old_rows(tag):
    old = 1_000_000.0  # 1970: far older than any period
    db.save({"id": f"scan_{tag}_done", "target": "https://x.test", "status": "done", "created": old, "org_id": "org_r"})
    db.save({"id": f"scan_{tag}_run", "target": "https://x.test", "status": "running", "created": old, "org_id": "org_r"})
    store.x("INSERT INTO audit (org_id, user_id, action, ts) VALUES (?,?,?,?)", ("org_r", None, f"old.{tag}", old))
    store.x("INSERT INTO tasks (id, kind, payload, status, created, finished) VALUES (?,?,?,?,?,?)",
            (f"task_{tag}", "scan", "x", "done", old, old))
    store.x("INSERT INTO sessions (token_hash, user_id, org_id, created, expires) VALUES (?,?,?,?,?)",
            (f"th_{tag}", "u", "org_r", old, old + 1))


def _exists(sql, args):
    return store.q(sql, args, one=True) is not None


def test_retention_defaults_keep_tenant_content():
    store.init()
    _old_rows("a")
    dry = retention_sweep(dry_run=True)
    assert dry["expired sessions"] >= 1 and "scans" not in dry and "audit log entries" not in dry
    assert _exists("SELECT 1 AS x FROM sessions WHERE token_hash='th_a'", ())     # dry run removes nothing
    retention_sweep()
    assert not _exists("SELECT 1 AS x FROM sessions WHERE token_hash='th_a'", ())
    assert not _exists("SELECT 1 AS x FROM tasks WHERE id='task_a'", ())           # finished task past 14 days
    assert _exists("SELECT 1 AS x FROM scans WHERE id='scan_a_done'", ())          # tenant content kept by default
    assert _exists("SELECT 1 AS x FROM audit WHERE action='old.a'", ())


def test_retention_periods_remove_old_content_but_never_running_scans(monkeypatch):
    store.init()
    _old_rows("b")
    store.x("INSERT INTO audit (org_id, user_id, action, ts) VALUES (?,?,?,?)", ("org_r", None, "recent.b", time.time()))
    monkeypatch.setitem(config.RETENTION_DAYS, "CATAPHRACT_RETENTION_SCAN_DAYS", 30)
    monkeypatch.setitem(config.RETENTION_DAYS, "CATAPHRACT_RETENTION_AUDIT_DAYS", 30)
    retention_sweep()
    assert not _exists("SELECT 1 AS x FROM scans WHERE id='scan_b_done'", ())
    assert _exists("SELECT 1 AS x FROM scans WHERE id='scan_b_run'", ())
    assert not _exists("SELECT 1 AS x FROM audit WHERE action='old.b'", ())
    assert _exists("SELECT 1 AS x FROM audit WHERE action='recent.b'", ())


def retention_sweep(**kw):
    from app import retention
    return retention.sweep(**kw)


# ------------------------------------------------------------------ e-mail verification
def _signup_client(monkeypatch, verify=True):
    from app import security
    from app.monitoring import mailer
    store.init()
    if store.q("SELECT 1 AS x FROM users LIMIT 1", one=True) is None:  # verification never applies to the first account
        store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)",
                (store.new_id("usr"), f"{store.new_id('op')}@lab.test", "", security.hash_password("Op-" + "x" * 20), time.time()))
    sent = []
    monkeypatch.setattr(config, "OPEN_SIGNUP", True)
    monkeypatch.setattr(config, "EMAIL_VERIFICATION", verify)
    monkeypatch.setattr(mailer, "configured", lambda: True)
    monkeypatch.setattr(mailer, "send", lambda to, subject, text: sent.append((to[0], text)))
    tc = TestClient(app)
    tc.headers[security.CSRF_HEADER] = "1"
    return tc, sent


def _link_token(text, param):
    import re
    return re.search(param + r"=([A-Za-z0-9_\-]+)", text).group(1)


def test_signup_requires_a_confirmed_address(monkeypatch):
    from app import security
    tc, sent = _signup_client(monkeypatch)
    email, pw = f"{store.new_id('v')}@lab.test", "Pw-k" + secrets.token_urlsafe(16)
    r = tc.post("/api/auth/register", json={"email": email, "password": pw})
    assert r.status_code == 200 and r.json()["verification_required"]
    assert security.SESSION_COOKIE not in r.cookies                       # not signed in yet
    r = tc.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 403 and r.json()["detail"]["email_unverified"]
    r = tc.post("/api/auth/login", json={"email": email, "password": "wrong-" + pw})
    assert r.status_code == 401                                           # wrong password reveals nothing about verification
    token = _link_token(sent[-1][1], "verify")
    assert tc.post("/api/auth/verify-email/confirm", json={"token": token}).status_code == 200
    assert tc.post("/api/auth/verify-email/confirm", json={"token": token}).status_code == 400   # single use
    assert tc.post("/api/auth/login", json={"email": email, "password": pw}).status_code == 200


def test_signup_does_not_reveal_existing_accounts(monkeypatch):
    tc, sent = _signup_client(monkeypatch)
    email = f"{store.new_id('v')}@lab.test"
    a = tc.post("/api/auth/register", json={"email": email, "password": "Pw-a" + secrets.token_urlsafe(16)})
    b = tc.post("/api/auth/register", json={"email": email, "password": "Pw-b" + secrets.token_urlsafe(16)})
    assert a.status_code == b.status_code == 200 and a.json() == b.json()
    assert store.q("SELECT COUNT(*) AS n FROM users WHERE email=?", (email,), one=True)["n"] == 1
    assert "already has an account" in sent[-1][1] and "verify=" not in sent[-1][1]


def test_resend_revokes_the_previous_link_and_answers_the_same(monkeypatch):
    tc, sent = _signup_client(monkeypatch)
    email = f"{store.new_id('v')}@lab.test"
    tc.post("/api/auth/register", json={"email": email, "password": "Pw-c" + secrets.token_urlsafe(16)})
    first = _link_token(sent[-1][1], "verify")
    r1 = tc.post("/api/auth/verify-email/resend", json={"email": email})
    r2 = tc.post("/api/auth/verify-email/resend", json={"email": f"nobody-{store.new_id('x')}@lab.test"})
    assert r1.json() == r2.json()
    second = _link_token(sent[-1][1], "verify")
    assert first != second
    assert tc.post("/api/auth/verify-email/confirm", json={"token": first}).status_code == 400
    assert tc.post("/api/auth/verify-email/confirm", json={"token": second}).status_code == 200


def test_existing_and_admin_created_accounts_stay_usable(monkeypatch):
    from app import security
    tc, _ = _signup_client(monkeypatch)
    uid, email, pw = store.new_id("usr"), f"{store.new_id('old')}@lab.test", "Pw-d" + secrets.token_urlsafe(16)
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "O", time.time(), "{}"))
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)",  # no email_verified: as before
            (uid, email, "", security.hash_password(pw), time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "owner", time.time()))
    assert tc.post("/api/auth/login", json={"email": email, "password": pw}).status_code == 200


def test_signup_without_verification_policy_is_unchanged(monkeypatch):
    from app import security
    tc, sent = _signup_client(monkeypatch, verify=False)
    r = tc.post("/api/auth/register", json={"email": f"{store.new_id('n')}@lab.test", "password": "Pw-e" + secrets.token_urlsafe(16)})
    assert r.status_code == 200 and security.SESSION_COOKIE in r.cookies and not sent


# ------------------------------------------------------------------ lock files
@pytest.mark.parametrize("src,lock", [("requirements.txt", "requirements.lock"), ("requirements-tools.txt", "requirements-tools.lock"),
                                      ("requirements-ci.in", "requirements-ci.lock"), ("requirements.txt", "requirements-ci.lock"),
                                      ("requirements-dev.txt", "requirements-ci.lock"), ("cli/requirements-base.in", "requirements-ci.lock"), ("cli/requirements-base.in", "cli/requirements.lock"),
                                      ("cli/requirements.in", "cli/requirements.lock")])
def test_lock_file_covers_every_direct_dependency_with_hashes(src, lock):
    import re
    root = Path(__file__).resolve().parents[2]
    norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()  # noqa: E731
    direct = {norm(re.match(r"[A-Za-z0-9_.\-]+", ln.strip()).group(0)) for ln in (root / src).read_text().splitlines()
              if ln.strip() and not ln.strip().startswith(("#", "-")) and "python_version <" not in ln}   # locks are for 3.12
    text = (root / lock).read_text()
    pinned = {norm(m.group(1)) for m in re.finditer(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?==\S+", text, re.M)}
    assert direct <= pinned, f"{lock} is stale; regenerate it (see its header). Missing: {sorted(direct - pinned)}"
    for block in re.split(r"\n(?=[A-Za-z0-9])", text.split("\n", 4)[-1]):
        if "==" in block:
            assert "--hash=sha256:" in block, block.splitlines()[0]


def _pins(lock):
    import re
    return dict(re.findall(r"^([a-z0-9_.\-]+)(?:\[[^\]]*\])?==(\S+)", (Path(__file__).resolve().parents[2] / lock).read_text(), re.M))


def test_ci_tests_the_versions_the_image_ships():
    image, ci = _pins("requirements.lock"), _pins("requirements-ci.lock")
    assert len(image) > 20
    assert {n: (v, ci.get(n)) for n, v in image.items() if ci.get(n) != v} == {}, "regenerate requirements-ci.lock (see its header)"


def test_every_workflow_action_is_pinned_to_a_commit():
    import re
    root = Path(__file__).resolve().parents[2] / ".github" / "workflows"
    used = [(f.name, u) for f in root.glob("*.yml") for u in re.findall(r"uses:\s*(\S+)", f.read_text(encoding="utf-8"))]
    # ./path is an action in this repository: it always runs from the commit being tested, so there is nothing to pin.
    assert used and [x for x in used if not x[1].startswith("./") and not re.search(r"@[0-9a-f]{40}$", x[1])] == []


def test_cli_and_engine_release_together():
    """D8: the release workflow publishes both from one `cli-v<version>` tag and refuses differing versions. Catch a
    mismatch here rather than on release day, along with a CLI that would not accept its own engine."""
    import re
    root = Path(__file__).resolve().parents[2]
    ver = lambda p: re.search(r'__version__ = "([^"]+)"', (root / p).read_text()).group(1)  # noqa: E731
    cli, eng = ver("cli/src/cataphract_cli/__init__.py"), ver("packages/engine/src/cataphract_engine/__init__.py")
    assert cli == eng, f"bump both: cli {cli}, engine {eng}"
    lo, hi = re.search(r'"cataphract-engine>=([\d.]+),<([\d.]+)"', (root / "cli/pyproject.toml").read_text()).groups()
    key = lambda v: tuple(int(x) for x in v.split("."))  # noqa: E731
    assert key(lo) <= key(eng) < key(hi), f"cli/pyproject.toml's engine pin >={lo},<{hi} excludes engine {eng}"
