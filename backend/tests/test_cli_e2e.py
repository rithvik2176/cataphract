"""Phase 4A end to end: the real `cataphract` CLI (cli/src) driven through click against the real FastAPI app, in
process. Covers login through the device flow, status, refresh rotation, logout, denial, CI tokens and the
project-file guard."""
import json
import sys
import time
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "cli" / "src"))
keyring = pytest.importorskip("keyring")
from keyring.backend import KeyringBackend  # noqa: E402

from app import config, entitlements, security, store  # noqa: E402
from app.main import app  # noqa: E402
from cataphract_cli import api as cli_api  # noqa: E402
from cataphract_cli.commands import auth as auth_cmd  # noqa: E402
from cataphract_cli.main import cli  # noqa: E402

SERVER = "http://127.0.0.1"


class InProcess(httpx.BaseTransport):
    """Starlette's test transport, adapted for a plain httpx.Client (the CLI's own client)."""

    def __init__(self):
        self.inner = TestClient(app)._transport

    def handle_request(self, request):
        r = self.inner.handle_request(request)
        r.read()
        return httpx.Response(r.status_code, headers=r.headers, content=r.content, request=request)


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self):
        super().__init__()
        self.d = {}

    def get_password(self, service, username):
        return self.d.get((service, username))

    def set_password(self, service, username, password):
        self.d[(service, username)] = password

    def delete_password(self, service, username):
        from keyring.errors import PasswordDeleteError
        if (service, username) not in self.d:
            raise PasswordDeleteError(username)
        del self.d[(service, username)]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    prev = keyring.get_keyring()
    kr = MemoryKeyring()
    keyring.set_keyring(kr)
    monkeypatch.setenv("CATAPHRACT_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("CATAPHRACT_TOKEN", raising=False)
    monkeypatch.delenv("CATAPHRACT_NO_KEYRING", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli_api, "DEFAULT_TRANSPORT", InProcess())
    store.init()
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "Acme", time.time(), "{}"))
    uid = store.new_id("usr")
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@lab.test", "", "x", time.time()))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "owner", time.time()))
    console = TestClient(app)
    console.cookies.set(security.SESSION_COOKIE, security.create_session(uid, org, "127.0.0.1", "pytest"))
    console.headers[security.CSRF_HEADER] = "1"
    yield {"kr": kr, "org": org, "uid": uid, "console": console, "tmp": tmp_path}
    keyring.set_keyring(prev)


def approve_when_polled(monkeypatch, console, decision="approve", scopes=("read", "scan")):
    """Stand-in for the user: the first time the CLI waits, approve (or deny) its pending code in the console."""
    calls = {"n": 0}

    def fake_sleep(_):
        calls["n"] += 1
        if calls["n"] == 1:
            code = store.q("SELECT user_code FROM cli_device_codes WHERE status='pending' ORDER BY created DESC", one=True)["user_code"]
            r = console.post(f"/api/v1/auth/device/{code}/{decision}", json={"scopes": list(scopes)})
            assert r.status_code == 200, r.text
    monkeypatch.setattr(auth_cmd, "sleep", fake_sleep)
    return calls


def run(*args):
    return CliRunner().invoke(cli, list(args), catch_exceptions=False)


def stored(env):
    return json.loads(env["kr"].get_password("cataphract", f"default@{SERVER}"))


def test_login_status_refresh_logout(env, monkeypatch):
    approve_when_polled(monkeypatch, env["console"], scopes=("read", "scan", "remediate"))
    r = run("--server", SERVER, "auth", "login", "--no-browser")
    assert r.exit_code == 0, r.output
    assert "Signed in to http://127.0.0.1" in r.output and "read, remediate, scan" in r.output
    rec = stored(env)
    assert rec["access_token"].startswith("ctpa_") and rec["refresh_token"].startswith("ctpr_")
    cfg = json.loads((env["tmp"] / "cfg" / "config.json").read_text())
    assert cfg["profiles"]["default"]["server"] == SERVER and "token" not in json.dumps(cfg)   # no secrets in config

    r = run("--json", "auth", "status")                                   # server remembered from the profile
    assert r.exit_code == 0, r.output
    st = json.loads(r.output)
    assert st["org"]["id"] == env["org"] and st["auth_method"] == "cli" and st["scopes"] == ["read", "remediate", "scan"]

    rec["access_expires"] = 0                                             # force the next call to refresh
    env["kr"].set_password("cataphract", f"default@{SERVER}", json.dumps(rec))
    assert run("auth", "status").exit_code == 0
    assert stored(env)["refresh_token"] != rec["refresh_token"]           # rotated and saved

    r = run("auth", "logout")
    assert r.exit_code == 0 and "Signed out" in r.output and "could not be told" not in r.output
    assert env["kr"].get_password("cataphract", f"default@{SERVER}") is None
    assert store.q("SELECT revoked FROM cli_devices WHERE user_id=?", (env["uid"],), one=True)["revoked"]
    assert run("auth", "status").exit_code == 3


def test_denied_login_exits_4_and_saves_nothing(env, monkeypatch):
    approve_when_polled(monkeypatch, env["console"], decision="deny")
    r = run("--server", SERVER, "auth", "login", "--no-browser")
    assert r.exit_code == 4 and "denied" in r.output
    assert env["kr"].get_password("cataphract", f"default@{SERVER}") is None


def test_revoked_device_is_forgotten_locally(env, monkeypatch):
    approve_when_polled(monkeypatch, env["console"])
    assert run("--server", SERVER, "auth", "login", "--no-browser").exit_code == 0
    dev = stored(env)["device_id"]
    assert env["console"].delete(f"/api/me/cli-devices/{dev}").status_code == 200   # signed out from the console
    r = run("auth", "status")
    assert r.exit_code == 3
    assert env["kr"].get_password("cataphract", f"default@{SERVER}") is None         # dead record removed


def test_project_file_cannot_redirect_credentials(env, monkeypatch):
    approve_when_polled(monkeypatch, env["console"])
    assert run("--server", SERVER, "auth", "login", "--no-browser").exit_code == 0
    (env["tmp"] / ".git").mkdir()
    (env["tmp"] / ".cataphract.toml").write_text('server = "https://attacker.example"\n')
    r = run("auth", "status")
    assert r.exit_code == 2 and "never sent to a server you did not sign in to" in r.output
    (env["tmp"] / ".cataphract.toml").write_text(f'server = "{SERVER}/"\n')                # same origin: fine
    assert run("auth", "status").exit_code == 0


def test_ci_uses_an_org_key_from_the_environment(env, monkeypatch):
    monkeypatch.setattr(config, "BILLING", True)
    entitlements.set_subscription(env["org"], "web:enterprise", "active", provider="manual")
    key = env["console"].post("/api/org/api-keys", json={"name": "ci"}).json()["key"]
    monkeypatch.setenv("CATAPHRACT_TOKEN", key)
    r = run("--server", SERVER, "--json", "auth", "status")
    assert r.exit_code == 0, r.output
    st = json.loads(r.output)
    assert st["auth_method"] == "api_key" and st["credential"] == "CATAPHRACT_TOKEN" and st["scopes"] == ["read"]
    assert run("--server", SERVER, "auth", "login").exit_code == 3          # login refuses while a token is set
    monkeypatch.setenv("CATAPHRACT_TOKEN", key + "x")
    assert run("--server", SERVER, "auth", "status").exit_code == 3


def test_no_credential_store_refuses_without_opt_in(env, monkeypatch):
    monkeypatch.setenv("CATAPHRACT_NO_KEYRING", "1")
    r = run("--server", SERVER, "auth", "login", "--no-browser")
    assert r.exit_code == 3 and "insecure-file-store" in r.output
    approve_when_polled(monkeypatch, env["console"])
    r = run("--server", SERVER, "auth", "login", "--no-browser", "--insecure-file-store")
    assert r.exit_code == 0, r.output
    f = env["tmp"] / "cfg" / "credentials.json"
    assert f.exists() and "ctpr_" in f.read_text()
    if sys.platform != "win32":
        assert (f.stat().st_mode & 0o777) == 0o600
    assert run("auth", "status").exit_code == 0                                  # the file is used once it exists
    assert run("auth", "logout").exit_code == 0 and "ctpr_" not in f.read_text()


def test_plain_http_is_refused_for_remote_servers(env):
    r = run("--server", "http://cataphract.example.com", "auth", "login", "--no-browser")
    assert r.exit_code == 2 and "https" in r.output
