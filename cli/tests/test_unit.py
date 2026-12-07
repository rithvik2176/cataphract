"""Unit tests for the CLI's pure parts: origins, the project file, error mapping, version checks, the credential file
and the refresh lock. The end-to-end tests against a real server live in backend/tests/test_cli_e2e.py."""
import json
import os
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cataphract_cli import api, config, credentials, exitcodes  # noqa: E402
from cataphract_cli.commands.auth import check_compat  # noqa: E402
from cataphract_cli.exitcodes import CliError  # noqa: E402


@pytest.mark.parametrize("raw,want", [
    ("cataphract.example.com", "https://cataphract.example.com"),
    ("HTTPS://Cataphract.Example.com:443/some/path?x=1", "https://cataphract.example.com"),
    ("https://c.example.com:8443", "https://c.example.com:8443"),
    ("http://localhost:8000", "http://localhost:8000"),
    ("http://127.0.0.1:8013/", "http://127.0.0.1:8013"),
    ("http://[::1]:9000", "http://[::1]:9000"),
])
def test_normalize_origin(raw, want):
    assert config.normalize_origin(raw) == want


@pytest.mark.parametrize("raw", ["http://cataphract.example.com", "ftp://x.example", "https://user:pw@x.example", "", "https://"])
def test_normalize_origin_refuses(raw):
    with pytest.raises(CliError) as e:
        config.normalize_origin(raw)
    assert e.value.code == exitcodes.USAGE


def test_project_file_is_parsed_as_data_and_stops_at_the_repo_root(tmp_path):
    outer = tmp_path / "outer"
    repo = outer / "repo"
    (repo / ".git").mkdir(parents=True)
    (outer / ".cataphract.toml").write_text('server = "https://outside.example"\n')
    assert config.find_project_file(repo / "") is None                   # never read above the repository root
    (repo / ".cataphract.toml").write_text('server = "https://c.example"\nproject = 7\nextra = "ignored"\n')
    sub = repo / "src"
    sub.mkdir()
    f = config.find_project_file(sub)
    assert f == repo / ".cataphract.toml"
    assert config.read_project(f) == {"server": "https://c.example"}       # wrong types and unknown keys dropped
    (repo / ".cataphract.toml").write_text("x = " + "1" * 70000)
    with pytest.raises(CliError):
        config.read_project(f)


def test_project_server_must_match_the_signed_in_origin():
    config.check_project_server(None, "https://c.example")
    config.check_project_server("c.example", "https://c.example")
    for bad in ("https://evil.example", "http://c.example", "not a url://"):
        with pytest.raises(CliError) as e:
            config.check_project_server(bad, "https://c.example")
        assert e.value.code == exitcodes.USAGE


@pytest.mark.parametrize("status,code", [(401, exitcodes.AUTH), (402, exitcodes.DENIED), (403, exitcodes.DENIED),
                                         (412, exitcodes.CONSENT), (429, exitcodes.SERVER), (500, exitcodes.SERVER),
                                         (302, exitcodes.SERVER), (404, exitcodes.USAGE), (409, exitcodes.USAGE), (413, exitcodes.USAGE)])
def test_http_errors_map_to_exit_codes(status, code):
    r = httpx.Response(status, json={"detail": "nope"}, headers={"x-request-id": "rid1"})
    with pytest.raises(CliError) as e:
        api.Api("https://c.example", env_token="t")._raise(r)
    assert e.value.code == code and e.value.request_id == "rid1"


def test_compat_check():
    check_compat({"api_version": 1, "min_cli_version": "0.1.0"})
    with pytest.raises(CliError):
        check_compat({"api_version": 2, "min_cli_version": "0.1.0"})
    with pytest.raises(CliError):
        check_compat({"api_version": 1, "min_cli_version": "9.0"})


def test_debug_log_never_contains_tokens(monkeypatch):
    lines = []
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"ok": True}, headers={"x-request-id": "r"})
    a = api.Api("https://c.example", env_token="ctpa_" + "a" * 16 + "_" + "s" * 40, debug=True,
                transport=httpx.MockTransport(handler), log=lines.append)
    assert a.get("/api/v1/auth/whoami") == {"ok": True}
    assert seen["auth"].startswith("Bearer ctpa_")
    assert lines and all("ctpa_" not in line and "s" * 40 not in line for line in lines)


def test_redirects_are_not_followed():
    def handler(request):
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})
    a = api.Api("https://c.example", env_token="t", transport=httpx.MockTransport(handler))
    with pytest.raises(CliError) as e:
        a.get("/api/v1/auth/whoami")
    assert "redirect" in e.value.message


def test_file_store_round_trip_and_permissions(tmp_path, monkeypatch):
    monkeypatch.setenv("CATAPHRACT_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("CATAPHRACT_NO_KEYRING", "1")
    s = credentials.Store()
    with pytest.raises(CliError):
        s.save("https://c.example", "default", {"refresh_token": "x"})   # no opt-in, no keyring: refuse
    s = credentials.Store(file_fallback=True)
    s.save("https://c.example", "default", {"refresh_token": "ctpr_x"})
    s.save("https://other.example", "default", {"refresh_token": "ctpr_y"})
    assert credentials.Store().load("https://c.example", "default") == {"refresh_token": "ctpr_x"}
    if sys.platform != "win32":
        assert (os.stat(tmp_path / "credentials.json").st_mode & 0o777) == 0o600
    s.delete("https://c.example", "default")
    assert s.load("https://c.example", "default") is None
    assert json.loads((tmp_path / "credentials.json").read_text()) == {"default@https://other.example": {"refresh_token": "ctpr_y"}}


def test_refresh_lock_is_exclusive(tmp_path, monkeypatch):
    monkeypatch.setenv("CATAPHRACT_CONFIG_DIR", str(tmp_path))
    s = credentials.Store(file_fallback=True)
    inside, overlap = [0], [False]

    def worker():
        with s.refresh_lock("https://c.example", "default"):
            inside[0] += 1
            if inside[0] > 1:
                overlap[0] = True
            time.sleep(0.05)
            inside[0] -= 1
    ts = [threading.Thread(target=worker) for _ in range(5)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not overlap[0]
    assert not list(tmp_path.glob(".refresh-*.lock"))
