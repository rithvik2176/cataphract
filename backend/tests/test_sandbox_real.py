"""The sandbox runner against real Docker (CI's Linux runners have it): a project goes through the real service, real
containers run its tests, and test code has no network. Opt-in: CATAPHRACT_TEST_REAL_DOCKER=1 (CI sets it in its own
step); everywhere else this module is skipped."""
import os

import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.skipif(os.environ.get("CATAPHRACT_TEST_REAL_DOCKER") != "1", reason="needs Docker (CATAPHRACT_TEST_REAL_DOCKER=1)")

from app import config  # noqa: E402
from app.remediation import testing  # noqa: E402
from app.sandbox import client, service  # noqa: E402

TOKEN = "r" * 40
NO_NETWORK_TEST = '''import socket


def test_ok():
    assert 1 + 1 == 2


def test_fails():
    assert False, "expected"


def test_network_is_unreachable():
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=3).close()
    except OSError:
        return
    raise AssertionError("test code reached the network from the sandbox")
'''


def test_real_containers_run_tests_without_network(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SANDBOX_TOKEN", TOKEN)
    monkeypatch.setattr(config, "SANDBOX_URL", "http://runner.test")
    monkeypatch.setattr(config, "SANDBOX_RUNTIME", os.environ.get("CATAPHRACT_SANDBOX_RUNTIME", ""))
    tc = TestClient(service.app)
    monkeypatch.setattr(client.httpx, "post", lambda url, content, timeout, headers:
                        tc.post(url.replace("http://runner.test", ""), content=content, headers=headers))
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_sandbox.py").write_text(NO_NETWORK_TEST)
    res = testing.run_tests(tmp_path, "pytest")
    assert res["ran"] and res["mode"] == "runner", res
    cases = res["cases"]
    assert cases["tests.test_sandbox::test_ok"] == "passed", res.get("output")
    assert cases["tests.test_sandbox::test_fails"] == "failed"
    assert cases["tests.test_sandbox::test_network_is_unreachable"] == "passed", res.get("output")
    assert not list(tmp_path.rglob("__pycache__")) and not (tmp_path / ".cataphract-junit.xml").exists()
