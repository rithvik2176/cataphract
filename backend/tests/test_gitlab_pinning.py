"""Self-hosted GitLab: the address that was checked is the address used, for the API and for git."""
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, security  # noqa: E402
from app.repos import gitops, providers  # noqa: E402

HOST = "gitlab.customer.test"


@pytest.fixture()
def rebinding(monkeypatch):
    """A name whose first answer is the local listener and whose every later answer is somewhere else."""
    monkeypatch.setattr(config, "ALLOW_PRIVATE", True)
    real, asked = socket.getaddrinfo, []

    def fake(host, port, *a, **k):
        if host != HOST:
            return real(host, port, *a, **k)
        asked.append(port)
        ip = "127.0.0.1" if len(asked) == 1 else "203.0.113.9"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return asked


def test_api_connects_to_the_checked_address(rebinding):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.headers["Host"], self.headers["PRIVATE-TOKEN"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"id": 7}')

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert providers.gitlab_project(f"http://{HOST}:{srv.server_port}", "a/b", "tok") == {"id": 7}
    finally:
        srv.shutdown()
    assert seen == [(f"{HOST}:{srv.server_port}", "tok")] and len(rebinding) == 1


def test_git_connects_to_the_checked_address(rebinding, monkeypatch):
    """git itself: the name doesn't exist in DNS, so reaching the listener proves the pinned address was used."""
    monkeypatch.setattr(security, "get_secret", lambda *a: "tok")
    lis = socket.create_server(("127.0.0.1", 0))
    lis.settimeout(20)
    hello = []

    def accept():
        c, _ = lis.accept()
        hello.append(c.recv(4096))
        c.close()
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    url = f"https://{HOST}:{lis.getsockname()[1]}/a/b.git"
    auth = providers.git_auth({"provider": "gitlab", "org_id": "o", "clone_url": url, "meta": {"credential_id": "c"}})
    assert auth["http.followRedirects"] == "false"
    with pytest.raises(gitops.GitError) as e:
        gitops.run(["ls-remote", url], extra_config=auth, timeout=30)
    t.join(20)
    lis.close()
    assert hello and HOST.encode() in hello[0]          # TLS asks for the real name
    assert auth["http.extraHeader"] not in str(e.value)


def test_an_internal_address_is_refused(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE", False)
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [(2, 1, 6, "", ("10.0.0.5", p)), (2, 1, 6, "", ("8.8.8.8", p))])
    with pytest.raises(providers.ProviderError):
        providers.gitlab_project(f"https://{HOST}", "a/b", "tok")


@pytest.mark.parametrize("host", ["gitlab.customer.test.", "gitláb.test", "gitlab%2ecustomer.test", ""])
def test_names_curl_would_rewrite_are_refused(host):
    with pytest.raises(gitops.GitError):
        gitops.pinned(host, 443, ["8.8.8.8"])


def test_old_git_is_refused_rather_than_left_unpinned(monkeypatch):
    gitops._require_pinning.cache_clear()
    monkeypatch.setattr(gitops, "run", lambda *a, **k: type("R", (), {"stdout": "git version 2.30.2"}))
    with pytest.raises(gitops.GitError):
        gitops.pinned(HOST, 443, ["8.8.8.8"])
    gitops._require_pinning.cache_clear()
