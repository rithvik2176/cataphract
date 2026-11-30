"""Client address behind a reverse proxy: the trusted hop's entry, never the spoofable left-hand one."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, security  # noqa: E402


def req(xff, peer="10.0.0.5"):
    return SimpleNamespace(headers={"x-forwarded-for": xff} if xff else {}, client=SimpleNamespace(host=peer))


def test_proxy_handling(monkeypatch):
    monkeypatch.setattr(config, "TRUST_PROXY", False)
    assert security.client_ip(req("1.2.3.4")) == "10.0.0.5"                 # header ignored unless a proxy is trusted
    monkeypatch.setattr(config, "TRUST_PROXY", True)
    monkeypatch.setattr(config, "PROXY_HOPS", 1)
    assert security.client_ip(req("6.6.6.6, 203.0.113.9")) == "203.0.113.9"  # spoofed left entry is not used
    assert security.client_ip(req("203.0.113.9")) == "203.0.113.9"
    assert security.client_ip(req("")) == "10.0.0.5"
    monkeypatch.setattr(config, "PROXY_HOPS", 2)
    assert security.client_ip(req("6.6.6.6, 198.51.100.7, 172.16.0.2")) == "198.51.100.7"
