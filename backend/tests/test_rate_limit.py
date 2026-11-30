"""Shared rate limiting: in distributed mode the limit holds across nodes (separate Throttle instances = nodes)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, security, store  # noqa: E402


def test_local_and_shared_limits(monkeypatch):
    store.init()
    local = security.Throttle(limit=3, window=60, name="t_local")
    assert [local.check("k") for _ in range(4)] == [True, True, True, False]
    monkeypatch.setattr(config, "ROLE", "api")
    key = store.new_id("ip")
    node_a = security.Throttle(limit=5, window=60, name="t_shared")
    node_b = security.Throttle(limit=5, window=60, name="t_shared")      # same limiter on another web node
    results = [(node_a if i % 2 else node_b).check(key) for i in range(8)]
    assert results.count(True) == 5                                         # not 10: the nodes share one counter
    assert security.Throttle(limit=5, window=60, name="other").check(key)  # limiters are independent of each other
