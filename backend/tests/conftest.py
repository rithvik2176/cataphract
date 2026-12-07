"""Test isolation: every test session gets its own temporary data directory (SQLite database, master key, clones),
so tests never touch a developer's data/ folder. Set CATAPHRACT_DATABASE_URL to run the same suite on PostgreSQL."""
import os
import shutil
import tempfile

_tmp = tempfile.mkdtemp(prefix="cataphract-test-")
os.environ["CATAPHRACT_DATA_DIR"] = _tmp
os.environ.pop("CATAPHRACT_DB", None)
os.environ.pop("OWASPSCAN_DB", None)


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """Each test starts with empty request-rate windows. Every TestClient comes from the same address, so without this
    the unauthenticated calls of many quick tests (sign-ups, CLI device flows) add up in one 60-second window and a
    later test is refused with 429 depending only on how fast the machine runs the suite."""
    from app import deploy
    for t in (deploy._anon, deploy._api, deploy._starts):
        t.hits.clear()
    yield


def pytest_sessionfinish(session, exitstatus):
    try:
        from app import db
        if db._db is not None:
            db._db.close()
    except Exception:
        pass
    shutil.rmtree(_tmp, ignore_errors=True)
