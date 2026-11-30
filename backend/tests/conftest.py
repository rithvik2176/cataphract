"""Test isolation: every test session gets its own temporary data directory (SQLite database, master key, clones),
so tests never touch a developer's data/ folder. Set CATAPHRACT_DATABASE_URL to run the same suite on PostgreSQL."""
import os
import shutil
import tempfile

_tmp = tempfile.mkdtemp(prefix="cataphract-test-")
os.environ["CATAPHRACT_DATA_DIR"] = _tmp
os.environ.pop("CATAPHRACT_DB", None)
os.environ.pop("OWASPSCAN_DB", None)


def pytest_sessionfinish(session, exitstatus):
    try:
        from app import db
        if db._db is not None:
            db._db.close()
    except Exception:
        pass
    shutil.rmtree(_tmp, ignore_errors=True)
