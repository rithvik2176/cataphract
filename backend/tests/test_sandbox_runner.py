"""Phase 4E: the sandbox runner service and its client. Only the container launch is replaced (no Docker in unit tests);
the archive, authentication, extraction and result plumbing are the real ones."""
import hashlib
import io
import os
import tarfile

import pytest
from fastapi.testclient import TestClient

from app import config
from app.remediation import autonomy, testing
from app.sandbox import client, service

TOKEN = "t" * 40


@pytest.fixture()
def runner(monkeypatch):
    monkeypatch.setattr(config, "SANDBOX_TOKEN", TOKEN)
    monkeypatch.setattr(config, "SANDBOX_URL", "http://runner.test")
    monkeypatch.setattr(config, "SANDBOX_RUNTIME", "runsc")
    seen = {}

    def fake_exec(root, framework, select=None, runtime="", mode="docker"):
        seen.update(files=sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()), runtime=runtime,
                    mode=mode, select=select)
        vulnerable = (root / "app.py").is_file() and 'f"SELECT' in (root / "app.py").read_text()
        (root / "app.db").write_bytes(b"created by the tests")  # stays on the runner
        return {"ran": True, "ok": not vulnerable, "mode": mode, "exit": int(vulnerable), "summary": "1 failed" if vulnerable else "1 passed",
                "cases": {"tests/test_x.py::test_x": "failed" if vulnerable else "passed"}}
    monkeypatch.setattr(testing, "execute_in_containers", fake_exec)
    tc = TestClient(service.app)

    def post(url, content, timeout, headers):  # the client's httpx.post, delivered to the in-process service
        return tc.post(url.replace("http://runner.test", ""), content=content, headers=headers)
    monkeypatch.setattr(client.httpx, "post", post)
    return tc, seen


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for p, d in files.items():
            ti = tarfile.TarInfo(p)
            ti.size = len(d)
            tf.addfile(ti, io.BytesIO(d))
    return buf.getvalue()


def call(tc, data, token=TOKEN, framework="pytest", select="[]", sha=None):
    return tc.post("/v1/run", content=data, headers={"Authorization": f"Bearer {token}", "X-Framework": framework, "X-Select": select,
                                                     "X-Content-SHA256": sha or hashlib.sha256(data).hexdigest()})


def test_runner_refuses_what_it_should(runner):
    tc, _ = runner
    ok = archive({"app.py": b"x = 1\n"})
    assert call(tc, ok, token="wrong" * 10).status_code == 401
    assert call(tc, ok, framework="bash").status_code == 400
    assert call(tc, ok, select='["../../etc/passwd"]').status_code == 400
    assert call(tc, ok, sha="0" * 64).status_code == 400
    for hostile in ({"../evil.py": b"x"}, {".git/config": b"x"}, {"/abs.py": b"x"}):
        assert call(tc, archive(hostile)).status_code == 422
    assert tc.get("/healthz").json()["runtime"] == "runsc"


def test_runner_refuses_every_request_without_a_strong_token(runner, monkeypatch):
    tc, _ = runner
    monkeypatch.setattr(config, "SANDBOX_TOKEN", "short")
    assert call(tc, archive({"app.py": b"x"}), token="short").status_code == 401


def test_client_sends_the_project_and_test_output_stays_on_the_runner(runner, tmp_path):
    tc, seen = runner
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("def test_x(): pass\n")
    for junk in (".git/config", "__pycache__/app.cpython-312.pyc", ".pytest_cache/v"):
        p = tmp_path.joinpath(*junk.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("junk")
    try:
        os.symlink(tmp_path / "app.py", tmp_path / "link.py")
    except OSError:
        pass
    res = testing.run_tests(tmp_path, "pytest", ["tests/test_x.py"])
    assert res["ran"] and res["ok"] and res["mode"] == "runner" and res["runtime"] == "runsc"
    assert seen["files"] == ["app.py", "tests/test_x.py"] and seen["runtime"] == "runsc" and seen["select"] == ["tests/test_x.py"]
    assert not (tmp_path / "app.db").exists()  # what the tests created never comes back to the worker


def test_an_unreachable_runner_is_a_test_run_that_did_not_happen(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "SANDBOX_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(config, "SANDBOX_TOKEN", TOKEN)
    (tmp_path / "app.py").write_text("x = 1\n")
    res = testing.run_tests(tmp_path, "pytest")
    assert res["ran"] is False and res["mode"] == "runner" and "unavailable" in res["reason"]


def test_only_runner_runs_make_a_fix_low_risk():
    pre = {"tier": "low", "reasons": ["playbook"]}
    job = {"patch": {"strategy": "playbook", "diff": "--- a/x.py\n+++ b/x.py\n-a\n+b\n"}}
    for mode, tier in (("unsandboxed", "medium"), ("docker", "medium"), ("runner", "low")):
        job["tests"] = {"post": {"ran": True, "ok": True, "mode": mode}}
        assert autonomy.post_patch(pre, job)["tier"] == tier, mode
