"""Phase 4D end to end: the real CLI, the real server and a real git repository. investigate -> fix (approval
required) -> --dry-run -> --approve (applied in the working tree) -> --revert, and a secret that only ever gets a
recommendation."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cli_e2e import SERVER, approve_when_polled, env, run  # noqa: E402,F401  (fixture re-exported)
from test_cli_scan_e2e import VULN, git, run_inline  # noqa: E402

from app import store  # noqa: E402
from app.remediation import orchestrator  # noqa: E402
from app.services import analysis_service  # noqa: E402
from app.services import verification_service  # noqa: E402
from cataphract_cli.commands import fix as fix_cmd, scan as scan_cmd, verify as verify_cmd  # noqa: E402

SECRET = 'GITHUB = "ghp_' + "f" * 36 + '"\n'


@pytest.fixture()
def repo(env, monkeypatch):
    from app.remediation import testing
    monkeypatch.setattr(testing, "sandbox_mode", lambda: "disabled")  # same on CI (Docker) and developer machines
    r = env["tmp"] / "shop"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "remote", "add", "origin", "https://github.com/acme/shop.git")
    (r / "app.py").write_bytes(VULN.encode())
    (r / "keys.py").write_bytes(SECRET.encode())
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    monkeypatch.chdir(r)
    monkeypatch.setattr(analysis_service, "dispatch", run_inline)
    monkeypatch.setattr(orchestrator.background, "spawn", lambda coro: run_inline_coro(coro))
    monkeypatch.setattr(scan_cmd, "sleep", lambda s: None)
    monkeypatch.setattr(fix_cmd, "sleep", lambda s: None)
    monkeypatch.setattr(verify_cmd, "sleep", lambda s: None)
    monkeypatch.setattr(verification_service, "dispatch", lambda org, vid: run_inline_coro(verification_service.run(org, vid)))
    approve_when_polled(monkeypatch, env["console"], scopes=("read", "scan", "remediate", "approve"))
    assert run("--server", SERVER, "auth", "login", "--no-browser").exit_code == 0
    assert run("project", "init", "--yes", "--consent", "full").exit_code == 0
    findings = json.loads(run("--json", "scan", "--full", "--fail-on", "none", "--format", "json").output)["result"]["findings"]
    return {"root": r, "findings": findings}


def run_inline_coro(coro):
    import asyncio
    import threading
    t = threading.Thread(target=lambda: asyncio.run(coro))
    t.start()
    t.join()


def test_investigate_then_fix_approve_apply_and_revert(env, repo):
    sqli = next(f for f in repo["findings"] if "taint" in f["engines"])
    r = run("investigate", sqli["id"][:12])
    assert r.exit_code == 0, r.output
    assert "confirmed_source" in r.output and "data flow" in r.output and "GET /user" in r.output

    r = run("fix", sqli["id"])
    assert r.exit_code == 4, r.output                        # medium risk: the server requires an approval
    assert "risk tier:  medium" in r.output and "needs approval" in r.output
    job = r.output.split("job:        ")[1].split(" ")[0]
    assert (repo["root"] / "app.py").read_bytes() == VULN.encode()  # nothing applied

    r = run("fix", "--job", job, "--dry-run")
    assert r.exit_code == 0 and "+++ b/app.py" in r.output

    r = run("fix", "--job", job, "--approve")
    assert r.exit_code == 0, r.output
    fixed = (repo["root"] / "app.py").read_text()
    assert "f\"SELECT" not in fixed and "?" in fixed          # parameterised in the developer's working tree
    applied = list((repo["root"] / ".git" / "cataphract" / "applied").glob("*.json"))
    assert len(applied) == 1
    acts = {a["action"] for a in store.audit_list(env["org"])}
    assert {"remediation.approved", "remediation.apply_granted", "remediation.applied_locally"} <= acts

    r = run("fix", sqli["id"][:12], "--revert")
    assert r.exit_code == 0, r.output
    assert (repo["root"] / "app.py").read_bytes() == VULN.encode()
    assert "remediation.reverted_locally" in {a["action"] for a in store.audit_list(env["org"])}


def test_a_secret_gets_a_recommendation_and_never_a_patch(env, repo):
    sec = next(f for f in repo["findings"] if "secrets" in f["engines"])
    r = run("fix", sec["id"])
    assert r.exit_code == 0 and "recommendation" in r.output and "risk tier:  high" in r.output, r.output
    assert "f" * 36 not in r.output
    r = run("fix", sec["id"], "--approve")
    assert r.exit_code == 4                                   # the flag cannot ask for what the server never allows
    assert (repo["root"] / "keys.py").read_bytes() == SECRET.encode()


def test_a_fix_for_other_code_is_not_applied(env, repo):
    sqli = next(f for f in repo["findings"] if "taint" in f["engines"])
    r = run("fix", sqli["id"])
    job = r.output.split("job:        ")[1].split(" ")[0]
    (repo["root"] / "README.md").write_text("later\n")
    git(repo["root"], "add", "README.md")
    git(repo["root"], "commit", "-q", "-m", "moved on")
    r = run("fix", "--job", job, "--approve")
    assert r.exit_code == 2 and "was made for commit" in r.output, r.output
    assert (repo["root"] / "app.py").read_bytes() == VULN.encode()


def test_verify_before_and_after_the_fix(env, repo):
    """Phase 4E: `verify` re-analyses the code as it is in the working tree now (whole project, consent 'full')."""
    sqli = next(f for f in repo["findings"] if "taint" in f["engines"])
    r = run("verify", sqli["id"])
    assert r.exit_code == 1 and "STILL REPRODUCIBLE" in r.output, r.output
    r = run("fix", sqli["id"])
    job = r.output.split("job:        ")[1].split(" ")[0]
    assert run("fix", "--job", job, "--approve").exit_code == 0
    r = run("verify", sqli["id"][:12])
    assert r.exit_code == 0 and "FIXED" in r.output, r.output
    assert store.q("SELECT status FROM findings WHERE id=?", (sqli["id"],), one=True)["status"] == "fixed"
