"""Unit tests for Cataphract's security-critical and remediation components (offline)."""
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import security  # noqa: E402
from app.codeintel.pyindex import PyIndex  # noqa: E402
from app.net import ip_allowed  # noqa: E402
from app.remediation import llm, playbooks  # noqa: E402
from app.risk import cvss3_score  # noqa: E402

VULN = '''import sqlite3
import html
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI()
db = sqlite3.connect(":memory:")


def page(body):
    return HTMLResponse("<html>" + body + "</html>")


@app.get("/item")
def item(id: str = "1"):
    return db.execute(f"SELECT * FROM t WHERE id = '{id}'").fetchall()


@app.get("/safe")
def safe(id: str = "1"):
    return db.execute("SELECT * FROM t WHERE id = ?", (id,)).fetchall()


@app.get("/typed")
def typed(id: str = "1"):
    n = int(id)
    return db.execute(f"SELECT * FROM t WHERE id = {n}").fetchall()


@app.get("/search")
def search(q: str = ""):
    return page(f"<h1>{q}</h1>")


@app.get("/go")
def go(url: str = "/"):
    return RedirectResponse(url)
'''


def test_cvss_reference_vectors():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1


@pytest.mark.parametrize("ip,ok", [("8.8.8.8", True), ("127.0.0.1", False), ("10.0.0.1", False), ("169.254.169.254", False),
                                   ("::ffff:127.0.0.1", False), ("64:ff9b::a9fe:a9fe", False), ("100.64.0.1", False)])
def test_ssrf_policy(ip, ok):
    assert ip_allowed(ip) is ok


def test_password_hashing_and_policy():
    h = security.hash_password("correct horse battery")
    assert security.verify_password("correct horse battery", h)
    assert not security.verify_password("wrong", h)
    assert security.password_problems("short") and security.password_problems("aaaaaaaaaaaaaaaa")
    assert security.password_problems("a-much-better-passphrase") is None


def test_taint_tracer_finds_only_real_flows():
    hits = {(h.vclass, h.function, h.origin) for h in PyIndex({"app.py": VULN}).trace_all()}
    assert ("sqli", "item", "request") in hits
    assert ("xss", "page", "request") in hits          # inter-procedural: search() -> page()
    assert ("redirect", "go", "request") in hits
    assert not any(f in ("safe", "typed") for _, f, _ in hits)  # bound parameters / int() are not flagged


def _hit(vclass, func):
    h = next(h for h in PyIndex({"app.py": VULN}).trace_all() if h.vclass == vclass and h.function == func)
    return {**h.to_dict(), "call_pos": list(h.call_pos)}


def test_sqli_playbook_parameterises_and_strips_quotes():
    new, _ = playbooks.fix_sqli(VULN, _hit("sqli", "item"))
    assert "db.execute('SELECT * FROM t WHERE id = ?', (id,))" in new
    assert not any(h.vclass == "sqli" and h.function == "item" for h in PyIndex({"app.py": new}).trace_all())


def test_redirect_playbook_is_recognised_as_guarded():
    new, _ = playbooks.fix_redirect(VULN, _hit("redirect", "go"))
    assert "_cataphract_is_safe_redirect" in new
    assert not any(h.vclass == "redirect" for h in PyIndex({"app.py": new}).trace_all())


def test_playbooks_preserve_crlf(tmp_path):
    p = tmp_path / "app.py"
    p.write_bytes(VULN.replace("\n", "\r\n").encode())
    text = playbooks.read_src(p)
    hit = next(h for h in PyIndex({"app.py": text}).trace_all() if h.vclass == "redirect")
    new, _ = playbooks.fix_redirect(text, {**hit.to_dict(), "call_pos": list(hit.call_pos)})
    playbooks.write_src(p, new)
    raw = p.read_bytes()
    assert b"\r\n" in raw and raw.count(b"\n") == raw.count(b"\r\n")


# ----------------------------------------------------------------- LLM agent loop (mocked client)
class _Block(SimpleNamespace):
    pass


def _resp(blocks, stop="tool_use"):
    return SimpleNamespace(stop_reason=stop, content=blocks,
                           usage=SimpleNamespace(input_tokens=100, output_tokens=20, cache_read_input_tokens=0))


def test_agent_loop_enforces_permissions_and_returns_final(monkeypatch):
    import anthropic
    script = [
        _resp([_Block(type="tool_use", id="t1", name="edit_file", input={"path": "x"}),          # not granted
               _Block(type="tool_use", id="t2", name="read_file", input={"path": "../secret"})]),  # handler denies
        _resp([_Block(type="tool_use", id="t3", name="submit", input={"answer": 42})]),
    ]
    seen = []

    class FakeMessages:
        def create(self, **kw):
            seen.append(kw)
            return script.pop(0)

    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages())))

    def read(inp):
        raise PermissionError("path escapes the repository")

    budget = llm.Budget(10_000)
    out = llm.run_agent(system="s", user="u", tools=[llm.tool("read_file", "r", {"path": {"type": "string"}}),
                                                     llm.tool("submit", "s", {"answer": {"type": "integer"}})],
                        handlers={"read_file": read}, final_tool="submit", max_steps=5, budget=budget, log=lambda m: None)
    assert out == {"answer": 42}
    results = seen[1]["messages"][2]["content"]  # [user, assistant(tool_use), user(tool_results), ...]
    assert results[0]["is_error"] and "not permitted" in results[0]["content"]
    assert results[1]["is_error"] and "Denied" in results[1]["content"]
    assert seen[0]["model"] and seen[0]["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in seen[0]["betas"]
    assert budget.calls == 2 and budget.used == 240


def test_agent_loop_stops_on_refusal(monkeypatch):
    import anthropic

    class FakeMessages:
        def create(self, **kw):
            return _resp([], stop="refusal")

    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages())))
    with pytest.raises(llm.LLMError):
        llm.run_agent(system="s", user="u", tools=[], handlers={}, final_tool="submit", max_steps=3, budget=llm.Budget(1000), log=print)


def test_llm_citations_are_verified(tmp_path):
    from app.remediation import agents
    (tmp_path / "app.py").write_text(VULN)
    ctx = agents.Ctx({}, tmp_path, lambda a, m: None, False, llm.Budget(1))
    good = {"file": "app.py", "line": 16, "code_excerpt": "return db.execute(f\"SELECT * FROM t WHERE id = '{id}'\").fetchall()", "role": "sink"}
    assert agents._citation_ok(ctx, good)
    assert not agents._citation_ok(ctx, {**good, "line": 2})                       # wrong line
    assert not agents._citation_ok(ctx, {**good, "code_excerpt": "os.system(x)"})  # fabricated code
    assert not agents._citation_ok(ctx, {**good, "file": "../etc/passwd"})         # path escape


def test_github_app_jwt(tmp_path, monkeypatch):
    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from app import config
    from app.repos import providers
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "app.pem").write_bytes(pem)
    monkeypatch.setattr(config, "GITHUB_APP_ID", "12345")
    monkeypatch.setattr(config, "GITHUB_APP_PRIVATE_KEY_PATH", str(tmp_path / "app.pem"))
    tok = providers._app_jwt()
    claims = jwt.decode(tok, key.public_key(), algorithms=["RS256"])
    assert claims["iss"] == "12345" and claims["exp"] - time.time() <= 540


def test_local_repo_paths_resolve_inside_the_configured_root(tmp_path, monkeypatch):
    import subprocess
    from app import config
    from app.repos import providers
    root = tmp_path / "repos"
    (root / "shop").mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=root / "shop", check=True)
    (tmp_path / "outside").mkdir()
    subprocess.run(["git", "init", "-q"], cwd=tmp_path / "outside", check=True)
    monkeypatch.setattr(config, "ALLOW_LOCAL_REPOS", True)
    monkeypatch.setattr(config, "LOCAL_REPO_ROOT", str(root))
    assert providers.validate_local_path("shop") == (root / "shop").resolve()          # relative: inside the root
    assert providers.validate_local_path(str(root / "shop")) == (root / "shop").resolve()
    for escape in ("../outside", str(tmp_path / "outside"), "shop/../../outside"):
        with pytest.raises(providers.ProviderError, match="must be inside"):
            providers.validate_local_path(escape)
