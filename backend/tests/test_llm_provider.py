"""A second AI provider: any OpenAI-compatible server, driven here through a real local HTTP server."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import config
from app.remediation import llm, openai_chat
from test_role_config import PROD, check, on

TOOLS = [llm.tool("read_file", "r", {"path": {"type": "string"}, "line": {"type": "integer"}}, required=["path"]),
         llm.tool("submit", "s", {"answer": {"type": "integer"}, "tags": {"type": "array", "items": {"type": "string"}}})]
KEY = "test-key-123"


def call(name, args, cid="c1"):
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}


def reply(*calls, finish="tool_calls", content=None, usage=True):
    return 200, {"choices": [{"index": 0, "finish_reason": finish, "message": {"role": "assistant", "content": content, "tool_calls": list(calls)}}],
                 **({"usage": {"prompt_tokens": 100, "completion_tokens": 20}} if usage else {})}


SUBMIT = reply(call("submit", {"answer": 42, "tags": []}, "cf"))


@pytest.fixture
def server(monkeypatch):
    script, seen = [], []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers.get("Authorization"), body))
            status, doc, *headers = script.pop(0)
            data = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
            self.send_response(status)
            for k, v in (headers[0] if headers else {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(config, "LLM_PROVIDER", "openai")
    monkeypatch.setattr(config, "LLM_BASE_URL", f"http://127.0.0.1:{srv.server_port}/v1")
    monkeypatch.setattr(config, "LLM_MODEL", "nvidia/nemotron-test")
    monkeypatch.setattr(config, "LLM_API_KEY", KEY)
    monkeypatch.setattr(openai_chat.time, "sleep", lambda s: None)
    yield script, seen
    srv.shutdown()
    srv.server_close()


def run(handlers=None, budget=None, steps=6):
    budget = budget or llm.Budget(10_000)
    return llm.run_agent(system="sys", user="usr", tools=TOOLS, handlers=handlers or {}, final_tool="submit", max_steps=steps,
                         budget=budget, log=lambda m: None), budget


def test_a_tool_loop_runs_over_chat_completions(server, monkeypatch):
    script, seen = server
    monkeypatch.setattr(config, "LLM_EXTRA_BODY", {"chat_template_kwargs": {"enable_thinking": True}, "model": "other", "stream": True})
    script += [reply(call("read_file", {"path": "a.py"}, "a"), call("edit_file", {"path": "a.py"}, "b")), SUBMIT]
    out, budget = run({"read_file": lambda i: f"text of {i['path']}"})
    assert out == {"answer": 42, "tags": []} and budget.used == 240
    path, auth, first = seen[0]
    assert path == "/v1/chat/completions" and auth == f"Bearer {KEY}"
    assert first["model"] == "nvidia/nemotron-test" and first["stream"] is False and first["chat_template_kwargs"]
    assert first["messages"] == [{"role": "system", "content": "sys"}, {"role": "user", "content": "usr"}]
    assert first["tools"][0]["function"]["parameters"]["required"] == ["path"]
    assistant, ok, denied = seen[1][2]["messages"][2:]
    assert [c["id"] for c in assistant["tool_calls"]] == ["a", "b"]
    assert ok == {"role": "tool", "tool_call_id": "a", "content": "text of a.py"}
    assert denied["tool_call_id"] == "b" and "not permitted" in denied["content"]


def test_malformed_calls_go_back_to_the_model_not_to_a_handler(server):
    script, seen = server
    script += [reply(call("read_file", "{not json")), reply(call("read_file", {"line": 3})), reply(call("read_file", {"path": "a", "line": "3"})),
               reply(call("submit", {"answer": "42", "tags": []})), SUBMIT]
    ran = []
    out, _ = run({"read_file": ran.append})
    assert out["answer"] == 42 and ran == []
    said = [m["content"] for m in seen[-1][2]["messages"] if m["role"] == "tool"]
    for text, part in zip(said, ("not valid JSON", "path is missing", "line must be of type integer", "answer must be of type integer")):
        assert part in text


def test_budget_holds_when_the_server_reports_no_usage(server):
    script, _ = server
    script += [reply(call("read_file", {"path": "a"}), usage=False)] * 3
    with pytest.raises(llm.LLMError, match="budget exhausted"):
        run({"read_file": lambda i: "x"}, budget=llm.Budget(50))


def test_busy_servers_are_retried_and_failures_are_plain(server):
    script, seen = server
    script += [(503, {}), (429, {}, {"Retry-After": "1"}), SUBMIT]
    assert run()[0]["answer"] == 42 and len(seen) == 3
    for answer, error, text in (((401, {}), llm.LLMUnavailable, "credentials"),
                                ((400, {"error": {"message": f"bad key {KEY}"}}), llm.LLMError, r"400: bad key \*\*\*"),
                                ((302, {}, {"Location": "http://127.0.0.1:9/"}), llm.LLMError, "302"),
                                ((200, b"<html>"), llm.LLMError, "not a JSON"),
                                ((200, {"choices": []}), llm.LLMError, "chat-completions format"),
                                (reply(finish="length"), llm.LLMError, "max_tokens"),
                                (reply(finish="content_filter"), llm.LLMError, "declined")):
        script[:] = [answer]
        with pytest.raises(error, match=text):
            run()


def test_a_reply_without_a_call_is_nudged_once(server):
    script, seen = server
    script += [reply(finish="stop", content="I am done"), SUBMIT]
    assert run()[0]["answer"] == 42
    assert "submit" in seen[1][2]["messages"][-1]["content"]


def test_an_opt_in_covers_only_the_provider_it_was_given_for(monkeypatch):
    old = {"llm_enabled": True}                       # stored before there was a choice
    assert llm.org_allows(old) and not llm.org_allows({"llm_enabled": False})
    monkeypatch.setattr(config, "LLM_PROVIDER", "openai")
    monkeypatch.setattr(config, "LLM_BASE_URL", "https://integrate.api.nvidia.com/v1")
    assert llm.recipient() == "integrate.api.nvidia.com" and not llm.org_allows(old)
    assert llm.org_allows({"llm_enabled": True, "llm_recipient": "integrate.api.nvidia.com"})


def test_saving_the_setting_records_the_recipient(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app import store
    monkeypatch.setattr(config, "OPEN_SIGNUP", True)
    with TestClient(app, headers={"X-Cataphract-CSRF": "1"}) as c:
        email = f"{store.new_id('u')}@example.com"
        r = c.post("/api/auth/register", json={"email": email, "password": "Corr3ct-horse-battery", "org_name": "P"})
        assert r.status_code in (200, 201), r.text
        assert c.put("/api/org/settings", json={"llm_enabled": True}).json()["llm_recipient"] == "Anthropic API"
        assert c.get("/api/remediation/agents").json()["llm"]["org_enabled"] is True
        monkeypatch.setattr(config, "LLM_PROVIDER", "openai")
        monkeypatch.setattr(config, "LLM_BASE_URL", "https://ai.example.com/v1")
        doc = c.get("/api/remediation/agents").json()["llm"]
        assert doc["org_enabled"] is False and doc["recipient"] == "ai.example.com"


def test_configuration_is_checked():
    ai = {"CATAPHRACT_LLM_PROVIDER": "openai", "CATAPHRACT_LLM_BASE_URL": "https://ai.example.com/v1", "CATAPHRACT_LLM_MODEL": "m"}
    rc, out = check(**PROD, **ai, CATAPHRACT_LLM_API_KEY=KEY)
    assert rc == 0 and on(out, "llm") and KEY not in out
    assert not on(check(**PROD, **ai)[1], "llm")
    rc, out = check(**PROD, **{**ai, "CATAPHRACT_LLM_BASE_URL": "http://ai.example.com/v1", "CATAPHRACT_LLM_MODEL": "", "CATAPHRACT_LLM_EXTRA_BODY": "[1]"})
    assert rc == 1 and "must be an https:// URL" in out and "LLM_MODEL is required" in out and "must be a JSON object" in out
    assert check(**PROD, **{**ai, "CATAPHRACT_LLM_BASE_URL": "http://nim:8000/v1"})[0] == 0
    assert "must be anthropic or openai" in check(CATAPHRACT_LLM_PROVIDER="nemotron")[1]


def test_web_nodes_offer_ai_only_for_the_configured_provider():
    role = {**PROD, "CATAPHRACT_DATABASE_URL": "postgresql://u:p@db/x", "CATAPHRACT_ROLE": "api", "HOME": "/nowhere", "USERPROFILE": "C:/nowhere",
            "CATAPHRACT_LLM_PROVIDER": "openai", "CATAPHRACT_LLM_BASE_URL": "https://ai.example.com/v1", "CATAPHRACT_LLM_MODEL": "m"}
    assert on(check(**role, CATAPHRACT_LLM_ON_WORKERS=",openai")[1], "llm")          # as docker-compose.yml builds it
    assert not on(check(**role, CATAPHRACT_LLM_ON_WORKERS="anthropic,")[1], "llm")
    assert not on(check(**role, CATAPHRACT_LLM_ON_WORKERS=",")[1], "llm")
    assert "never uses CATAPHRACT_LLM_API_KEY" in check(**role, CATAPHRACT_LLM_API_KEY=KEY)[1]
