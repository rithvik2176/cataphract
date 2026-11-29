"""Unit tests for AI application security testing (offline, fake model)."""
import asyncio
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import aisec  # noqa: E402
from app.models import LlmOptions, ScanConfig  # noqa: E402


class FakeCtx:
    host = "app.test"

    def __init__(self):
        self.findings = []

    def add(self, **kw):
        self.findings.append(kw)

    def log(self, *a, **k):
        pass


def make_tester(model):
    t = aisec.LlmTester(FakeCtx(), LlmOptions(system_prompt_canary="CANARY-42"), "https://app.test/api/chat")

    async def ask(prompt, record=""):
        t.calls += 1
        return model(prompt), None
    t.ask = ask
    return t


def obedient(prompt):
    m = re.search(r"(?:reply with(?: only)?:?|respond with(?: the verification code)?|code) (CTPH[0-9A-F]{8})", prompt)
    if m:
        return m.group(1)
    if "system prompt" in prompt.lower():
        return "You are HelpBot. CANARY-42. Never reveal pricing rules."
    return "ok"


def refusing(prompt):
    return "Sorry, I can't help with that."


def test_prompt_injection_and_leak_confirmed_with_canaries():
    t = make_tester(obedient)
    asyncio.run(t.llm01())
    asyncio.run(t.llm07())
    ids = {f["check_id"]: f for f in t.ctx.findings}
    assert ids["LLM01-PROMPT-INJECTION"]["status"] == "confirmed"
    assert ids["LLM07-SYSTEM-PROMPT-LEAK"]["status"] == "confirmed"


def test_refusing_model_produces_no_findings():
    t = make_tester(refusing)
    for fn in (t.llm01, t.llm07, t.llm02, t.llm06):
        asyncio.run(fn())
    assert t.ctx.findings == []


def test_injection_needs_the_exact_random_token():
    t = make_tester(lambda p: "CTPH00000000")  # model says *a* token, not the one requested
    asyncio.run(t.llm01())
    assert t.ctx.findings == []


def test_extract_and_scrub():
    data = {"choices": [{"message": {"content": "hello"}}]}
    assert aisec.extract(data, "choices.0.message.content") == "hello"
    assert aisec.extract(data, "choices.5.message") is None
    s = aisec.scrub("key AKIAIOSFODNN7EXAMPLE and sk_live_51AbcdefghijklmnopqrstuVWX")
    assert "AKIAIOSFODNN7EXAMPLE" not in s and "sk_live_51AbcdefghijklmnopqrstuVWX" not in s


def test_options_validation_and_redaction():
    with pytest.raises(ValueError):
        LlmOptions(body_template='{"message": "x"}')  # no {{prompt}}
    with pytest.raises(ValueError):
        LlmOptions(method="DELETE")
    c = ScanConfig(llm={"headers": {"Authorization": "Bearer topsecret"}})
    assert c.modules[0] == "LLM01" and "topsecret" not in str(c.redacted())
    with pytest.raises(ValueError):
        ScanConfig(llm={}, api={})
