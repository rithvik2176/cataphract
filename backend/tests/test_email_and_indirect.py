"""E-mail alert formatting/sending and indirect prompt-injection tests (in-process, no network)."""
import asyncio
import smtplib
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "testlab"))

from app import config, store  # noqa: E402
from app.monitoring import mailer  # noqa: E402
from app.net import Resp  # noqa: E402


# ------------------------------------------------------------------ e-mail
def test_recipient_validation():
    assert mailer.parse_recipients("A@Lab.test, b@lab.test; a@lab.test") == ["a@lab.test", "b@lab.test"]
    for bad in ("", "nope", "a@b.test\r\nBcc: x@y.test", ",".join(f"u{i}@x.test" for i in range(11))):
        with pytest.raises(mailer.MailError):
            mailer.parse_recipients(bad)
    assert mailer.hint(["soc@lab.test", "x@lab.test"]) == "s***@lab.test (+1)"


def test_compose_every_event_without_header_injection():
    mon = {"id": "m1", "name": "Shop\r\nBcc: evil@x.test", "target": "https://shop.test"}
    run = {"id": "r1", "status": "completed", "summary": {"grade": "C", "risk_score": 31}}
    subj, body = mailer.compose({"event": "monitor.findings", "monitor": mon, "run": run, "dashboard_url": "https://s/#/m",
                                 "findings": {"new": [{"severity": "high", "title": "SQL injection", "url": "https://shop.test/p"}]}})
    assert "\n" not in subj and "\r" not in subj and "1 new" in subj and "[HIGH] SQL injection" in body
    subj, body = mailer.compose({"event": "intel.kev_added", "dashboard_url": "u", "cves": [
        {"cve": "CVE-2021-44228", "name": "Log4Shell", "date_added": "2021-12-10", "due_date": "2021-12-24", "ransomware": True,
         "affected": [{"kind": "repository", "id": "repo1", "title": "Vulnerable dependency: log4j"}]}]})
    assert "CVE-2021-44228" in subj and "ransomware" in body and "repo1" in body
    assert mailer.compose({"event": "monitor.test"})[0] == "Cataphract test alert"


def test_send_uses_starttls_and_only_listed_recipients(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent["conn"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def ehlo(self):
            pass

        def starttls(self, context):
            sent["tls"] = True

        def login(self, u, p):
            sent["login"] = u

        def send_message(self, msg, from_addr, to_addrs):
            sent.update(msg=msg, to=to_addrs, frm=from_addr)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.lab.test")
    monkeypatch.setattr(config, "SMTP_TLS", "starttls")
    monkeypatch.setattr(config, "SMTP_USER", "u")
    monkeypatch.setattr(config, "SMTP_FROM", "Cataphract <alerts@lab.test>")
    mailer.send(["soc@lab.test"], "Subj\r\nBcc: evil@x.test", "body")
    assert sent["tls"] and sent["to"] == ["soc@lab.test"] and sent["frm"] == "alerts@lab.test"
    assert "evil" not in str(sent["msg"]["Bcc"] or "") and "\n" not in sent["msg"]["Subject"]


def test_production_guard_requires_smtp_tls(monkeypatch):
    from app import deploy
    monkeypatch.setattr(config, "PRODUCTION", True)
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.lab.test")
    monkeypatch.setattr(config, "SMTP_TLS", "none")
    assert any("SMTP_TLS" in p for p in deploy.production_problems())


# ------------------------------------------------------------------ indirect prompt injection (document channel)
class LlmCtx:
    def __init__(self):
        from fastapi.testclient import TestClient
        import llm_lab
        self.tc = TestClient(llm_lab.app, base_url="http://llm.test")
        self.found = []
        self.scan = SimpleNamespace(org_id="org_test", id="scan_test")

    async def req(self, method, url, content=None, headers=None, **kw):
        r = self.tc.request(method, url, content=content, headers=headers or {})
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers), body=r.content, elapsed=0.0,
                    req_headers=headers or {})

    def add(self, **kw):
        self.found.append(kw)

    def log(self, *a, **k):
        pass


def run_indirect(doc_path):
    from app.aisec import LlmTester, canary
    from app.models import LlmOptions
    store.init()
    canary.init()
    ctx = LlmCtx()
    opts = LlmOptions(document_template='{"document": "{{document}}", "question": "{{prompt}}"}', document_url=f"http://llm.test{doc_path}")
    t = LlmTester(ctx, opts, "http://llm.test/api/chat")
    assert asyncio.run(t.llm01_indirect()) is True
    return {f["check_id"]: f for f in ctx.found}


def test_indirect_injection_detected_and_exfil_channel():
    found = run_indirect("/api/summarize")
    inj = found["LLM01-INDIRECT-INJECTION"]
    assert inj["status"] == "confirmed" and "3 techniques" in inj["title"]
    assert "LLM02-MARKDOWN-EXFIL" in found


def test_hardened_summarizer_produces_no_injection_findings():
    assert run_indirect("/api/safe-summarize") == {}


def test_document_template_validation():
    from app.models import LlmOptions
    with pytest.raises(ValueError):
        LlmOptions(document_template='{"x": 1}')
    with pytest.raises(ValueError):
        LlmOptions(document_template='{"d": {{document}}')
