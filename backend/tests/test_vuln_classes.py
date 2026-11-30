"""Vulnerability classes beyond the OWASP lists, and the checks added for them:
NoSQL injection, XXE entity expansion, guessable JWT secrets, email and domain security.

Each check runs against testlab/vuln_lab.py (vulnerable) and a hardened control that must stay silent."""
import asyncio
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "testlab"))

from app import taxonomy  # noqa: E402
from app.checks import domain  # noqa: E402
from app.checks.a05_injection import A05  # noqa: E402
from app.checks.a07_auth import weak_hmac_secret  # noqa: E402
from app.checks.base import InjectionPoint  # noqa: E402
from app.net import Resp  # noqa: E402
from app.risk import summarize  # noqa: E402

T = "http://lab.test"


class Ctx:
    def __init__(self, app):
        from fastapi.testclient import TestClient
        self.tc = TestClient(app, base_url=T, raise_server_exceptions=False)
        self.cfg = SimpleNamespace(custom_headers={}, submit_forms=True)
        self.found = []

    async def req(self, method, url, content=None, headers=None, **kw):
        r = self.tc.request(method, url, content=content, headers=headers or {}, follow_redirects=False)
        return Resp(url=url, method=method, status=r.status_code, headers=httpx.Headers(r.headers), body=r.content,
                    elapsed=0.0, req_headers=headers or {})

    async def get(self, url, **kw):
        return await self.req("GET", url, **kw)

    async def send(self, pt, value, **kw):
        params = {**pt.params, pt.param: value}
        if pt.method == "GET":
            return await self.get(pt.url + "?" + urlencode(params))
        return await self.req("POST", pt.url, content=urlencode(params), headers={"Content-Type": "application/x-www-form-urlencoded"})

    def add(self, **kw):
        self.found.append(kw)

    def log(self, *a, **k):
        pass


def run_nosqli(app, path, param, value):
    ctx = Ctx(app)
    pt = InjectionPoint("GET", T + path, {param: value}, param, "query")
    base = asyncio.run(ctx.send(pt, value))
    asyncio.run(A05().nosqli(ctx, pt, base, value))
    return ctx.found


# ---------------------------------------------------------------- taxonomy
def test_every_cwe_in_the_code_has_exactly_one_class():
    cwes = set()
    for f in (ROOT / "backend" / "app").rglob("*.py"):
        cwes |= {int(x) for x in re.findall(r'cwe="CWE-(\d+)"', f.read_text(encoding="utf-8"))}
    unmapped = sorted(c for c in cwes if c not in taxonomy._CWE)
    assert not unmapped, f"findings would fall back to the module default: {unmapped}"


def test_classification_and_summary():
    c = taxonomy.classify
    assert c({"cwe": "CWE-89", "owasp": "A05"}) == "injection"
    assert c({"cwe": "CWE-943"}) == "injection" and c({"cwe": "CWE-611"}) == "injection"
    assert c({"cwe": "CWE-918", "owasp": "A01"}) == "ssrf"                        # not lumped into access control
    assert c({"cwe": "CWE-1391"}) == "auth" and c({"cwe": "CWE-1427"}) == "ai"
    assert c({"check_id": "AWS-IAM-PRIVESC"}) == "identity" and c({"check_id": "AWS-EC2-SG-OPEN-DB"}) == "network"
    assert c({"check_id": "DOM-SPF-MISSING", "owasp": "A02"}) == "domain"
    assert c({"check_id": "SCA-VULN-DEP", "owasp": "A03"}) == "components"
    assert c({"check_id": "SCA-VULN-DEP", "owasp": "A03", "cwe": "CWE-79"}) == "components"   # advisory CWE doesn't move it
    assert c({"owasp": "A10"}) == "errors"                                          # last-resort module mapping
    findings = [{"severity": "high", "status": "confirmed", "owasp": "A05", "cwe": "CWE-943"},
                {"severity": "medium", "status": "potential", "owasp": "A02", "check_id": "DOM-DMARC-MISSING"},
                {"severity": "low", "status": "not_assessable", "owasp": "A06", "cwe": "CWE-770"}]
    s = summarize(findings)
    assert [f["vuln_class"] for f in findings] == ["injection", "domain", "logic"]
    assert s["by_class"] == {"injection": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
                             "domain": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}}
    assert "by_category" in s                                                       # OWASP view still available
    assert {x["id"] for x in taxonomy.public()} >= {"injection", "ssrf", "domain", "identity", "ai"}


# ---------------------------------------------------------------- NoSQL injection
def test_nosql_operator_injection_found_on_lab_and_not_on_control():
    import vuln_lab
    found = run_nosqli(vuln_lab.app, "/catalog", "category", "tools")
    assert [f["check_id"] for f in found] == ["A05-NOSQLI-OPERATOR"]
    assert found[0]["status"] == "potential" and found[0]["cwe"] == "CWE-943"

    safe = FastAPI()  # a server that treats category[$ne] as an unknown parameter

    @safe.get("/catalog")
    def cat(category: str = ""):
        return HTMLResponse(f"<ul><li>{'Hammer' if category == 'tools' else 'No products'}</li></ul>")
    assert run_nosqli(safe, "/catalog", "category", "tools") == []


def test_nosql_error_based_on_lab():
    import vuln_lab
    found = run_nosqli(vuln_lab.app, "/members", "name", "alice")
    assert found and found[0]["check_id"] == "A05-NOSQLI-ERROR" and found[0]["status"] == "confirmed"
    assert "MongoServerError" in found[0]["description"]


# ---------------------------------------------------------------- XXE
def test_xxe_entity_expansion_confirmed_on_lab_and_not_on_control():
    import vuln_lab
    ctx = Ctx(vuln_lab.app)
    asyncio.run(A05().xxe(ctx, [InjectionPoint("POST", T + "/import", {"q": "x"}, "q", "form")]))
    assert [f["check_id"] for f in ctx.found] == ["A05-XXE-ENTITY"]
    f = ctx.found[0]
    assert f["status"] == "confirmed" and f["cwe"] == "CWE-611"
    assert "SYSTEM" not in f["evidence"]["request_body"] and "file:" not in f["evidence"]["request_body"]  # never external

    safe = FastAPI()  # rejects DTDs, like defusedxml

    @safe.post("/import")
    async def imp(request: Request):
        body = await request.body()
        return HTMLResponse("DTDs are not allowed", 400) if b"<!DOCTYPE" in body else HTMLResponse("ok")
    ctx = Ctx(safe)
    asyncio.run(A05().xxe(ctx, [InjectionPoint("POST", T + "/import", {"q": "x"}, "q", "form")]))
    assert ctx.found == []


def test_xxe_only_runs_on_post_points():
    import vuln_lab
    ctx = Ctx(vuln_lab.app)
    asyncio.run(A05().xxe(ctx, [InjectionPoint("GET", T + "/import", {"q": "x"}, "q", "query")]))
    assert ctx.found == []


# ---------------------------------------------------------------- JWT weak secret
def test_jwt_signed_with_a_default_secret_is_detected_offline():
    import vuln_lab
    tok = vuln_lab._jwt({"sub": "guest"})
    assert weak_hmac_secret(tok, "hs256") == "secret"
    assert weak_hmac_secret(vuln_lab._jwt({"sub": "guest"}, secret="kq3#Lr9!xZ2v@8wT5nP0yB7mH4sQ1cF6"), "hs256") is None
    assert weak_hmac_secret(tok, "rs256") is None and weak_hmac_secret("not.a.jwt!", "hs256") is None


# ---------------------------------------------------------------- email and domain security
def fake_dns(records):
    return (lambda name: records.get((name, "TXT"), [])), (lambda name, t: records.get((name, t), []))


def test_domain_findings_for_a_spoofable_domain():
    txt, rt = fake_dns({})
    ids = {f["check_id"] for f in domain.evaluate("shop.example.com".split(".", 1)[1], txt, rt)}
    assert ids == {"DOM-SPF-MISSING", "DOM-DMARC-MISSING", "DOM-CAA-MISSING", "DOM-DNSSEC-OFF"}
    txt, rt = fake_dns({("example.com", "TXT"): ["v=spf1 +all"], ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"]})
    by = {f["check_id"]: f for f in domain.evaluate("example.com", txt, rt)}
    assert by["DOM-SPF-PASS-ALL"]["severity"] == "high" and "DOM-DMARC-NONE" in by


def test_domain_well_configured_is_clean_and_private_hosts_skipped():
    txt, rt = fake_dns({("example.com", "TXT"): ["google-site-verification=x", "v=spf1 include:_spf.google.com -all"],
                        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
                        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'], ("example.com", "DNSKEY"): ["257 3 13 abc"]})
    assert domain.evaluate("example.com", txt, rt) == []
    assert domain.registrable("api.shop.example.co.uk") == "example.co.uk"
    assert domain.registrable("127.0.0.1") is None and domain.registrable("lab.test") is None
    assert domain.registrable("localhost") is None and domain.registrable("::1") is None


def test_nosql_operator_check_ignores_pages_that_change_on_every_load():
    import secrets
    noisy = FastAPI()

    @noisy.get("/catalog")
    def cat(request: Request):  # a CSRF token and a timestamp make every response different
        return HTMLResponse(f"<input name=csrf value={secrets.token_hex(16)}><p>{secrets.token_hex(40)}</p><ul><li>Hammer</li></ul>")
    assert run_nosqli(noisy, "/catalog", "category", "tools") == []


# ---------------------------------------------------------------- boolean SQL injection on template-heavy pages
def shop_app(safe: bool):
    """A small shop page: big shared template, the input echoed in the title, data from SQLite."""
    import html as _h
    import sqlite3
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("CREATE TABLE p(id INTEGER, name TEXT, cat TEXT); INSERT INTO p VALUES (1,'Backpack','outdoor'),"
                     "(2,'Stove','outdoor'),(3,'Lamp','home');")
    shell = "<nav>" + " ".join(f"<a href=/c{i}>Category {i}</a>" for i in range(30)) + "</nav><footer>" + "x" * 900 + "</footer>"
    app = FastAPI()

    @app.get("/products")
    def products(category: str = "outdoor"):
        try:
            rows = (db.execute("SELECT name FROM p WHERE cat = ?", (category,)) if safe
                    else db.execute(f"SELECT name FROM p WHERE cat = '{category}'")).fetchall()
        except sqlite3.Error:
            return HTMLResponse("Internal Server Error", 500)       # no database message leaks
        items = "".join(f"<li>{r[0]}</li>" for r in rows) or "<li>No products</li>"
        return HTMLResponse(f"<h1>{_h.escape(category)}</h1>{shell}<ul>{items}</ul>")

    @app.get("/product")
    def product(id: str = "1"):
        try:
            rows = (db.execute("SELECT name FROM p WHERE id = ?", (id,)) if safe
                    else db.execute(f"SELECT name FROM p WHERE id = {id}")).fetchall()
        except sqlite3.Error:
            return HTMLResponse("Internal Server Error", 500)
        return HTMLResponse(f"{shell}<p>{rows[0][0]}</p>" if rows else f"{shell}<p>No such product</p>", 200 if rows else 404)
    return app


def run_sqli(app, path, param, value):
    ctx = Ctx(app)
    pt = InjectionPoint("GET", T + path, {param: value}, param, "query")
    base = asyncio.run(ctx.send(pt, value))
    asyncio.run(A05().sqli(ctx, pt, base, value))
    return ctx.found


def test_boolean_sqli_found_on_template_heavy_pages_with_echoed_input():
    found = run_sqli(shop_app(safe=False), "/products", "category", "outdoor")
    assert [f["check_id"] for f in found] == ["A05-SQLI-BOOLEAN"] and found[0]["status"] == "potential"


def test_boolean_sqli_found_by_status_flip():
    found = run_sqli(shop_app(safe=False), "/product", "id", "1")
    assert [f["check_id"] for f in found] == ["A05-SQLI-BOOLEAN"]
    assert found[0]["evidence"]["true_status"] == 200 and found[0]["evidence"]["false_status"] == 404


def test_boolean_sqli_silent_on_bound_queries_that_echo_input():
    assert run_sqli(shop_app(safe=True), "/products", "category", "outdoor") == []
    assert run_sqli(shop_app(safe=True), "/product", "id", "1") == []
