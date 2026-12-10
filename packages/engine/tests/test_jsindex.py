"""JavaScript/TypeScript taint tracer (SI-S6): routes, middleware, sources, sanitizers, sinks, one level of helpers,
Next.js API routes, and JS reachability in assessments."""
import sys

import pytest

from cataphract_engine import jsindex
from cataphract_engine.assessment import assess_findings
from cataphract_engine.code_findings import from_taint, merge

pytestmark = pytest.mark.skipif(not jsindex.available(), reason="tree-sitter is optional")

APP = '''const express = require("express");
const { exec } = require("child_process");
const app = express();
const admin = express.Router();
function requireAuth(req, res, next) { next(); }
function lookup(name) { return db.query("SELECT * FROM t WHERE n = '" + name + "'"); }
app.use("/admin", requireAuth);
app.get("/user", (req, res) => {
  const { id, name: nick = "x" } = req.query;
  const sql = `SELECT * FROM users WHERE id = ${id}`;
  db.query(sql).then((rows) => res.json(rows));
  res.send({ nick });
});
app.get("/safe", (req, res) => { db.query("SELECT * FROM users WHERE id = ?", [req.query.id]); });
app.get("/num", (req, res) => { const n = parseInt(req.query.n, 10); db.query("SELECT " + n); });
app.post("/ping", requireAuth, async (req, res) => { exec("ping -c1 " + req.body.host); });
app.get("/hello", (req, res) => { res.send("<h1>Hi " + req.query.name + "</h1>"); });
app.get("/esc", (req, res) => { res.send("<h1>Hi " + escapeHtml(req.query.name) + "</h1>"); });
app.get("/go", (req, res) => res.redirect(req.query.next));
app.get("/helper", (req, res) => { lookup(req.query.who); });
app.get("/admin/run", (req, res) => { eval(req.query.code); });
app.get("/rows", async (req, res) => { const rows = await db.query("SELECT 1", [req.query.a]); res.send(rows); });
'''


def hits(texts):
    return {(h.file, h.line): h for h in jsindex.trace_all(texts)}


def test_sources_sinks_and_sanitizers():
    hs = hits({"app.js": APP})
    by = {(ln, h.vclass) for (_, ln), h in hs.items()}
    lines = APP.splitlines()
    at = lambda s: next(i for i, l in enumerate(lines, 1) if s in l)  # noqa: E731
    assert (at("db.query(sql)"), "sqli") in by                     # destructured source through a template string
    assert (at("exec("), "cmdi") in by and (at("<h1>Hi \" + req"), "xss") in by and (at("res.redirect"), "redirect") in by
    assert (at("eval("), "code") in by
    for safe in ("/safe", "/num", "/esc", "/rows", "res.send({ nick })"):
        assert not any(ln == at(safe) for (_, ln) in hs), safe      # parameterised, cast, escaped, DB rows, JSON


def test_routes_middleware_and_helpers():
    hs = list(jsindex.trace_all({"app.js": APP}))
    ping = next(h for h in hs if h.vclass == "cmdi")
    assert ping.route["path"] == "/ping" and ping.route["entry"]["access"] == "authenticated"
    assert ping.route["entry"]["guards"][0]["evidence"] == "requireAuth"
    admin = next(h for h in hs if h.vclass == "code")
    assert admin.route["entry"]["access"] == "authenticated"          # app.use("/admin", requireAuth) before the route
    helper = next(h for h in hs if h.via_call == "lookup")
    assert helper.vclass == "sqli" and helper.route["path"] == "/helper" and helper.labels == ["who"]
    assert any("Request parameter 'who'" in s["note"] for s in helper.steps)


def test_koa_and_typescript_next_api_routes():
    koa = '''router.get("/r", requireLogin, async (ctx) => {
  ctx.body = await knex.raw("SELECT * FROM r WHERE m = '" + ctx.query.m + "'");
});
router.get("/h", async (ctx) => { ctx.body = "<p>" + ctx.request.body.t + "</p>"; });
'''
    hs = jsindex.trace_all({"server.js": koa})
    assert {(h.line, h.vclass) for h in hs} == {(2, "sqli"), (4, "xss")}     # the query result is not attacker data
    assert next(h for h in hs if h.vclass == "sqli").route["entry"]["access"] == "authenticated"
    nxt = '''import type { NextApiRequest, NextApiResponse } from "next";
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  res.send(`<p>${req.query.name}</p>`);
}
'''
    [h] = jsindex.trace_all({"web/pages/api/users/[id].ts": nxt})
    assert h.vclass == "xss" and h.route["path"] == "/api/users/<id>" and h.route["framework"] == "next"


def test_findings_and_assessments_follow_the_route():
    texts = {"app.js": APP, "test/app.test.js": APP}
    findings = merge([from_taint(jsindex.trace_all(texts))])
    docs = {a["fingerprint"]: a["assessment"] for a in assess_findings(findings, texts)}
    by = {(f["file"], f["vclass"]): docs[f["fingerprint"]] for f in findings}
    assert by[("app.js", "xss")]["exploitability"]["verdict"] == "likely"
    assert by[("app.js", "xss")]["reachability"]["verdict"] == "reachable_public"
    assert by[("app.js", "cmdi")]["reachability"]["verdict"] == "reachable_authenticated"
    assert by[("app.js", "cmdi")]["exploitability"]["verdict"] == "possible"
    assert by[("test/app.test.js", "xss")]["reachability"]["verdict"] == "test_only"
    assert by[("test/app.test.js", "xss")]["exploitability"]["verdict"] == "theoretical"
    for d in docs.values():
        assert d["reachability"]["verdict"] == "unknown" or d["reachability"]["witness"]


def test_deterministic_and_robust_to_bad_input():
    assert [h.to_dict() for h in jsindex.trace_all({"app.js": APP})] == [h.to_dict() for h in jsindex.trace_all({"app.js": APP})]
    assert jsindex.trace_all({"broken.js": "app.get('/x', (req, res) => { db.query(`${req.query.a}` "}) is not None
    assert jsindex.trace_all({"node_modules/x/index.js": APP}) == []


def test_parser_loader_handles_language_pack_2(monkeypatch):
    """tree-sitter-language-pack 2.x has no get_parser; the loader builds a Parser from get_language instead."""
    import types
    import tree_sitter
    made = {}

    class FakeParser:
        def __init__(self, language):
            made["language"] = language
    fake = types.ModuleType("tree_sitter_language_pack")
    fake.get_language = lambda name: f"lang:{name}"
    monkeypatch.setitem(sys.modules, "tree_sitter_language_pack", fake)
    monkeypatch.setattr(tree_sitter, "Parser", FakeParser)
    assert isinstance(jsindex.load_parser("javascript"), FakeParser) and made["language"] == "lang:javascript"
    fake.get_language = lambda name: (_ for _ in ()).throw(LookupError(name))
    assert jsindex.load_parser("javascript") is None
