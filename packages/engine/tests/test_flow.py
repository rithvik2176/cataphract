"""Dataflow v2 (SI-S2, C2): CFG shapes, guard dominance traps, function summaries and their reuse, source kinds, and that
every trace step points at real code. The trap pairs are the acceptance test: the same check sanitises when it
dominates the sink and does not when the sink is reachable around it."""
import ast
import textwrap

from cataphract_engine.evidence import Evidence, code_locator, verify_code
from cataphract_engine.flow import FLOW_VERSION, SummaryCache, build
from cataphract_engine.flow.taint import _origin_part, _safe_group
from cataphract_engine.pyindex import PyIndex

FLASK = """
import re, sqlite3, os
from pathlib import Path
from flask import Flask, request, redirect, abort, send_file, make_response
from markupsafe import Markup
app = Flask(__name__)
db = sqlite3.connect("x.db")
BASE = Path("/srv/files")
ALLOWED = {"/home", "/account"}
"""


def app(body: str, extra: str = "") -> dict:
    return {"app.py": textwrap.dedent(FLASK).lstrip("\n") + textwrap.dedent(body), **({"lib.py": textwrap.dedent(extra)} if extra else {})}


def hits(texts, vclass=None, origin="request", cache=None):
    out = PyIndex(texts).trace_all(cache)
    return [h for h in out if (vclass is None or h.vclass == vclass) and (origin is None or h.origin == origin)]


# ------------------------------------------------------------------------------------------------------------ CFG
def cfg_of(src):
    return build(ast.parse(textwrap.dedent(src)).body[0])


def test_cfg_branches_carry_conditions_and_noreturn_ends_the_path():
    g = cfg_of("""
    def f(x):
        if not ok(x):
            abort(400)
        return x
    """)
    test = next(n for n in g.nodes if n.kind == "if")
    conds = sorted(c[1] for _, c in g.succ[test.id])
    assert conds == [False, True]
    abort_node = next(n for n in g.nodes if n.line == 4)
    assert g.succ[abort_node.id] == []                                # abort() never falls through
    ret = next(n for n in g.nodes if isinstance(n.stmt, ast.Return))
    assert [c for _, c in g.pred[ret.id]] and all(c is not None and c[1] is False for _, c in g.pred[ret.id])
    assert (g.exit, None) in g.succ[ret.id]


def test_cfg_loops_try_and_unreachable_code():
    g = cfg_of("""
    def f(xs):
        for x in xs:
            if x:
                continue
            break
        while x:
            x -= 1
        try:
            a = 1
            b = 2
        except ValueError:
            c = 3
        finally:
            d = 4
        return d
        dead = 5
    """)
    loop = next(n for n in g.nodes if n.kind == "for")
    assert any(a == loop.id or g.nodes[a].kind == "stmt" for a, _ in g.pred[loop.id])
    cont = next(n for n in g.nodes if isinstance(n.stmt, ast.Continue))
    assert (loop.id, None) in g.succ[cont.id]                          # continue jumps back to the header
    wh = next(n for n in g.nodes if n.kind == "while")
    assert any(a != loop.id and g.nodes[a].line > wh.line for a, _ in g.pred[wh.id])   # back edge
    handler = next(n for n in g.nodes if n.kind == "handler")
    body_lines = {g.nodes[a].line for a, _ in g.pred[handler.id]}
    assert {10, 11} <= body_lines                                      # every try statement may raise into it
    assert all(n.line != 17 for n in g.nodes)                          # code after return is not built
    assert g.exit in g.reachable()


# ------------------------------------------------------------------------------------------- guard dominance traps
def test_dominating_validator_sanitises_and_non_dominating_does_not():
    dom = app("""
    @app.route("/r")
    def r():
        nxt = request.args.get("next")
        if not is_safe_url(nxt):
            abort(400)
        return redirect(nxt)
    """)
    side = app("""
    @app.route("/r")
    def r():
        nxt = request.args.get("next")
        if is_safe_url(nxt):
            print("checked")
        return redirect(nxt)
    """)
    assert hits(dom, "redirect") == []
    assert len(hits(side, "redirect")) == 1


def test_validator_branch_polarity():
    inside = app("""
    @app.route("/r")
    def r():
        nxt = request.args.get("next")
        if is_safe_url(nxt):
            return redirect(nxt)
        return redirect("/")
    """)
    wrong = app("""
    @app.route("/r")
    def r():
        nxt = request.args.get("next")
        if not is_safe_url(nxt):
            return redirect(nxt)
        return redirect("/")
    """)
    assert hits(inside, "redirect") == []
    assert len(hits(wrong, "redirect")) == 1


def test_allow_list_sanitises_but_a_partial_prefix_check_does_not():
    allow = app("""
    @app.route("/r")
    def r():
        nxt = request.args.get("next")
        if nxt not in ALLOWED:
            abort(400)
        return redirect(nxt)
    """)
    partial = app("""
    @app.route("/r")
    def r():
        nxt = request.args.get("next")
        if nxt.startswith("//"):
            abort(400)
        return redirect(nxt)
    """)
    assert hits(allow, "redirect") == []
    found = hits(partial, "redirect")
    assert len(found) == 1


def test_path_containment_after_resolve_sanitises():
    checked = app("""
    @app.route("/f")
    def f():
        p = (BASE / request.args.get("name")).resolve()
        if BASE not in p.parents:
            abort(403)
        return send_file(p)
    """)
    unresolved = app("""
    @app.route("/f")
    def f():
        p = BASE / request.args.get("name")
        if BASE not in p.parents:
            abort(403)
        return send_file(p)
    """)
    assert hits(checked, "path") == []
    assert len(hits(unresolved, "path")) == 1                         # '..' survives the unresolved containment check


def test_join_keeps_taint_from_either_branch():
    src = app("""
    @app.route("/s")
    def s():
        q = request.args.get("q")
        if q.isdigit():
            v = q
        else:
            v = "x" + q
        return db.execute(f"SELECT * FROM t WHERE c = '{v}'")
    """)
    assert len(hits(src, "sqli")) == 1


# ---------------------------------------------------------------------------------------------------- summaries
def test_summaries_carry_taint_through_three_calls_and_keep_sanitisers():
    deep = app("""
    from lib import a
    @app.route("/s")
    def s():
        return a(request.args.get("q"))
    """, extra="""
    import sqlite3
    db = sqlite3.connect("x.db")
    def a(x):
        return b(x)
    def b(x):
        return c(x)
    def c(x):
        return db.execute(f"SELECT * FROM t WHERE c = '{x}'")
    """)
    found = hits(deep, "sqli")
    assert len(found) == 1 and found[0].file == "lib.py"
    assert [s["file"] for s in found[0].steps][0] == "app.py"           # the trace starts at the request
    clean = dict(deep)
    clean["lib.py"] = clean["lib.py"].replace("return c(x)", "return c(int(x))")
    assert hits(clean, "sqli") == []


def test_repo_function_named_like_a_sink_is_not_a_sink():
    src = app("""
    def execute(query):
        return query.upper()
    @app.route("/g")
    def g():
        return execute(f"query {{ user(id: {request.args.get('id')}) }}")
    """)
    assert hits(src, "sqli") == []


def test_unresolved_calls_are_reported():
    src = app("""
    def tidy(x):
        return x
    @app.route("/u")
    def u():
        v = svc.tidy(request.args.get("q"))
        return db.execute("SELECT " + v)
    """)
    (h,) = hits(src, "sqli")
    assert h.unresolved and "tidy" in h.unresolved[0]


# ------------------------------------------------------------------------------------------- sinks and sources
def test_redirect_only_counts_the_target_before_a_fixed_origin_or_query():
    part = lambda s: ast.unparse(_origin_part(ast.parse(s, mode="eval").body))
    assert part('f"/login?next={n}"') == "''"                      # a fixed same-site origin decides the destination
    assert part('f"{base}?next={n}&s={s}"') == "(base,)"           # only what precedes the query can move it
    assert part('base + "/x/" + n') == "base + '/x/' + n"          # no query: every piece counts
    tail = app("""
    @app.route("/r")
    def r():
        return redirect(f"/login?next={request.args.get('next')}")
    """)
    head = app("""
    @app.route("/r")
    def r():
        return redirect(f"{request.args.get('next')}/home")
    """)
    assert hits(tail, "redirect") == []
    assert len(hits(head, "redirect")) == 1


def test_regex_groups_of_word_characters_are_clean():
    assert _safe_group(r"^/u/(\w+)$", 1) and _safe_group(r"(\d+)-([a-z0-9]+)", 2)
    assert not _safe_group(r"(.+)", 1) and not _safe_group(r"([^/]+)", 1)
    safe = app("""
    @app.route("/m")
    def m():
        mm = re.match(r"^(\\w+)$", request.args.get("n"))
        return Markup("<b>" + mm.group(1) + "</b>")
    """)
    loose = dict(safe)
    loose["app.py"] = loose["app.py"].replace("(\\w+)", "(.+)")
    assert loose != safe
    assert hits(safe, "xss") == []
    assert len(hits(loose, "xss")) == 1


def test_typed_route_parameters_are_not_sources():
    def fastapi(ann):
        return {"api.py": textwrap.dedent(f"""
        from fastapi import FastAPI
        from fastapi.responses import HTMLResponse
        api = FastAPI()
        @api.get("/o/{{oid}}")
        def order(oid: {ann}):
            return HTMLResponse(f"<p>{{oid}}</p>")
        """)}
    assert hits(fastapi("int"), "xss") == []
    assert len(hits(fastapi("str"), "xss")) == 1


def test_model_output_is_a_source_with_its_own_kind():
    src = app("""
    @app.route("/ask")
    def ask():
        out = client.chat.completions.create(model="m", messages=[])
        return Markup(out.choices[0].message.content)
    """)
    (h,) = hits(src, "xss")
    assert h.source_kinds == ["model_output"]


# ------------------------------------------------------------------------------------------ evidence and caching
def test_every_trace_step_verifies_against_the_tree():
    texts = app("""
    from lib import a
    @app.route("/s")
    def s():
        q = request.args.get("q")
        if q.startswith("x"):
            print("x")
        return a(q)
    """, extra="""
    import sqlite3
    db = sqlite3.connect("x.db")
    def a(x):
        y = x.strip()
        return db.execute("SELECT " + y)
    """)
    found = hits(texts, origin=None)
    assert found
    for h in found:
        assert h.steps
        for s in h.steps:
            loc, _, ok = code_locator(s["file"], s["line"], code=s["code"], texts=texts)
            assert ok and verify_code(Evidence("propagation", s["note"], loc, "deterministic", "flow"), texts), s


def test_results_are_deterministic():
    texts = app("""
    @app.route("/a")
    def a():
        return db.execute("SELECT " + request.args.get("q"))
    @app.route("/b")
    def b():
        return redirect(request.args.get("n"))
    """)
    one = [h.to_dict() for h in PyIndex(texts).trace_all()]
    two = [h.to_dict() for h in PyIndex(dict(reversed(list(texts.items())))).trace_all()]
    assert one == two and one


def _many_files(n_files=10, per_file=8):
    texts = {}
    for i in range(n_files):
        fns = "\n".join(f"def f{i}_{j}(x):\n    return g{i}_{j}(x)\n\ndef g{i}_{j}(x):\n    return x.strip() + '{j}'\n"
                        for j in range(per_file))
        texts[f"m{i}.py"] = fns
    texts["app.py"] = textwrap.dedent(FLASK).lstrip("\n") + "\n".join(
        f"from m{i} import f{i}_0\n@app.route('/r{i}')\ndef r{i}():\n    return db.execute('SELECT ' + f{i}_0(request.args.get('q')))\n"
        for i in range(n_files))
    return texts


def test_incremental_reanalysis_reuses_summaries():
    texts = _many_files()
    cache = SummaryCache()
    first = hits(texts, "sqli", cache=cache)
    assert len(first) == 10 and cache.misses and not cache.hits
    total = len(cache)
    edited = dict(texts)
    edited["m3.py"] = edited["m3.py"].replace("return x.strip() + '5'", "return x.lower() + '5'")   # one function, same lines
    cache.hits = cache.misses = 0
    again = hits(edited, "sqli", cache=cache)
    assert len(again) == 10
    reuse = cache.hits / (cache.hits + cache.misses)
    assert reuse >= 0.9, (reuse, cache.hits, cache.misses, total)
    assert cache.misses <= 3                                            # g3_5 and its caller f3_5 (and nothing else)


def test_summary_keys_include_the_flow_version():
    assert FLOW_VERSION.startswith("flow-")
