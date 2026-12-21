"""Dataflow v2 for Python (SI-S2, C2): forward may-taint over a per-function CFG, with function summaries.

What changes from the v1 tracer (pyindex._Tracer), and why:

  * Flow-sensitive, with joins. Taint is computed per CFG node; at a merge a variable is tainted if it is tainted on
    any incoming path, and sanitised for a class only if every tainted path sanitised it. v1 walked statements in
    order and let the last assignment win, so `if x.startswith("//"): x = "/"` dropped the taint entirely.
  * Guard dominance. Conditions on CFG edges refine taint on the branch where they hold: an allow-list membership,
    a host check on urlsplit(x), a containment check on a resolved path, a validator call (is_safe_url). Because
    `if not ok(x): abort()` leaves only the passing edge into the following code, the check sanitises exactly the code
    it dominates. A check it cannot prove sanitising is kept as a path condition on the trace.
  * Function summaries instead of depth-2 re-tracing: parameter -> return (with the sanitisers on the way) and
    parameter -> sink, composed bottom-up through any depth. Summaries are cached by content hash, so re-analysing
    a tree after one edit recomputes only what changed and what depends on it.
  * Calls resolve through the C1 program model (methods, imports, closures), and a call that resolves to repository
    code is never itself a library sink: a project function named `execute` is followed, not reported.
  * Source trust: request data (parameters, body, query, headers, cookies) and model output (LLM API responses)
    are attacker-controlled. Configuration and environment are not sources. Database reads are not sources yet
    (second-order flows are a known gap, recorded in the design document).

The output is the v1 SinkHit, so code_findings.from_taint and every consumer of CodeIntel.hits keep working.
"""
from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from .. import model_ext
from .. import pyindex as P
from ..ir import Function, Program, is_test_path
from ..ir.program import program_of
from . import cfg as C

FLOW_VERSION = "flow-2"
ALL_CLASSES = frozenset(P.SINKS) | {"ssrf", "xss"}
Labels = Dict[str, FrozenSet[str]]
Steps = Tuple[Dict, ...]
MODEL_OUTPUT = re.compile(r"(?:^|\.)(?:chat\.completions\.create|completions\.create|messages\.create|responses\.create|"
                          r"generate_content|ChatCompletion\.create|chat\.complete|create_completion)$")
CHECKERS_ALL = {"isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "isidentifier"}
RESOLVING = re.compile(r"\.resolve\(|realpath\(|abspath\(")
LOOKUPS = {"get", "pop", "setdefault"}
# Route parameters the framework converts before the handler runs: their values cannot carry an injection.
SAFE_PARAM_TYPES = re.compile(r"^(?:int|float|bool|UUID|uuid\.UUID|date|datetime|Decimal|conint\(.*\)|PositiveInt|NonNegativeInt)$")
EMPTY: Tuple[Labels, Steps] = ({}, ())


@dataclass
class Taint:
    labels: Labels
    steps: Steps

    @property
    def open(self) -> int:
        return sum(1 for v in self.labels.values() if not v)


def _join_t(a: Optional[Taint], b: Optional[Taint]) -> Optional[Taint]:
    if a is None:
        return b
    if b is None:
        return a
    labels = dict(a.labels)
    for k, v in b.labels.items():
        labels[k] = labels[k] & v if k in labels else v
    pick = a if (a.open, -len(a.steps)) >= (b.open, -len(b.steps)) else b
    return Taint(labels, pick.steps)


Env = Dict[str, Taint]


def _join(envs: List[Env]) -> Env:
    out: Env = {}
    for env in envs:
        for k, v in env.items():
            out[k] = _join_t(out.get(k), v)
    return out


def _sig(env: Env):
    return {k: tuple(sorted((l, tuple(sorted(s))) for l, s in v.labels.items())) for k, v in env.items()}


@dataclass
class HitRec:
    vclass: str
    file: str
    line: int
    sink: str
    labels: Labels
    steps: Steps
    function: str
    call_pos: Tuple[int, int, int, int]
    arg_pos: Optional[Tuple[int, int, int, int]]
    via: Optional[str] = None


@dataclass
class Summary:
    key: str
    ret: Dict[str, Tuple[FrozenSet[str], Steps]] = field(default_factory=dict)     # param -> (sanitisers, steps)
    ret_src: Optional[Taint] = None                                                 # sources inside that are returned
    sinks: List[Tuple[str, HitRec]] = field(default_factory=list)                   # (param, hit with param labels)
    src_sinks: List[HitRec] = field(default_factory=list)                           # in-function sources to sinks
    container_params: Dict[str, Set[str]] = field(default_factory=dict)             # unused in v2.0; reserved


class SummaryCache(dict):
    """Content-addressed summaries; pass the same object to successive analyses to reuse them."""

    def __init__(self):
        super().__init__()
        self.hits = 0
        self.misses = 0


# ======================================================================================================== analysis
class Analysis:
    def __init__(self, program: Program, cache: Optional[SummaryCache] = None):
        self.pm = program
        self.idx = program.index
        self.cache = cache if cache is not None else SummaryCache()
        self.summaries: Dict[str, Optional[Summary]] = {}
        self._keys: Dict[str, str] = {}
        self._in_progress: Set[str] = set()
        self.noreturn = self._noreturn_names()

    def _noreturn_names(self) -> Set[str]:
        by_name: Dict[str, List[bool]] = {}
        for fn in self.pm.functions.values():
            if fn.is_module:
                continue
            g = C.build(fn.node)
            by_name.setdefault(fn.name, []).append(not any(True for _ in g.pred[g.exit]))
        return {n for n, flags in by_name.items() if all(flags)}

    def step(self, file: str, line: int, note: str) -> Dict:
        return self.idx._step(file, line, note)

    # -------------------------------------------------------------------------------------------- summaries
    def summary(self, key: str) -> Optional[Summary]:
        if key in self.summaries:
            return self.summaries[key]
        if key in self._in_progress:
            return None                                  # recursion: the caller treats this call as unresolved
        fn = self.pm.functions[key]
        self._in_progress.add(key)
        try:
            callees = sorted({c.callee for c in self.pm.out.get(key, []) if c.kind == "call" and c.callee and c.callee != key})
            for c in callees:
                self.summary(c)
            text = "\n".join(self.idx.texts.get(fn.file, "").splitlines()[fn.start - 1:fn.end_line])
            parts = [FLOW_VERSION, fn.file, str(fn.start), text] + [f"{c}={self._keys.get(c, 'cycle')}" for c in callees]                 + [f"ext:{e['language']}/{e['class']}/{e['function']}" for e in model_ext.active()]   # accepted sanitizers
            ck = hashlib.sha256("\x00".join(parts).encode()).hexdigest()
            self._keys[key] = ck
            if ck in self.cache:
                self.cache.hits += 1
                s = self.cache[ck]
            else:
                self.cache.misses += 1
                s = self._compute_summary(fn, ck)
                self.cache[ck] = s
            self.summaries[key] = s
            return s
        finally:
            self._in_progress.discard(key)

    def _compute_summary(self, fn: Function, ck: str) -> Summary:
        params = [p for p in fn.params if p not in ("self", "cls")]
        env = {p: Taint({f"param:{p}": frozenset()}, (self.step(fn.file, fn.line, f"Parameter '{p}' of {fn.qualname}()"),))
               for p in params}
        run = FunctionRun(self, fn, env, route=None)
        run.solve()
        s = Summary(ck)
        ret = run.returned
        if ret is not None:
            src_labels = {k: v for k, v in ret.labels.items() if not k.startswith("param:")}
            for k, v in ret.labels.items():
                if k.startswith("param:"):
                    s.ret[k[6:]] = (v, ret.steps)
            if src_labels:
                s.ret_src = Taint(src_labels, ret.steps)
        for h in run.hits:
            pl = [k for k in h.labels if k.startswith("param:")]
            for k in pl:
                s.sinks.append((k[6:], h))
            if any(not k.startswith("param:") for k in h.labels):
                s.src_sinks.append(HitRec(h.vclass, h.file, h.line, h.sink, {k: v for k, v in h.labels.items()
                                                                             if not k.startswith("param:")},
                                          h.steps, h.function, h.call_pos, h.arg_pos, h.via))
        return s


# ======================================================================================================== one function
class FunctionRun:
    """Taint over one function's CFG, from an initial environment."""

    def __init__(self, an: Analysis, fn: Function, env0: Env, route: Optional[P.Func]):
        self.an, self.fn, self.env0, self.route = an, fn, env0, route
        self.file = fn.file
        self.g = C.build(fn.node, an.noreturn)
        self.IN: Dict[int, Env] = {}
        self.hits: List[HitRec] = []
        self.returned: Optional[Taint] = None
        self.resolving_vars = self._resolving_vars()
        self.regex_vars = self._regex_vars()
        self.html_route = bool(route) and any(
            isinstance(d, ast.Call) and any(k.arg == "response_class" and "HTMLResponse" in ast.unparse(k.value) for k in d.keywords)
            for d in fn.node.decorator_list)

    def _resolving_vars(self) -> Set[str]:
        out = set()
        for n in ast.walk(self.fn.node):
            if isinstance(n, ast.Assign) and RESOLVING.search(ast.unparse(n.value)):
                out |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        return out

    def _regex_vars(self) -> Dict[str, str]:
        """Variables every assignment of which is re.search/match/fullmatch with a constant pattern: var -> pattern."""
        seen: Dict[str, Optional[str]] = {}
        for n in ast.walk(self.fn.node):
            tgt = val = None
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                tgt, val = n.targets[0].id, n.value
            elif isinstance(n, ast.NamedExpr):
                tgt, val = n.target.id, n.value
            if tgt is None:
                continue
            pat = None
            if isinstance(val, ast.Call) and P.dotted(val.func) in ("re.search", "re.match", "re.fullmatch") and val.args \
                    and isinstance(val.args[0], ast.Constant) and isinstance(val.args[0].value, str):
                pat = val.args[0].value
            seen[tgt] = pat if seen.get(tgt, pat) == pat else None
        return {k: v for k, v in seen.items() if v}

    # ------------------------------------------------------------------ fixpoint
    def solve(self):
        g = self.g
        OUT: Dict[int, Env] = {g.entry: dict(self.env0)}
        sig: Dict[int, object] = {}
        order = sorted(g.reachable())
        work = [n for n in order if n != g.entry]
        budget = 40 * max(1, len(order))
        while work and budget > 0:
            budget -= 1
            n = work.pop(0)
            envs = [self.refine(OUT[p], cond) for p, cond in g.pred[n] if p in OUT]
            if not envs:
                continue
            inn = _join(envs)
            self.IN[n] = inn
            out = self.transfer(g.nodes[n], inn)
            s = _sig(out)
            if sig.get(n) != s:
                sig[n] = s
                OUT[n] = out
                for b, _ in g.succ[n]:
                    if b not in work:
                        work.append(b)
            else:
                OUT[n] = out
        # reporting pass over the converged environments
        for n in order:
            node = g.nodes[n]
            if node.stmt is None or n not in self.IN:
                continue
            self.report(node, self.IN[n])

    # ------------------------------------------------------------------ edges: guard refinement
    def refine(self, env: Env, cond) -> Env:
        if cond is None or not env:
            return env
        test, pol = cond
        facts: Dict[str, Set[str]] = {}
        urlparts: Dict[str, Set[str]] = {}
        self._facts(test, pol, facts, urlparts)
        for var, parts in urlparts.items():
            if ("netloc" in parts or "hostname" in parts) and "scheme" in parts:
                facts.setdefault(var, set()).update({"redirect", "ssrf"})
        if not facts:
            names = {n.id for n in ast.walk(test) if isinstance(n, ast.Name) and n.id in env}
            if not names:
                return env
            out = dict(env)
            for v in sorted(names):
                t = env[v]
                out[v] = Taint(t.labels, t.steps + (self.an.step(self.file, test.lineno,
                               f"Checked by `{ast.unparse(test)[:60]}` ({'passes' if pol else 'fails'}); not proven to sanitise"),))
            return out
        out = dict(env)
        for var, classes in sorted(facts.items()):
            if var in out:
                t = out[var]
                cls = frozenset(classes)
                out[var] = Taint({k: v | cls for k, v in t.labels.items()},
                                 t.steps + (self.an.step(self.file, test.lineno,
                                            f"Validated by `{ast.unparse(test)[:60]}` for {', '.join(sorted(cls & ALL_CLASSES)) or 'all uses'}"),))
        return out

    def _facts(self, test, pol: bool, facts, urlparts):
        """What a test being `pol` proves about variables: {var: sanitised classes}."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._facts(test.operand, not pol, facts, urlparts)
        if isinstance(test, ast.BoolOp):
            if (isinstance(test.op, ast.And) and pol) or (isinstance(test.op, ast.Or) and not pol):
                for v in test.values:
                    self._facts(v, pol, facts, urlparts)
            return
        if isinstance(test, ast.NamedExpr):
            return self._facts(test.value, pol, facts, urlparts)
        if isinstance(test, ast.Call):
            name = P.dotted(test.func)
            short = name.split(".")[-1]
            if pol and P.GUARD_RX.search(name):
                cls = {c for c, rx in P.GUARD_CLASSES.items() if rx.search(name)} or {"redirect", "path"}
                if "redirect" in cls:
                    cls.add("ssrf")
                for a in test.args:
                    if isinstance(a, ast.Name):
                        facts.setdefault(a.id, set()).update(cls)
            if pol and short in CHECKERS_ALL and isinstance(test.func, ast.Attribute) and isinstance(test.func.value, ast.Name):
                facts.setdefault(test.func.value.id, set()).update(ALL_CLASSES)
            if pol and short == "is_relative_to" and isinstance(test.func, ast.Attribute):
                v = _base_name(test.func.value)
                if v and v in self.resolving_vars:
                    facts.setdefault(v, set()).add("path")
            if pol and short == "startswith" and isinstance(test.func, ast.Attribute):
                v = _base_name(test.func.value)
                if v and v in self.resolving_vars and test.args and not isinstance(test.args[0], ast.Constant):
                    facts.setdefault(v, set()).add("path")    # resolved path starts with a base directory
            return
        if isinstance(test, ast.Attribute):              # truthiness of urlsplit(x).netloc etc.
            part = _url_part_of(test)
            if not pol and part and part[1] in ("netloc", "hostname", "scheme"):
                urlparts.setdefault(part[0], set()).add(part[1])
            return
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            member = (isinstance(op, ast.In) and pol) or (isinstance(op, ast.NotIn) and not pol)
            equal = (isinstance(op, ast.Eq) and pol) or (isinstance(op, ast.NotEq) and not pol)
            if member and not (isinstance(right, ast.Constant) and isinstance(right.value, str)):
                if isinstance(left, ast.Name):
                    facts.setdefault(left.id, set()).update(ALL_CLASSES)       # exact value from an allow-list
                host = _url_part_of(left)
                if host and host[1] in ("hostname", "netloc"):
                    facts.setdefault(host[0], set()).update({"redirect", "ssrf"})
                if isinstance(right, ast.Attribute) and right.attr == "parents":
                    v = _base_name(right.value)
                    if v and v in self.resolving_vars:
                        facts.setdefault(v, set()).add("path")
            if equal:
                for a, b in ((left, right), (right, left)):
                    if isinstance(a, ast.Name) and isinstance(b, ast.Constant):
                        facts.setdefault(a.id, set()).update(ALL_CLASSES)

    # ------------------------------------------------------------------ statements
    def transfer(self, node: C.Node, env: Env) -> Env:
        st = node.stmt
        if st is None:
            return env
        env = dict(env)
        k = node.kind
        if k in ("if", "while"):
            self._walrus(st.test, env)
            return env
        if k == "for":
            self._assign(st.target, self.t(st.iter, env), env, st.lineno)
            return env
        if k == "with":
            for it in st.items:
                if it.optional_vars is not None:
                    self._assign(it.optional_vars, self.t(it.context_expr, env), env, st.lineno)
            return env
        if k == "handler":
            if st.name:
                env.pop(st.name, None)
            return env
        if k in ("match", "case"):
            return env
        if isinstance(st, ast.Assign):
            tv = self.t(st.value, env)
            for tgt in st.targets:
                self._assign(tgt, tv, env, st.lineno)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self._assign(st.target, self.t(st.value, env), env, st.lineno)
        elif isinstance(st, ast.AugAssign):
            base = _base_name(st.target)
            if base:
                b = self.t(st.value, env)
                if b.labels:
                    a = env.get(base)
                    labels = dict(a.labels) if a else {}
                    labels.update(b.labels)
                    env[base] = Taint(labels, b.steps + (self.an.step(self.file, st.lineno, f"Appended to '{base}'"),))
        elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
            c = st.value
            if isinstance(c.func, ast.Attribute) and c.func.attr in ("append", "extend", "add", "update", "insert", "appendleft",
                                                                     "setdefault", "write"):
                base = _base_name(c.func.value)
                tv = self._union(list(c.args) + [k.value for k in c.keywords], env)
                if base and tv.labels:
                    prev = env.get(base)
                    env[base] = _join_t(prev, Taint(tv.labels, tv.steps + (self.an.step(self.file, st.lineno, f"Stored in '{base}'"),)))
            self._walrus(c, env)
        elif isinstance(st, ast.Delete):
            for t in st.targets:
                if isinstance(t, ast.Name):
                    env.pop(t.id, None)
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env.pop(st.name, None)
        elif isinstance(st, (ast.Global, ast.Nonlocal, ast.Import, ast.ImportFrom)):
            for name in getattr(st, "names", []):
                env.pop(name if isinstance(name, str) else (name.asname or name.name.split(".")[0]), None)
        return env

    def _walrus(self, expr, env: Env):
        for n in ast.walk(expr):
            if isinstance(n, ast.NamedExpr):
                self._assign(n.target, self.t(n.value, env), env, n.lineno)

    def _assign(self, tgt, taint: Taint, env: Env, line: int):
        if isinstance(tgt, ast.Name):
            if taint.labels:
                env[tgt.id] = Taint(taint.labels, taint.steps + (self.an.step(self.file, line, f"Assigned to '{tgt.id}'"),))
            else:
                env.pop(tgt.id, None)
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for t in tgt.elts:
                self._assign(t.value if isinstance(t, ast.Starred) else t, taint, env, line)
        elif isinstance(tgt, (ast.Subscript, ast.Attribute)) and taint.labels:
            base = _base_name(tgt)
            if base and base not in ("self", "cls"):
                env[base] = _join_t(env.get(base), Taint(taint.labels, taint.steps + (
                    self.an.step(self.file, line, f"Stored in '{ast.unparse(tgt)[:40]}'"),)))

    # ------------------------------------------------------------------ expressions
    def t(self, e, env: Env) -> Taint:
        if e is None or isinstance(e, (ast.Constant, ast.Lambda, ast.Compare)):
            return Taint({}, ())
        if isinstance(e, ast.Name):
            return env.get(e.id) or Taint({}, ())
        if isinstance(e, ast.JoinedStr):
            return self._union([v.value for v in e.values if isinstance(v, ast.FormattedValue)], env)
        if isinstance(e, ast.FormattedValue):
            return self.t(e.value, env)
        if isinstance(e, ast.BinOp):
            return self._union([e.left, e.right], env)
        if isinstance(e, ast.BoolOp):
            return self._union(e.values, env)
        if isinstance(e, ast.IfExp):
            body_env = self.refine(env, (e.test, True))
            else_env = self.refine(env, (e.test, False))
            a, b = self.t(e.body, body_env), self.t(e.orelse, else_env)
            out = _join_t(a if a.labels else None, b if b.labels else None)
            return out or Taint({}, ())
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return self._union([x.value if isinstance(x, ast.Starred) else x for x in e.elts], env)
        if isinstance(e, ast.Dict):
            return self._union([v for v in e.values if v is not None], env)
        if isinstance(e, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for gen in e.generators:
                self._assign(gen.target, self.t(gen.iter, inner), inner, e.lineno)
            elts = [e.key, e.value] if isinstance(e, ast.DictComp) else [e.elt]
            return self._union(elts, inner)
        if isinstance(e, ast.Starred):
            return self.t(e.value, env)
        if isinstance(e, ast.NamedExpr):
            return self.t(e.value, env)
        if isinstance(e, (ast.Subscript, ast.Attribute)):
            src = self._request_source(e)
            if src:
                return src
            return self.t(e.value, env)
        if isinstance(e, ast.Call):
            return self._call(e, env)
        if isinstance(e, ast.Await):
            return self.t(e.value, env)
        return Taint({}, ())

    def _union(self, exprs, env: Env) -> Taint:
        labels: Labels = {}
        steps: Steps = ()
        best = (-1, -1)
        for x in exprs:
            tt = self.t(x, env)
            for k, v in tt.labels.items():
                labels[k] = labels[k] & v if k in labels else v
            if tt.labels:
                score = (tt.open, len(tt.steps))
                if score > best:
                    best, steps = score, tt.steps
        return Taint(labels, steps)

    def _request_source(self, e) -> Optional[Taint]:
        node, key = e, None
        if isinstance(e, ast.Subscript) and isinstance(e.slice, ast.Constant):
            key, node = str(e.slice.value), e.value
        parts = P.dotted(node).split(".")
        if len(parts) >= 2 and parts[0] in ("request", "req", "self.request") and parts[1] in P.REQ_SOURCES:
            label = key or parts[1]
            return Taint({label: frozenset()}, (self.an.step(self.file, e.lineno, f"Untrusted input request.{parts[1]}[{label!r}]"),))
        return None

    def _call(self, c: ast.Call, env: Env) -> Taint:
        name = P.dotted(c.func)
        short = name.split(".")[-1]
        if isinstance(c.func, ast.Attribute) and c.func.attr in ("get", "getlist", "get_json"):
            chain = P.dotted(c.func.value).split(".")
            if (len(chain) >= 2 and chain[0] in ("request", "req") and chain[1] in P.REQ_SOURCES) or \
                    (c.func.attr == "get_json" and chain[0] in ("request", "req")):
                key = c.args[0].value if c.args and isinstance(c.args[0], ast.Constant) else (chain[1] if len(chain) > 1 else "json")
                return Taint({str(key): frozenset()}, (self.an.step(self.file, c.lineno, f"Untrusted input {name}({key!r})"),))
        if MODEL_OUTPUT.search(name):
            return Taint({"model_output": frozenset()}, (self.an.step(self.file, c.lineno, f"Model output from {name}() (attacker-influenced)"),))
        if short in P.SANITIZERS_ALL:
            return Taint({}, ())
        for vcls, names in model_ext.sanitizer_items(P.SANITIZERS, "python"):
            if name in names or short in names:
                tt = self._union(c.args, env)
                return Taint({k: v | {vcls} for k, v in tt.labels.items()},
                             tt.steps + ((self.an.step(self.file, c.lineno, f"Sanitised for {vcls} by {name}()"),) if tt.labels else ()))
        callee = self.callee(c)
        if callee:
            s = self.an.summary(callee)
            if s is not None:
                return self._apply_return(c, callee, s, env)
        if short in P.CLEAN_RESULT_CALLS:
            return Taint({}, ())
        if isinstance(c.func, ast.Attribute) and short == "group" and isinstance(c.func.value, ast.Name) \
                and c.func.value.id in self.regex_vars and len(c.args) == 1 and isinstance(c.args[0], ast.Constant) \
                and isinstance(c.args[0].value, int) and _safe_group(self.regex_vars[c.func.value.id], c.args[0].value):
            return Taint({}, ())        # a capture group that can only hold word characters and digits
        if isinstance(c.func, ast.Attribute) and short in LOOKUPS:
            # d.get(key, default): the result is a value stored in the container (or the default), not the key
            return self._union([c.func.value] + list(c.args[1:]), env)
        args = list(c.args) + [k.value for k in c.keywords]
        if isinstance(c.func, ast.Attribute):
            args.append(c.func.value)
        tt = self._union(args, env)
        if tt.labels:
            note = f"Flows through {name}()"
            if callee or (short in self.an.pm.defined_names and not callee):
                note = f"Flows through {name}() (unresolved: assumed to pass data through)"
            return Taint(tt.labels, tt.steps + (self.an.step(self.file, c.lineno, note),))
        return tt

    def callee(self, c: ast.Call) -> Optional[str]:
        s = self.an.pm.resolve(c.func, self.fn)
        if s and s[0] == "func":
            return s[1]
        return None           # constructors and unresolved calls: data is assumed to flow through (see _call)

    def _arg_map(self, c: ast.Call, callee: Function) -> Dict[str, ast.AST]:
        params = [p for p in callee.params if p not in ("self", "cls")]
        out = {p: a for p, a in zip(params, c.args) if not isinstance(a, ast.Starred)}
        for k in c.keywords:
            if k.arg in params:
                out[k.arg] = k.value
        return out

    def _apply_return(self, c, key: str, s: Summary, env: Env) -> Taint:
        callee = self.an.pm.functions[key]
        out: Optional[Taint] = None
        for p, a in self._arg_map(c, callee).items():
            if p not in s.ret:
                continue
            tt = self.t(a, env)
            if not tt.labels:
                continue
            san, inner = s.ret[p]
            out = _join_t(out, Taint({k: v | san for k, v in tt.labels.items()},
                                     tt.steps + (self.an.step(self.file, c.lineno, f"Passed to {callee.qualname}() as '{p}'"),)
                                     + inner[1:] + (self.an.step(self.file, c.lineno, f"Returned from {callee.qualname}()"),)))
        if s.ret_src is not None:
            out = _join_t(out, Taint(dict(s.ret_src.labels), s.ret_src.steps + (
                self.an.step(self.file, c.lineno, f"Returned from {callee.qualname}()"),)))
        return out or Taint({}, ())

    # ------------------------------------------------------------------ sinks
    def _exprs(self, node: C.Node):
        st, k = node.stmt, node.kind
        if k in ("if", "while"):
            return [st.test]
        if k == "for":
            return [st.iter]
        if k == "with":
            return [i.context_expr for i in st.items]
        if k == "match":
            return [st.subject]
        if k in ("handler", "case") or isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return []
        return [st]

    def report(self, node: C.Node, env: Env):
        for e in self._exprs(node):
            for c in _calls(e):
                self._check_sink(c, env)
                callee = self.callee(c)
                if callee:
                    s = self.an.summary(callee)
                    if s is not None:
                        self._apply_sinks(c, callee, s, env)
        st = node.stmt
        if isinstance(st, ast.Return) and st.value is not None:
            tv = self.t(st.value, env)
            self.returned = _join_t(self.returned, tv if tv.labels else None)
            html = (self.route is not None and self.route.route and self.route.route.framework in ("flask", "django")) or self.html_route
            if html and tv.labels and isinstance(st.value, (ast.JoinedStr, ast.BinOp)):
                open_ = {k: v for k, v in tv.labels.items() if "xss" not in v}
                if open_:
                    self._hit("xss", st.value, "return <html string>", open_, tv.steps, st.value, st.value)

    def _check_sink(self, c: ast.Call, env: Env):
        if self.callee(c):
            return            # repository code with a sink-like name: followed through its summary instead
        spec = sink_spec(c, self.an.idx.imports.get(self.file, {}))
        if not spec:
            return
        vcls, name, arg = spec
        tv = self.t(_origin_part(arg) if vcls in ("redirect", "ssrf") else arg, env)
        open_ = {k: v for k, v in tv.labels.items() if vcls not in v}
        if open_:
            self._hit(vcls, c, name, open_, tv.steps, c, arg)

    def _apply_sinks(self, c: ast.Call, key: str, s: Summary, env: Env):
        callee = self.an.pm.functions[key]
        amap = self._arg_map(c, callee)
        for p, h in s.sinks:
            if p not in amap:
                continue
            tt = self.t(amap[p], env)
            if not tt.labels:
                continue
            san = h.labels.get(f"param:{p}", frozenset())
            open_ = {k: v | san for k, v in tt.labels.items() if h.vclass not in (v | san)}
            if not open_:
                continue
            steps = tt.steps + (self.an.step(self.file, c.lineno, f"Passed to {callee.qualname}() as '{p}'"),
                                self.an.step(callee.file, callee.line, f"Enters {callee.qualname}({p})")) + h.steps[1:]
            self.hits.append(HitRec(h.vclass, h.file, h.line, h.sink, open_, steps, h.function, h.call_pos, h.arg_pos,
                                    f"{self.file}:{c.lineno}"))
        for h in s.src_sinks:
            self.hits.append(HitRec(h.vclass, h.file, h.line, h.sink, dict(h.labels),
                                    (self.an.step(self.file, c.lineno, f"Calls {callee.qualname}()"),) + h.steps, h.function,
                                    h.call_pos, h.arg_pos, f"{self.file}:{c.lineno}"))

    def _hit(self, vcls, node, sink, labels, steps, call, arg):
        line = node.lineno
        self.hits.append(HitRec(vcls, self.file, line, sink, dict(labels),
                                tuple(steps) + (self.an.step(self.file, line, f"Reaches {vcls} sink {sink}()"),), self.fn.qualname,
                                (call.lineno, call.col_offset, call.end_lineno, call.end_col_offset),
                                (arg.lineno, arg.col_offset, arg.end_lineno, arg.end_col_offset) if arg is not None else None))


# ======================================================================================================== helpers
def _base_name(e) -> Optional[str]:
    while isinstance(e, (ast.Attribute, ast.Subscript)):
        e = e.value
    if isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id in ("str", "Path"):
        return _base_name(e.args[0]) if e.args else None
    return e.id if isinstance(e, ast.Name) else None


ORIGIN_PREFIX = re.compile(r"^(?:/(?!/)|[a-zA-Z][\w+.-]*://[^/?#{}]+[/?#])")


def _origin_part(arg: ast.AST) -> ast.AST:
    """For a redirect or outbound-request URL built from pieces, the pieces that decide where it goes: those before a
    fixed origin ("/path", "https://host/") or before the first literal '?' or '#'. What comes after cannot change the
    destination (`f"{allowed_uri}?code={c}&state={state}"` is decided by allowed_uri alone)."""
    parts: List[ast.AST] = []

    def flat(e):
        if isinstance(e, ast.JoinedStr):
            for v in e.values:
                parts.append(v.value if isinstance(v, ast.FormattedValue) else v)
        elif isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            flat(e.left)
            flat(e.right)
        else:
            parts.append(e)
    flat(arg)
    if len(parts) < 2:
        return arg
    for i, p in enumerate(parts):
        if isinstance(p, ast.Constant) and isinstance(p.value, str):
            if i == 0 and ORIGIN_PREFIX.match(p.value):
                return ast.Constant(value="")
            if "?" in p.value or "#" in p.value:
                return ast.Tuple(elts=parts[:i], ctx=ast.Load())
    return arg


def _safe_group(pattern: str, group: int) -> bool:
    """Is capture group `group` of `pattern` limited to word characters, digits and '-' (no markup, quotes, slashes,
    dots or spaces can be captured)?"""
    try:
        try:
            from re import _parser as sre                                      # Python 3.11+
        except ImportError:                                                     # pragma: no cover
            import sre_parse as sre                                             # type: ignore
        tree = sre.parse(pattern)
    except Exception:
        return False
    safe_cats = {"CATEGORY_DIGIT", "CATEGORY_WORD"}

    def ok(items) -> bool:
        for op, av in items:
            name = str(op)
            if name == "LITERAL":
                if not (chr(av).isalnum() or chr(av) in "_-"):
                    return False
            elif name == "IN":
                for iop, iav in av:
                    n = str(iop)
                    if n == "CATEGORY" and str(iav) not in safe_cats:
                        return False
                    if n == "LITERAL" and not (chr(iav).isalnum() or chr(iav) in "_-"):
                        return False
                    if n == "RANGE" and not all(chr(x).isalnum() for x in iav):
                        return False
                    if n == "NEGATE":
                        return False
            elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                if not ok(av[2]):
                    return False
            elif name == "SUBPATTERN":
                if not ok(av[-1]):
                    return False
            elif name == "BRANCH":
                if not all(ok(b) for b in av[1]):
                    return False
            else:
                return False
        return True

    def find(items):
        for op, av in items:
            n = str(op)
            subs = []
            if n == "SUBPATTERN":
                if av[0] == group:
                    return av[-1]
                subs = [av[-1]]
            elif n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                subs = [av[2]]
            elif n == "BRANCH":
                subs = list(av[1])
            elif n in ("ASSERT", "ASSERT_NOT"):
                subs = [av[1]]
            for s in subs:
                r = find(s)
                if r is not None:
                    return r
        return None
    g = find(list(tree))
    return g is not None and ok(list(g))


def _url_part_of(e) -> Optional[Tuple[str, str]]:
    """urlsplit(x).hostname -> ("x", "hostname"); also urlsplit(m.group(1)) -> ("m", ...): the checked value is read
    from that variable, and the sink reads it the same way."""
    if isinstance(e, ast.Attribute) and isinstance(e.value, ast.Call) and \
            P.dotted(e.value.func).split(".")[-1] in ("urlsplit", "urlparse") and e.value.args:
        a = e.value.args[0]
        if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute):
            a = a.func.value
        base = _base_name(a)
        if base:
            return base, e.attr
    return None


def _calls(expr):
    stack = [expr]
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(n, ast.Call):
            yield n
        stack.extend(ast.iter_child_nodes(n))


def sink_spec(c: ast.Call, imports: Dict[str, str]):
    """(vclass, sink name, argument) when a call is a library sink with a non-constant argument (v1 rules)."""
    name = P.dotted(c.func)
    short = name.split(".")[-1]
    vcls = P.SINK_LOOKUP.get(name) or P.SINK_LOOKUP.get(short)
    if not vcls:
        return None
    mods = str(imports.values())
    if vcls == "sqli" and short == "text" and "sqlalchemy" not in mods:
        return None
    if vcls == "ssti" and short == "Template" and "jinja2" not in mods and name != "jinja2.Template":
        return None
    if vcls == "path" and short in ("read_text", "read_bytes", "write_text", "write_bytes"):
        arg = c.func.value if isinstance(c.func, ast.Attribute) else None
    else:
        arg = c.args[0] if c.args else next((k.value for k in c.keywords if k.arg in
                                             ("content", "url", "sql", "statement", "source", "args", "file", "path")), None)
    if arg is None or isinstance(arg, ast.Constant):
        return None
    if vcls == "cmdi" and short not in ("system", "popen", "getoutput", "getstatusoutput"):
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords)
        if not shell and isinstance(arg, (ast.List, ast.Tuple)):
            return None
    if vcls == "deser" and short == "load" and name.startswith("yaml"):
        if any(k.arg == "Loader" and "Safe" in P.dotted(k.value) for k in c.keywords):
            return None
    return vcls, name, arg


# ======================================================================================================== entry point
def trace_all(idx: "P.PyIndex", cache: Optional[SummaryCache] = None, program: Optional[Program] = None) -> List["P.SinkHit"]:
    pm = program or program_of(idx)
    an = Analysis(pm, cache)
    hits: List[P.SinkHit] = []
    routes = [f for f in idx.funcs if f.route]
    for f in routes:
        key = f"{f.file}::{f.qualname}"
        if key not in pm.functions:
            continue
        typed = {a.arg: ast.unparse(a.annotation) for a in f.node.args.posonlyargs + f.node.args.args + f.node.args.kwonlyargs
                 if a.annotation is not None}
        env = {p: Taint({label: frozenset()}, (an.step(f.file, f.line, f"Request parameter '{label}' enters handler {f.qualname}()"),))
               for p, label in f.source_params.items() if not SAFE_PARAM_TYPES.match(typed.get(p, ""))}
        run = FunctionRun(an, pm.functions[key], env, f)
        run.solve()
        hits += [_to_sinkhit(h, "request", f) for h in run.hits]
    for f in idx.funcs:          # static potential, as in v1: helpers that build sinks from their own parameters
        if f.route or f.name.startswith("test"):
            continue
        key = f"{f.file}::{f.qualname}"
        if key not in pm.functions or is_test_path(f.file):
            continue
        s = an.summary(key)
        if s is None:
            continue
        for _p, h in s.sinks:
            if h.file == f.file and h.function == f.qualname:
                hits.append(_to_sinkhit(h, "function_param", None))
    return _dedupe(hits)


def _to_sinkhit(h: HitRec, origin: str, rf: Optional["P.Func"]) -> "P.SinkHit":
    steps = [dict(s) for s in h.steps]
    return P.SinkHit(
        vclass=h.vclass, file=h.file, line=h.line, sink=h.sink, code=steps[-1]["code"] if steps else "",
        labels=sorted(h.labels), origin=origin, function=h.function,
        route=(rf.route.__dict__ | {"handler": rf.qualname, "file": rf.file, "line": rf.line}) if rf and rf.route else None,
        steps=steps, call_pos=h.call_pos, arg_pos=h.arg_pos, via_call=h.via,
        path_conditions=[s["note"] for s in steps if s["note"].startswith("Checked by")],
        unresolved=[s["note"] for s in steps if "(unresolved" in s["note"]],
        source_kinds=sorted({"model_output" if k == "model_output" else "parameter" if k.startswith("param:") else "request"
                             for k in h.labels}))


def _dedupe(hits: List["P.SinkHit"]) -> List["P.SinkHit"]:
    out, seen = [], set()
    for h in hits:
        entry = (h.route or {}).get("path") or h.function if h.origin == "request" else None
        k = (h.vclass, h.file, h.line, h.origin == "request", entry)
        if k in seen:
            continue
        seen.add(k)
        out.append(h)
    req_locs = {(h.vclass, h.file, h.line) for h in out if h.origin == "request"}
    return [h for h in out if h.origin == "request" or (h.vclass, h.file, h.line) not in req_locs]
