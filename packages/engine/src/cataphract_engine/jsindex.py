"""JavaScript/TypeScript taint tracer (SI-S6, design section 3.2 C1/C2 for JS): Express, Koa and Next.js API routes.

What it does, per file, on the tree-sitter syntax tree (optional: without tree-sitter there is no JS taint, and the rule
engine still runs):
  routes     `app.get('/p', mw..., handler)` and the same on routers (`router.post`, Koa `router.get`), with the handler
             inline or named in the same file, and Next.js `pages/api/**` default exports. Middleware whose name matches
             the model's auth pattern, passed to the route or applied earlier with `app.use(...)` (optionally under a path
             prefix), makes the route `authenticated`.
  taint      inside each handler, in source order: request properties (`req.query.x`, `const {id} = req.body`,
             `ctx.request.body`) flow through declarations, assignments, template strings, concatenation, string methods
             and calls; a sanitizer for every class (`parseInt`, `Number`) cleans it, a class sanitizer (`escapeHtml`)
             cleans it for that class. One level into functions of the same file that receive tainted arguments.
  sinks      by class from models/javascript.json; for every class only the first argument is the dangerous one, so a
             parameterised `db.query(sql, [id])` is not a finding.
Hits are pyindex.SinkHit, so code_findings.from_taint, fingerprints, evidence and assessments are shared with Python.
Deterministic: files and nodes are visited in order.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .pyindex import SinkHit, route_regex

MODEL = json.loads((Path(__file__).parent / "models" / "javascript.json").read_text(encoding="utf-8"))
JS_EXT = {".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx"}
METHODS = set(MODEL["route_methods"])
AUTH = re.compile(MODEL["auth_middleware"])
ADMIN = re.compile(MODEL["admin_middleware"])
from . import model_ext  # noqa: E402  (accepted sanitizers, applied after the shipped model)

SAN_ALL = set(MODEL["sanitizers_all"])
SAN = {c: set(v) for c, v in MODEL["sanitizers"].items()}
SINKS = MODEL["sinks"]
ASSIGN_SINKS = MODEL["assign_sinks"]
CTOR_SINKS = MODEL["constructor_sinks"]
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)/|\.(test|spec)\.[jt]sx?$")
_parsers: Dict[str, object] = {}

Taint = Tuple[frozenset, frozenset]      # (labels, classes it is sanitised for); None = clean


def load_parser(lang: str):
    """A tree-sitter parser from tree-sitter-language-pack: get_parser in 0.x/1.x; 2.x dropped it, so build one from
    get_language there. None when the pack or the grammar is unavailable."""
    try:
        import tree_sitter_language_pack as tslp
        if hasattr(tslp, "get_parser"):
            return tslp.get_parser(lang)
        from tree_sitter import Parser
        return Parser(tslp.get_language(lang))
    except Exception:
        return None


def _parser(lang: str):
    if lang not in _parsers:
        _parsers[lang] = load_parser(lang)
    return _parsers[lang]


def available() -> bool:
    return _parser("javascript") is not None


def _t(n, src: bytes) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


def _line(n) -> int:
    return n.start_point[0] + 1


def _str(n, src: bytes) -> Optional[str]:
    if n is None:
        return None
    if n.type == "string":
        return _t(n, src)[1:-1]
    if n.type == "template_string" and not any(c.type == "template_substitution" for c in n.named_children):
        return _t(n, src)[1:-1]
    return None


def _sink_match(callee: str, names: List[str]) -> bool:
    for s in names:
        if s.startswith("."):
            if callee.endswith(s) and len(callee) > len(s):
                return True
        elif callee == s or callee.endswith("." + s) and s.count(".") >= 1:
            return True
    return False


class Handler:
    def __init__(self, fn, file: str, path: str, methods: List[str], middleware: List[str], reg_line: int, name: str,
                 framework: str):
        self.fn, self.file, self.path, self.methods, self.reg_line, self.name = fn, file, path, methods, reg_line, name
        self.middleware, self.framework = middleware, framework
        guards = [m for m in middleware if AUTH.search(m)]
        self.access = "authenticated" if guards else "public"
        self.guards = [{"kind": "admin" if ADMIN.search(m) else "authentication", "evidence": m} for m in guards]

    def route(self) -> Dict:
        return {"path": self.path, "methods": [m.upper() for m in self.methods], "handler": self.name, "framework": self.framework,
                "regex": route_regex(self.path), "file": self.file, "line": self.reg_line,
                "entry": {"access": self.access, "guards": self.guards, "file": self.file, "line": self.reg_line}}


class FileIndex:
    def __init__(self, file: str, text: str):
        self.file, self.src = file, text.encode("utf-8")
        p = _parser(JS_EXT[Path(file).suffix.lower()])
        self.root = p.parse(self.src).root_node if p else None
        self.functions: Dict[str, object] = {}
        self.handlers: List[Handler] = []
        if self.root is not None:
            self._collect_functions(self.root)
            self._collect_routes()

    # ------------------------------------------------------------------ declarations
    def _collect_functions(self, n):
        stack = [n]
        while stack:
            x = stack.pop()
            if x.type in ("function_declaration", "generator_function_declaration") and x.child_by_field_name("name"):
                self.functions.setdefault(_t(x.child_by_field_name("name"), self.src), x)
            elif x.type == "variable_declarator":
                v, nm = x.child_by_field_name("value"), x.child_by_field_name("name")
                if v is not None and nm is not None and nm.type == "identifier" and v.type in ("arrow_function", "function_expression", "function"):
                    self.functions.setdefault(_t(nm, self.src), v)
            stack.extend(reversed(x.named_children))

    def _fn_of(self, arg):
        if arg is None:
            return None, ""
        if arg.type in ("arrow_function", "function_expression", "function"):
            return arg, ""
        if arg.type == "identifier":
            name = _t(arg, self.src)
            return self.functions.get(name), name
        if arg.type == "call_expression":       # asyncHandler(async (req, res) => ...)
            args = arg.child_by_field_name("arguments")
            inner = args.named_children[-1] if args is not None and args.named_children else None
            return self._fn_of(inner)
        return None, ""

    def _collect_routes(self):
        uses: List[Tuple[str, str, List[str], int]] = []          # (receiver, prefix, middleware names, line)
        calls = []
        stack = [self.root]
        while stack:
            x = stack.pop()
            if x.type == "call_expression":
                calls.append(x)
            stack.extend(reversed(x.named_children))
        calls.sort(key=lambda c: c.start_byte)
        for c in calls:
            fn = c.child_by_field_name("function")
            args = c.child_by_field_name("arguments")
            if fn is None or fn.type != "member_expression" or args is None:
                continue
            method = _t(fn.child_by_field_name("property"), self.src) if fn.child_by_field_name("property") else ""
            recv = _t(fn.child_by_field_name("object"), self.src)
            if method not in METHODS:
                continue
            a = list(args.named_children)
            path = _str(a[0], self.src) if a else None
            if method == "use":
                mws = [_t(m, self.src) for m in (a[1:] if path is not None else a) if m.type in ("identifier", "member_expression", "call_expression")]
                uses.append((recv, path or "", mws, _line(c)))
                continue
            if path is None or len(a) < 2:
                continue
            handler, name = self._fn_of(a[-1])
            if handler is None:
                continue
            mws = [_t(m, self.src) for m in a[1:-1]]
            for r, prefix, names, ln in uses:
                if r == recv and ln < _line(c) and (not prefix or path.startswith(prefix)):
                    mws = names + mws
            framework = "koa" if self._first_param(handler) == "ctx" else "express"
            self.handlers.append(Handler(handler, self.file, path, [method], mws, _line(c), name or f"{method.upper()} {path}", framework))
        if re.search(r"(^|/)pages/api/", self.file):              # Next.js API route: the default export
            for x in self.root.named_children:
                if x.type == "export_statement" and _t(x, self.src).startswith("export default"):
                    decl = x.child_by_field_name("declaration") or (x.named_children[0] if x.named_children else None)
                    handler, name = self._fn_of(decl if decl is None or decl.type != "function_declaration" else decl)
                    if decl is not None and decl.type == "function_declaration":
                        handler = decl
                    if handler is not None:
                        route = "/" + re.sub(r"\.[jt]sx?$", "", self.file.split("pages/", 1)[1])
                        route = re.sub(r"/index$", "", re.sub(r"\[(\w+)\]", r"<\1>", route)) or "/api"
                        self.handlers.append(Handler(handler, self.file, route, ["all"], [], _line(x), name or "default", "next"))

    def _params(self, fn) -> List[str]:
        ps = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if ps is None:
            return []
        if ps.type == "identifier":
            return [_t(ps, self.src)]
        out = []
        for p in ps.named_children:
            q = p.child_by_field_name("pattern") or p
            out.append(_t(q, self.src) if q.type == "identifier" else "")
        return out

    def _first_param(self, fn) -> str:
        ps = self._params(fn)
        return ps[0] if ps else ""


class Tracer:
    """Taint inside one function, in source order."""

    def __init__(self, fx: FileIndex, fn, handler: Handler, tainted: Optional[Dict[str, Taint]] = None, via: Optional[str] = None,
                 depth: int = 0):
        self.fx, self.src, self.fn, self.h, self.via, self.depth = fx, fx.src, fn, handler, via, depth
        ps = fx._params(handler.fn)
        self.req = ps[0] if ps else "req"
        self.res = ps[1] if len(ps) > 1 else "res"
        self.koa = handler.framework == "koa"
        self.tainted: Dict[str, Taint] = dict(tainted or {})
        self.steps: Dict[str, List[Dict]] = {}
        self.hits: List[SinkHit] = []

    # ------------------------------------------------------------------ sources
    def _source(self, n) -> Optional[str]:
        """The request property a member expression reads, e.g. 'query.id', or None."""
        text = re.sub(r"\s+", "", _t(n, self.src))
        text = re.sub(r"\[['\"`](\w+)['\"`]\]", r".\1", text).replace("?.", ".")
        base = self.req + "."
        if not text.startswith(base):
            return None
        rest = text[len(base):]
        props = MODEL["koa_request_properties"] if self.koa else MODEL["request_properties"]
        for p in sorted(props, key=len, reverse=True):
            if rest == p or rest.startswith(p + "."):
                return rest
        return None

    def _label(self, src: str) -> str:
        parts = src.split(".")
        return parts[-1] if len(parts) > 1 and parts[-1] not in ("body", "query", "params") else src

    # ------------------------------------------------------------------ expressions
    def taint(self, n) -> Optional[Taint]:
        if n is None:
            return None
        t = n.type
        if t in ("member_expression", "subscript_expression"):
            s = self._source(n)
            if s:
                return (frozenset([self._label(s)]), frozenset())
            return self.taint(n.child_by_field_name("object"))
        if t == "identifier":
            return self.tainted.get(_t(n, self.src))
        if t in ("template_string", "binary_expression", "array", "object", "ternary_expression", "parenthesized_expression",
                 "await_expression", "as_expression", "non_null_expression", "spread_element", "pair", "template_substitution",
                 "satisfies_expression", "type_assertion", "sequence_expression", "unary_expression", "augmented_assignment_expression"):
            return self._join(self.taint(c) for c in n.named_children)
        if t == "call_expression":
            callee = n.child_by_field_name("function")
            name = re.sub(r"\s+", "", _t(callee, self.src)) if callee is not None else ""
            args = n.child_by_field_name("arguments")
            inner = self._join(self.taint(a) for a in (args.named_children if args is not None else []))
            if callee is not None and callee.type == "member_expression":
                inner = self._join([inner, self.taint(callee.child_by_field_name("object"))])
            if inner is None:
                return None
            if any(_sink_match(self._norm(name), names) for names in SINKS.values()):
                return None          # what a query, a file read or a fetch returns is data, not the attacker's string
            if name in SAN_ALL or name.split(".")[-1] in SAN_ALL:
                return None
            for cls, names in model_ext.sanitizer_items(SAN, "javascript"):
                if name in names or name.split(".")[-1] in names:
                    return (inner[0], inner[1] | {cls})
            return inner
        if t == "new_expression":
            args = n.child_by_field_name("arguments")
            return self._join(self.taint(a) for a in (args.named_children if args is not None else []))
        return None

    @staticmethod
    def _join(ts) -> Optional[Taint]:
        labels, san, any_ = set(), None, False
        for x in ts:
            if x is None:
                continue
            any_ = True
            labels |= x[0]
            san = set(x[1]) if san is None else san & x[1]       # sanitised for a class only if every part is
        return (frozenset(labels), frozenset(san or ())) if any_ else None

    # ------------------------------------------------------------------ statements
    def _bind(self, pattern, value, taint: Optional[Taint], line: int):
        if pattern is None:
            return
        if pattern.type == "identifier":
            name = _t(pattern, self.src)
            if taint is not None:
                self.tainted[name] = taint
                self.steps.setdefault(name, [])
                self.steps[name] = self._chain(value) + [{"file": self.fx.file, "line": line, "code": self._code(line),
                                                         "note": f"assigned to {name}"}]
            else:
                self.tainted.pop(name, None)
        elif pattern.type == "object_pattern":
            src = self._source(value) if value is not None and value.type in ("member_expression", "subscript_expression") else None
            for p in pattern.named_children:
                key = p.child_by_field_name("key") if p.type == "pair_pattern" else p
                val = p.child_by_field_name("value") if p.type == "pair_pattern" else p
                if p.type == "object_assignment_pattern":
                    val = key = p.child_by_field_name("left")
                if key is None or val is None or val.type not in ("identifier", "shorthand_property_identifier_pattern"):
                    continue
                k = _t(key, self.src)
                sub = (frozenset([k]), frozenset()) if src is not None else (taint if taint is not None else None)
                name = _t(val, self.src)
                if sub is not None:
                    self.tainted[name] = sub
                    self.steps[name] = [{"file": self.fx.file, "line": line, "code": self._code(line),
                                         "note": f"Request parameter '{k}' ({self.req}.{src})" if src else f"assigned to {name}"}]
        elif pattern.type == "array_pattern" and taint is not None:
            for p in pattern.named_children:
                if p.type == "identifier":
                    self.tainted[_t(p, self.src)] = taint

    def _chain(self, value) -> List[Dict]:
        """Steps that lead to `value`: the source, then the variables it was built from."""
        out: List[Dict] = []
        stack = [value] if value is not None else []
        seen: Set[str] = set()
        while stack:
            x = stack.pop()
            if x.type in ("member_expression", "subscript_expression"):
                s = self._source(x)
                if s:
                    out.append({"file": self.fx.file, "line": _line(x), "code": self._code(_line(x)),
                                "note": f"Request parameter '{self._label(s)}' ({self.req}.{s})"})
                    continue
            if x.type == "identifier":
                name = _t(x, self.src)
                if name in self.steps and name not in seen:
                    seen.add(name)
                    out = self.steps[name] + out
                continue
            stack.extend(x.named_children)
        uniq, keys = [], set()
        for s in sorted(out, key=lambda s: s["line"]):
            k = (s["line"], s["note"])
            if k not in keys:
                keys.add(k)
                uniq.append(s)
        return uniq

    def _code(self, line: int) -> str:
        lines = self.src.decode("utf-8", "replace").splitlines()
        return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""

    def _norm(self, name: str) -> str:
        parts = name.split(".")
        if parts and parts[0] == self.res:
            parts[0] = "res"
        elif parts and parts[0] == self.req and not self.koa:
            parts[0] = "req"
        return ".".join(parts)

    def _hit(self, cls: str, node, arg, sink: str, taint: Taint):
        if cls in taint[1]:
            return
        line = _line(node)
        steps = self._chain(arg) + [{"file": self.fx.file, "line": line, "code": self._code(line), "note": f"reaches {sink}()"}]
        if self.via:
            steps.insert(0, {"file": self.fx.file, "line": self.h.reg_line, "code": self._code(self.h.reg_line),
                             "note": f"passed to {self.via}()"})
        self.hits.append(SinkHit(cls, self.fx.file, line, sink, self._code(line), sorted(taint[0]), "request", self.h.name,
                                 self.h.route(), steps, (line, node.start_point[1], node.end_point[0] + 1, node.end_point[1]),
                                 (_line(arg), arg.start_point[1], arg.end_point[0] + 1, arg.end_point[1]), self.via,
                                 source_kinds=["request"]))

    def run(self) -> List[SinkHit]:
        body = self.fn.child_by_field_name("body")
        if body is None:
            return []
        nodes = []
        stack = [body]
        while stack:
            x = stack.pop()
            if x.type in ("function_declaration", "class_declaration"):
                continue
            nodes.append(x)
            stack.extend(reversed(x.named_children))
        nodes.sort(key=lambda n: (n.end_byte, -n.start_byte))       # an expression's parts before the expression
        for x in nodes:
            if x.type == "variable_declarator":
                v = x.child_by_field_name("value")
                self._bind(x.child_by_field_name("name"), v, self.taint(v), _line(x))
            elif x.type == "assignment_expression":
                left, right = x.child_by_field_name("left"), x.child_by_field_name("right")
                tr = self.taint(right)
                if left is not None and left.type in ("identifier", "object_pattern", "array_pattern"):
                    self._bind(left, right, tr, _line(x))
                elif left is not None and tr is not None:
                    name = self._norm(re.sub(r"\s+", "", _t(left, self.src)))
                    for cls, names in ASSIGN_SINKS.items():
                        if _sink_match(name, names):
                            self._hit(cls, x, right, name, tr)
            elif x.type == "call_expression":
                self._call(x)
            elif x.type == "new_expression":
                ctor = x.child_by_field_name("constructor")
                args = x.child_by_field_name("arguments")
                if ctor is not None and args is not None and args.named_children:
                    name = _t(ctor, self.src)
                    for cls, names in CTOR_SINKS.items():
                        tr = self.taint(args.named_children[-1])
                        if name in names and tr is not None:
                            self._hit(cls, x, args.named_children[-1], f"new {name}", tr)
        return self.hits

    def _call(self, x):
        callee = x.child_by_field_name("function")
        args = x.child_by_field_name("arguments")
        if callee is None or args is None or not args.named_children:
            return
        name = self._norm(re.sub(r"\s+", "", _t(callee, self.src)))
        first = args.named_children[0]
        for cls, names in SINKS.items():
            if _sink_match(name, names):
                if cls == "xss" and first.type == "object":      # Express sends an object as JSON, not HTML
                    return
                tr = self.taint(first)
                if tr is not None:
                    self._hit(cls, x, first, name, tr)
                return
        if self.depth == 0 and callee.type == "identifier" and name in self.fx.functions:   # one level into same-file helpers
            fn = self.fx.functions[name]
            if fn is self.fn:
                return
            params = self.fx._params(fn)
            seed = {p: self.taint(a) for p, a in zip(params, args.named_children) if p and self.taint(a) is not None}
            if seed:
                sub = Tracer(self.fx, fn, self.h, seed, via=name, depth=1)
                sub.req, sub.res, sub.koa = self.req, self.res, self.koa
                for p, a in zip(params, args.named_children):
                    if p in seed:
                        sub.steps[p] = self._chain(a) + [{"file": self.fx.file, "line": _line(a), "code": self._code(_line(a)),
                                                          "note": f"passed to {name}({p})"}]
                self.hits += sub.run()


def trace_all(texts: Dict[str, str]) -> List[SinkHit]:
    """Request-bound taint hits for every JS/TS route handler in the tree (empty without tree-sitter)."""
    if not available():
        return []
    out: List[SinkHit] = []
    for file in sorted(texts):
        if Path(file).suffix.lower() not in JS_EXT or "node_modules/" in file or file.endswith(".min.js"):
            continue
        try:
            fx = FileIndex(file, texts[file])
        except Exception:      # a file the parser cannot handle never breaks the scan
            continue
        for h in fx.handlers:
            try:
                out += Tracer(fx, h.fn, h).run()
            except Exception:
                continue
    seen, uniq = set(), []
    for h in sorted(out, key=lambda h: (h.file, h.line, h.vclass, h.sink)):
        k = (h.file, h.line, h.vclass)
        if k not in seen:
            seen.add(k)
            uniq.append(h)
    return uniq


def routes(texts: Dict[str, str]) -> List[Dict]:
    """Every JS/TS route the tracer recognises, with its access level."""
    if not available():
        return []
    out = []
    for file in sorted(texts):
        if Path(file).suffix.lower() in JS_EXT and "node_modules/" not in file:
            try:
                out += [h.route() for h in FileIndex(file, texts[file]).handlers]
            except Exception:
                continue
    return out


def is_test(file: str) -> bool:
    return bool(TEST_PATH.search(file))
