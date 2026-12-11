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
             cleans it for that class. Up to two calls deep into functions that receive tainted arguments, in the same
             file or in another file of the tree reached through a relative `require`/`import` (CommonJS
             `module.exports`/`exports.x` and ES `export`, including `export ... from` re-exports).
  modules    a route handler named through an import (`router.get('/u', users.show)`) is resolved to the exporting
             file. A router mounted with `app.use('/api', requireAuth, router)`, in the same file or imported from
             another, gives its routes the mount's path prefix and middleware (through nested mounts too), with any
             middleware the parent applied earlier.
  objects    methods of object literals, classes (static and instance alike) and `new Class()` instances: a call
             `svc.find(x)` / `this.find(x)`, a handler `controller.show` or `controller.show.bind(controller)`, and
             objects or instances exported by another file (`module.exports = new UserService()`). Values held in
             fields (`this.repo.find`) are not followed. Package imports (`require('pg')`) are never followed; a cycle is never re-entered.
  sinks      by class from models/javascript.json; for every class only the first argument is the dangerous one, so a
             parameterised `db.query(sql, [id])` is not a finding.
Hits are pyindex.SinkHit, so code_findings.from_taint, fingerprints, evidence and assessments are shared with Python.
Deterministic: files and nodes are visited in order.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
import posixpath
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
MAX_CALL_DEPTH = 2                       # handler -> controller -> service: deep enough for layered apps, still bounded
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


def _code_at(src: bytes, line: int) -> str:
    lines = src.decode("utf-8", "replace").splitlines()
    return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""


def _bound(call):
    """`f` of `f.bind(...)`, else None."""
    fn = call.child_by_field_name("function")
    if fn is not None and fn.type == "member_expression" and fn.child_by_field_name("property") is not None \
            and fn.child_by_field_name("property").text == b"bind":
        return fn.child_by_field_name("object")
    return None


def _join_path(prefix: str, path: str) -> str:
    if not prefix:
        return path
    tail = "" if path in ("", "/") else "/" + path.lstrip("/")
    return (prefix.rstrip("/") + tail) or "/"


def _js_file(file: str) -> bool:
    return Path(file).suffix.lower() in JS_EXT and "node_modules/" not in file and not file.endswith(".min.js")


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
                 framework: str, recv: str = ""):
        self.fn, self.file, self.path, self.methods, self.reg_line, self.name = fn, file, path, methods, reg_line, name
        self.recv = recv                       # the app or router the route is registered on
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
        self.imports: Dict[str, Tuple[str, str]] = {}      # local name -> (relative specifier, export name | "*" | "default")
        self.exports: Dict[str, object] = {}               # export name ("default" too) -> function node
        self.reexports: Dict[str, Tuple[str, str]] = {}    # export name -> (specifier, name there)
        self.star_reexports: List[str] = []                # `export * from '...'`
        self.pending: List[Tuple[str, str, str, List[str], int, str]] = []   # handlers named through an import
        self.export_vars: Dict[str, str] = {}             # export name -> local variable (a router, not a function)
        self.classes: Dict[str, Dict[str, object]] = {}    # class name -> {method name: function node}
        self.objects: Dict[str, Dict[str, object]] = {}    # variable bound to an object literal or an instance -> methods
        self.member_exports: Dict[str, Dict[str, object]] = {}   # export name -> methods of the object or class it is
        self._class_by_body: Dict[int, Dict[str, object]] = {}
        self.uses: List[Tuple[str, str, List[str], int]] = []        # (receiver, prefix, middleware names, line)
        self.mounts: List[Tuple[str, str, List[str], Tuple[str, str], int]] = []  # (receiver, prefix, middleware, target, line)
        if self.root is not None:
            self._collect_functions(self.root)
            self._collect_modules()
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
                elif v is not None and nm is not None and nm.type == "identifier" and v.type in ("class", "class_expression"):
                    self.classes.setdefault(_t(nm, self.src), self._class_methods(v))
            elif x.type in ("class_declaration", "abstract_class_declaration") and x.child_by_field_name("name"):
                self.classes.setdefault(_t(x.child_by_field_name("name"), self.src), self._class_methods(x))
            stack.extend(reversed(x.named_children))
        stack = [n]                                              # objects need every class first (`new` may precede it)
        while stack:
            x = stack.pop()
            if x.type == "variable_declarator":
                v, nm = x.child_by_field_name("value"), x.child_by_field_name("name")
                ms = self._members_of(v) if nm is not None and nm.type == "identifier" else None
                if ms is not None and v.type not in ("class", "class_expression"):
                    self.objects.setdefault(_t(nm, self.src), ms)
            stack.extend(reversed(x.named_children))

    def _class_methods(self, cls) -> Dict[str, object]:
        body = cls.child_by_field_name("body")
        out: Dict[str, object] = {}
        for m in (body.named_children if body is not None else []):
            name = m.child_by_field_name("name") or m.child_by_field_name("property")
            if name is None:
                continue
            if m.type == "method_definition":
                out.setdefault(_t(name, self.src), m)
            elif m.type in ("public_field_definition", "field_definition"):      # show = async (req, res) => {...}
                v = m.child_by_field_name("value")
                if v is not None and v.type in ("arrow_function", "function_expression", "function"):
                    out.setdefault(_t(name, self.src), v)
        if body is not None:
            self._class_by_body[body.start_byte] = out
        return out

    def _members_of(self, v) -> Optional[Dict[str, object]]:
        """Methods of the object a value denotes: an object literal, a class, a local object or `new LocalClass()`."""
        if v is None:
            return None
        if v.type == "object":
            out: Dict[str, object] = {}
            for p in v.named_children:
                if p.type == "method_definition" and p.child_by_field_name("name") is not None:
                    out.setdefault(_t(p.child_by_field_name("name"), self.src), p)
                elif p.type == "pair":
                    k, fn = p.child_by_field_name("key"), self._fn_value(p.child_by_field_name("value"))
                    if k is not None and fn is not None:
                        out.setdefault(_t(k, self.src).strip("'\""), fn)
                elif p.type == "shorthand_property_identifier" and _t(p, self.src) in self.functions:
                    out.setdefault(_t(p, self.src), self.functions[_t(p, self.src)])
            return out or None
        if v.type in ("class", "class_expression", "class_declaration", "abstract_class_declaration"):
            return self._class_methods(v)
        if v.type == "identifier":
            name = _t(v, self.src)
            return self.objects.get(name) or self.classes.get(name)
        if v.type == "new_expression":
            ctor = v.child_by_field_name("constructor")
            return self.classes.get(_t(ctor, self.src)) if ctor is not None and ctor.type == "identifier" else None
        return None

    def methods_around(self, fn) -> Dict[str, object]:
        """The methods of the class whose body contains fn (for `this.m(...)`), or {}."""
        x = fn.parent
        while x is not None:
            if x.type == "class_body":
                return self._class_by_body.get(x.start_byte, {})
            x = x.parent
        return {}

    def member(self, ref: str):
        """The method `obj.m` names, for a local object, instance or class of this file, or None."""
        parts = ref.split(".")
        if len(parts) != 2:
            return None
        return (self.objects.get(parts[0]) or self.classes.get(parts[0]) or {}).get(parts[1])

    # ------------------------------------------------------------------ modules
    def _fn_value(self, v):
        """The function a value denotes in this file: inline, or a function declared here by name."""
        if v is None:
            return None
        if v.type in ("arrow_function", "function_expression", "function", "function_declaration", "generator_function_declaration"):
            return v
        if v.type == "identifier":
            return self.functions.get(_t(v, self.src))
        return None

    def _export_object(self, obj):
        for p in obj.named_children:
            if p.type == "shorthand_property_identifier":
                fn = self.functions.get(_t(p, self.src))
                if fn is not None:
                    self.exports.setdefault(_t(p, self.src), fn)
                else:
                    self.export_vars.setdefault(_t(p, self.src), _t(p, self.src))
            elif p.type == "pair":
                k, fn = p.child_by_field_name("key"), self._fn_value(p.child_by_field_name("value"))
                if k is not None and fn is not None:
                    self.exports.setdefault(_t(k, self.src).strip("'\""), fn)
            elif p.type == "method_definition" and p.child_by_field_name("name") is not None:
                self.exports.setdefault(_t(p.child_by_field_name("name"), self.src), p)

    def _collect_modules(self):
        """Relative imports and the functions this file exports (CommonJS and ES modules)."""
        stack = [self.root]
        while stack:
            x = stack.pop()
            stack.extend(reversed(x.named_children))
            if x.type == "variable_declarator":                       # const x = require('./m'); const {a, b: c} = require('./m')
                v, nm = x.child_by_field_name("value"), x.child_by_field_name("name")
                if v is not None and v.type == "await_expression" and v.named_children:
                    v = v.named_children[0]
                spec = self._require_spec(v)
                if spec is None or nm is None:
                    continue
                if nm.type == "identifier":
                    self.imports[_t(nm, self.src)] = (spec, "*")
                elif nm.type == "object_pattern":
                    for p in nm.named_children:
                        if p.type == "shorthand_property_identifier_pattern":
                            self.imports[_t(p, self.src)] = (spec, _t(p, self.src))
                        elif p.type == "pair_pattern":
                            k, val = p.child_by_field_name("key"), p.child_by_field_name("value")
                            if k is not None and val is not None and val.type == "identifier":
                                self.imports[_t(val, self.src)] = (spec, _t(k, self.src))
            elif x.type == "import_statement":
                spec = _str(x.child_by_field_name("source"), self.src)
                if not spec or not spec.startswith("."):
                    continue
                for c in x.named_children:
                    if c.type != "import_clause":
                        continue
                    for part in c.named_children:
                        if part.type == "identifier":
                            self.imports[_t(part, self.src)] = (spec, "default")
                        elif part.type == "namespace_import":
                            ids = [i for i in part.named_children if i.type == "identifier"]
                            if ids:
                                self.imports[_t(ids[0], self.src)] = (spec, "*")
                        elif part.type == "named_imports":
                            for s in part.named_children:
                                if s.type == "import_specifier" and s.child_by_field_name("name") is not None:
                                    name = _t(s.child_by_field_name("name"), self.src)
                                    alias = s.child_by_field_name("alias")
                                    self.imports[_t(alias, self.src) if alias is not None else name] = (spec, name)
            elif x.type == "export_statement":
                self._collect_export(x)
            elif x.type == "assignment_expression":                   # module.exports = ...; exports.a = ...
                left, right = x.child_by_field_name("left"), x.child_by_field_name("right")
                if left is None or right is None or left.type != "member_expression":
                    continue
                target = re.sub(r"\s+", "", _t(left, self.src))
                if target == "module.exports":
                    if right.type == "object":
                        self._export_object(right)
                    elif self._fn_value(right) is not None:
                        self.exports.setdefault("default", self._fn_value(right))
                    elif right.type == "identifier":
                        self.export_vars.setdefault("default", _t(right, self.src))
                    if self._members_of(right):
                        self.member_exports.setdefault("default", self._members_of(right))
                else:
                    m = re.fullmatch(r"(?:module\.)?exports\.(\w+)", target)
                    if m and self._fn_value(right) is not None:
                        self.exports.setdefault(m.group(1), self._fn_value(right))
                    elif m and right.type == "identifier":
                        self.export_vars.setdefault(m.group(1), _t(right, self.src))
                    if m and self._members_of(right):
                        self.member_exports.setdefault(m.group(1), self._members_of(right))

    def _require_spec(self, v) -> Optional[str]:
        if v is None or v.type != "call_expression":
            return None
        fn, args = v.child_by_field_name("function"), v.child_by_field_name("arguments")
        if fn is None or _t(fn, self.src) != "require" or args is None or len(args.named_children) != 1:
            return None
        spec = _str(args.named_children[0], self.src)
        return spec if spec and spec.startswith(".") else None

    def _collect_export(self, x):
        src = _str(x.child_by_field_name("source"), self.src)
        text = _t(x, self.src)
        if src is not None:                                           # export { a as b } from './m'; export * from './m'
            if not src.startswith("."):
                return
            clause = [c for c in x.named_children if c.type == "export_clause"]
            if not clause:
                self.star_reexports.append(src)
            for s in (clause[0].named_children if clause else []):
                name, alias = s.child_by_field_name("name"), s.child_by_field_name("alias")
                if name is not None:
                    self.reexports[_t(alias if alias is not None else name, self.src)] = (src, _t(name, self.src))
            return
        decl = x.child_by_field_name("declaration")
        if text.startswith("export default"):
            v = decl if decl is not None else x.child_by_field_name("value")
            if v is None and x.named_children:
                v = x.named_children[-1]
            fn = self._fn_value(v)
            if fn is not None:
                self.exports.setdefault("default", fn)
            elif v is not None and v.type == "object":
                self._export_object(v)
            elif v is not None and v.type == "identifier":
                self.export_vars.setdefault("default", _t(v, self.src))
            if self._members_of(v):
                self.member_exports.setdefault("default", self._members_of(v))
            return
        if decl is not None:
            if decl.type in ("function_declaration", "generator_function_declaration") and decl.child_by_field_name("name") is not None:
                self.exports.setdefault(_t(decl.child_by_field_name("name"), self.src), decl)
            elif decl.type in ("class_declaration", "abstract_class_declaration") and decl.child_by_field_name("name") is not None:
                self.member_exports.setdefault(_t(decl.child_by_field_name("name"), self.src), self._class_methods(decl))
            elif decl.type in ("lexical_declaration", "variable_declaration"):
                for d in decl.named_children:
                    nm = d.child_by_field_name("name") if d.type == "variable_declarator" else None
                    fn = self._fn_value(d.child_by_field_name("value")) if nm is not None else None
                    if fn is not None and nm.type == "identifier":
                        self.exports.setdefault(_t(nm, self.src), fn)
                    elif nm is not None and nm.type == "identifier":
                        self.export_vars.setdefault(_t(nm, self.src), _t(nm, self.src))
                        if self._members_of(d.child_by_field_name("value")):
                            self.member_exports.setdefault(_t(nm, self.src), self._members_of(d.child_by_field_name("value")))
            return
        for c in x.named_children:                                    # export { a, b as c }
            if c.type == "export_clause":
                for s in c.named_children:
                    name, alias = s.child_by_field_name("name"), s.child_by_field_name("alias")
                    fn = self.functions.get(_t(name, self.src)) if name is not None else None
                    if fn is not None:
                        self.exports.setdefault(_t(alias if alias is not None else name, self.src), fn)
                    elif name is not None:
                        self.export_vars.setdefault(_t(alias if alias is not None else name, self.src), _t(name, self.src))
                        if self._members_of(name):
                            self.member_exports.setdefault(_t(alias if alias is not None else name, self.src), self._members_of(name))

    def _fn_of(self, arg):
        if arg is None:
            return None, ""
        if arg.type in ("arrow_function", "function_expression", "function"):
            return arg, ""
        if arg.type == "identifier":
            name = _t(arg, self.src)
            return self.functions.get(name), name
        if arg.type == "member_expression":     # controller.show
            ref = re.sub(r"\s+", "", _t(arg, self.src))
            return self.member(ref), ref
        if arg.type == "call_expression" and _bound(arg) is not None:      # controller.show.bind(controller)
            return self._fn_of(_bound(arg))
        if arg.type == "call_expression":       # asyncHandler(async (req, res) => ...)
            args = arg.child_by_field_name("arguments")
            inner = args.named_children[-1] if args is not None and args.named_children else None
            return self._fn_of(inner)
        return None, ""

    def _collect_routes(self):
        uses = self.uses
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
                rest = a[1:] if path is not None else a
                mws = [_t(m, self.src) for m in rest if m.type in ("identifier", "member_expression", "call_expression")]
                uses.append((recv, path or "", mws, _line(c)))
                last = rest[-1] if rest else None                    # a router mounted here, resolved by Project
                spec = self._require_spec(last)
                if spec is not None:
                    self.mounts.append((recv, path or "", mws[:-1], ("spec", spec), _line(c)))
                elif last is not None and last.type == "identifier":
                    self.mounts.append((recv, path or "", mws[:-1], ("ref", _t(last, self.src)), _line(c)))
                continue
            if path is None or len(a) < 2:
                continue
            handler, name = self._fn_of(a[-1])
            mws = [_t(m, self.src) for m in a[1:-1]]
            for r, prefix, names, ln in uses:
                if r == recv and ln < _line(c) and (not prefix or path.startswith(prefix)):
                    mws = names + mws
            if handler is None:
                last = _bound(a[-1]) if a[-1].type == "call_expression" and _bound(a[-1]) is not None else a[-1]
                ref = re.sub(r"\s+", "", _t(last, self.src)) if last.type in ("identifier", "member_expression") else ""
                if ref and ref.split(".")[0] in self.imports:      # resolved by Project, which sees the other file
                    self.pending.append((ref, path, method, mws, _line(c), recv))
                continue
            framework = "koa" if self._first_param(handler) == "ctx" else "express"
            self.handlers.append(Handler(handler, self.file, path, [method], mws, _line(c), name or f"{method.upper()} {path}",
                                         framework, recv))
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
                 depth: int = 0, project: Optional["Project"] = None, hsrc: Optional[bytes] = None,
                 stack: Optional[frozenset] = None):
        """fx: the file `fn` is in (for an imported handler, not the file that registers the route; hsrc is that one's
        source). project resolves calls into other files; stack holds the functions already being traced."""
        self.fx, self.src, self.fn, self.h, self.via, self.depth = fx, fx.src, fn, handler, via, depth
        self.project, self.hsrc = project, hsrc if hsrc is not None else fx.src
        self.stack = stack if stack is not None else frozenset({(fx.file, fn.start_byte)})
        ps = fx._params(handler.fn) if depth == 0 else []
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
        return _code_at(self.src, line)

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
            steps.insert(0, {"file": self.h.file, "line": self.h.reg_line, "code": _code_at(self.hsrc, self.h.reg_line),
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
        if self.depth >= MAX_CALL_DEPTH or callee.type not in ("identifier", "member_expression"):
            return
        ref = re.sub(r"\s+", "", _t(callee, self.src))
        local = None
        if callee.type == "identifier":
            local = self.fx.functions.get(ref)
        elif ref.startswith("this.") and ref.count(".") == 1:             # a method of the enclosing class
            local = self.fx.methods_around(self.fn).get(ref.split(".")[1])
        else:
            local = self.fx.member(ref)                                    # a method of a local object or class
        if local is not None:
            target = (self.fx, local)
        elif self.project is not None:                                       # one exported by another file of the tree
            target = self.project.lookup(self.fx, ref)
        else:
            target = None
        if target is None:
            return
        fx2, fn = target
        key = (fx2.file, fn.start_byte)
        if fn is self.fn or key in self.stack:
            return
        params = fx2._params(fn)
        seed = {p: self.taint(a) for p, a in zip(params, args.named_children) if p and self.taint(a) is not None}
        if seed:
            sub = Tracer(fx2, fn, self.h, seed, via=self.via or ref, depth=self.depth + 1, project=self.project,
                         hsrc=self.hsrc, stack=self.stack | {key})
            sub.req, sub.res, sub.koa = self.req, self.res, self.koa
            for p, a in zip(params, args.named_children):
                if p in seed:
                    sub.steps[p] = self._chain(a) + [{"file": self.fx.file, "line": _line(a), "code": self._code(_line(a)),
                                                      "note": f"passed to {ref}({p})"}]
            self.hits += sub.run()


class Project:
    """The tree's JS/TS files, indexed on first use, and the relative module links between them."""
    RESOLVE_EXT = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs")

    def __init__(self, texts: Dict[str, str]):
        self.texts = {f: t for f, t in texts.items() if _js_file(f)}
        self._fx: Dict[str, Optional[FileIndex]] = {}
        self._mounts: Optional[Dict[Tuple[str, str], List]] = None

    def index(self, file: Optional[str]) -> Optional[FileIndex]:
        if file is None or file not in self.texts:
            return None
        if file not in self._fx:
            try:
                self._fx[file] = FileIndex(file, self.texts[file])
            except Exception:      # a file the parser cannot handle never breaks the scan
                self._fx[file] = None
        return self._fx[file]

    def resolve_file(self, importer: str, spec: str) -> Optional[str]:
        base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), spec))
        if base.startswith(".."):
            return None
        stem = re.sub(r"\.(c|m)?js$", "", base)                         # TypeScript imports './x.js' for x.ts
        for c in [base] + [stem + e for e in self.RESOLVE_EXT] + [base + "/index" + e for e in self.RESOLVE_EXT]:
            if c in self.texts:
                return c
        return None

    def export(self, fx: FileIndex, name: str, hops: int = 0):
        """(file index, function) that `name` exported from fx denotes, following re-exports a few hops."""
        if name in fx.exports:
            return fx, fx.exports[name]
        if hops >= 3:
            return None
        if name in fx.reexports:
            spec, there = fx.reexports[name]
            nxt = self.index(self.resolve_file(fx.file, spec))
            return self.export(nxt, there, hops + 1) if nxt is not None else None
        for spec in fx.star_reexports:
            nxt = self.index(self.resolve_file(fx.file, spec))
            found = self.export(nxt, name, hops + 1) if nxt is not None and name != "default" else None
            if found:
                return found
        return None

    def lookup(self, fx: FileIndex, ref: str):
        """`f` or `mod.f` called in fx, when it names a function exported by another file of the tree."""
        parts = ref.split(".")
        if parts[0] not in fx.imports or len(parts) > 2:
            return None
        spec, name = fx.imports[parts[0]]
        target = self.index(self.resolve_file(fx.file, spec))
        if target is None:
            return None
        if len(parts) == 2:                       # mod.f: a module member, or a method of an exported object or class
            if name in ("*", "default"):
                return self.export(target, parts[1]) or self.member_export(target, "default", parts[1])
            return self.member_export(target, name, parts[1])
        return self.export(target, "default" if name == "*" else name)   # require('./f') with module.exports = function

    def member_export(self, fx: FileIndex, name: str, member: str, hops: int = 0):
        """(file index, method) for `member` of the object or class fx exports as `name`, following re-exports."""
        ms = fx.member_exports.get(name)
        if ms is not None:
            return (fx, ms[member]) if member in ms else None
        if hops < 3 and name in fx.reexports:
            spec, there = fx.reexports[name]
            nxt = self.index(self.resolve_file(fx.file, spec))
            return self.member_export(nxt, there, member, hops + 1) if nxt is not None else None
        return None

    def _mount_target(self, fx: FileIndex, target: Tuple[str, str]) -> Optional[Tuple[str, str]]:
        """(file, variable) of the router a `use` call mounts, or None."""
        kind, val = target
        if kind == "spec":
            tfx, name = self.index(self.resolve_file(fx.file, val)), "default"
        elif val in fx.imports:
            spec, name = fx.imports[val]
            tfx, name = self.index(self.resolve_file(fx.file, spec)), "default" if name == "*" else name
        else:
            return (fx.file, val)                                    # a router of the same file
        var = tfx.export_vars.get(name) if tfx is not None else None
        return (tfx.file, var) if var else None

    def mounts(self) -> Dict[Tuple[str, str], List]:
        """(file, router variable) -> the `use` calls that mount it: (parent index, parent receiver, prefix, middleware, line)."""
        if self._mounts is None:
            self._mounts = {}
            for f in sorted(self.texts):
                fx = self.index(f)
                for recv, prefix, mws, target, line in (fx.mounts if fx is not None else []):
                    dest = self._mount_target(fx, target)
                    if dest is not None and dest != (fx.file, recv):
                        self._mounts.setdefault(dest, []).append((fx, recv, prefix, mws, line))
        return self._mounts

    def contexts(self, file: str, recv: str, seen: frozenset = frozenset()) -> List[Tuple[str, List[str]]]:
        """Every (path prefix, middleware) a router's routes run under, through nested mounts; [("", [])] when unmounted."""
        ms = self.mounts().get((file, recv)) if recv else None
        if not ms or (file, recv) in seen or len(seen) > 5:
            return [("", [])]
        out = []
        for pfx, precv, prefix, mws, line in ms:
            before = [n for r, p, names, ln in pfx.uses if r == precv and ln < line and (not p or prefix.startswith(p)) for n in names]
            for cp, cm in self.contexts(pfx.file, precv, seen | {(file, recv)}):
                out.append((_join_path(cp, prefix), cm + before + mws))
        return out

    def handlers(self, fx: FileIndex) -> List[Tuple[Handler, FileIndex]]:
        """fx's route handlers, with the file each handler function is in (another one for an imported handler), each
        under every path prefix and middleware its router is mounted with."""
        base = [(h, fx) for h in fx.handlers]
        for ref, path, method, mws, line, recv in fx.pending:
            found = self.lookup(fx, ref)
            if found is None:
                continue
            tfx, fn = found
            framework = "koa" if tfx._first_param(fn) == "ctx" else "express"
            base.append((Handler(fn, fx.file, path, [method], mws, line, ref, framework, recv), tfx))
        out = []
        for h, tfx in base:
            for prefix, mws in self.contexts(fx.file, h.recv):
                if not prefix and not mws:
                    out.append((h, tfx))
                else:
                    out.append((Handler(h.fn, h.file, _join_path(prefix, h.path), h.methods, mws + h.middleware, h.reg_line,
                                        h.name, h.framework, h.recv), tfx))
        return out


def trace_all(texts: Dict[str, str]) -> List[SinkHit]:
    """Request-bound taint hits for every JS/TS route handler in the tree (empty without tree-sitter)."""
    if not available():
        return []
    out: List[SinkHit] = []
    proj = Project(texts)
    for file in sorted(proj.texts):
        fx = proj.index(file)
        if fx is None:
            continue
        for h, tfx in proj.handlers(fx):
            try:
                out += Tracer(tfx, h.fn, h, project=proj, hsrc=fx.src).run()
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
    proj = Project(texts)
    for file in sorted(proj.texts):
        fx = proj.index(file)
        if fx is not None:
            out += [h.route() for h, _ in proj.handlers(fx)]
    return out


def is_test(file: str) -> bool:
    return bool(TEST_PATH.search(file))
