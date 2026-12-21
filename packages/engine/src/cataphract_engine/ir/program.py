"""C1 Program model for Python: functions, classes, call sites, entry points and the authentication guards on them.

Built on PyIndex (one parse, the same routes the taint tracer uses) and adding what reachability needs:

  * every call site, resolved to a repository function, proven external, or left unresolved *with a reason*
    (dynamic attribute, higher-order call, unknown name, computed callee);
  * value references (a function passed to Depends(), a thread, a callback, add_url_rule) as edges, so a function
    the framework calls is never mistaken for dead code;
  * entry points: HTTP routes (decorators, add_url_rule / add_api_route, Django urls, class-based views), internal
    entries (module import, CLI commands, tasks, signal receivers) and test code;
  * per-route guards with the evidence for each, split into enforced and declared-only (guards.py decides).

Resolution is deliberately conservative: a call is "external" only when no repository definition could be its
target (the name is a builtin, comes from a non-repository import, or no repository function or class has that name).
Everything else that cannot be pinned to one definition stays unresolved, and reachability treats it as uncertainty.
"""
from __future__ import annotations

import ast
import builtins
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .. import guards as G
from ..pyindex import HTTP_VERBS, PyIndex

MODULE = "<module>"
TEST_PATH = re.compile(r"(?:^|/)(?:tests?|testing)/|(?:^|/)test_[^/]*\.py$|(?:^|/)[^/]*_tests?\.py$|(?:^|/)conftest\.py$")
INTERNAL_DECORATOR = re.compile(r"(?:^|\.)(?:command|group|task|shared_task|periodic_task|scheduled_job|cron|receiver|on_event|"
                                r"listener|consumer|subscriber|subscribe)$")
ROUTE_DECORATORS = HTTP_VERBS | {"route", "api_route", "websocket"}
BEFORE_REQUEST = {"before_request", "before_app_request"}
# Hooks the framework runs around requests regardless of any route's guards: entry points of their own.
REQUEST_HOOKS = {"exception_handler": "error handler", "errorhandler": "error handler", "app_errorhandler": "error handler",
                 "middleware": "middleware", "after_request": "after-request hook", "after_app_request": "after-request hook",
                 "teardown_request": "teardown hook"}
BUILTIN_NAMES = frozenset(dir(builtins))
# attribute -> (framework, index of the path argument, keyword names of the view, positional index of the view)
REGISTER_CALLS = {"add_url_rule": ("flask", 0, ("view_func",), 2), "add_api_route": ("fastapi", 0, ("endpoint",), 1),
                  "add_route": ("starlette", 0, ("endpoint", "route"), 1), "add_api_websocket_route": ("fastapi", 0, ("endpoint",), 1)}
DJANGO_ROUTE_CALLS = {"path", "re_path", "url"}
AUTH_MIXINS = re.compile(r"(?:LoginRequired|PermissionRequired|UserPassesTest|Authenticated\w*|AccessMixin)\w*$")
LITERALS = (ast.Constant, ast.Dict, ast.List, ast.Tuple, ast.Set, ast.JoinedStr, ast.ListComp, ast.DictComp, ast.SetComp,
            ast.GeneratorExp)

Sym = Tuple[str, str]   # (kind, value): func|class -> key, module -> file, external -> why, value -> file::name,
#                         instance -> class key, local -> name, self_attr -> attribute


def is_test_path(path: str) -> bool:
    return bool(TEST_PATH.search(path.replace("\\", "/")))


@dataclass
class Function:
    key: str                     # "<file>::<qualname>"; module-level code is "<file>::<module>"
    file: str
    qualname: str
    name: str
    line: int                    # the def line
    start: int                   # first decorator line (a finding on a decorator belongs to the function)
    end_line: int
    cls: Optional[str] = None    # key of the class when this is a method
    node: Optional[ast.AST] = field(default=None, repr=False)
    decorators: List[str] = field(default_factory=list)
    params: List[str] = field(default_factory=list)
    assigns: Dict[str, List[Optional[ast.AST]]] = field(default_factory=dict, repr=False)   # local -> values (None: unknown)
    annotations: Dict[str, ast.AST] = field(default_factory=dict, repr=False)               # parameter -> type

    @property
    def is_module(self) -> bool:
        return self.qualname == MODULE

    @property
    def label(self) -> str:
        return f"module {self.file}" if self.is_module else f"{self.qualname}()"


@dataclass
class ClassInfo:
    key: str
    file: str
    qualname: str
    name: str
    line: int
    bases: List[ast.AST] = field(default_factory=list, repr=False)
    methods: Dict[str, str] = field(default_factory=dict)
    node: Optional[ast.AST] = field(default=None, repr=False)


@dataclass
class CallSite:
    caller: str
    file: str
    line: int
    text: str
    kind: str = "call"           # call | reference | dependency | decorator | registration
    status: str = "unresolved"   # repo | external | unresolved
    callee: Optional[str] = None
    reason: str = ""
    candidates: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, "", [])}


@dataclass
class Guard:
    kind: str                    # decorator | dependency | route_dependency | router_dependency | before_request |
    #                              inline_check | inline_role_check | mixin | view_decorators
    name: str
    file: str
    line: int
    enforced: bool
    detail: str

    def to_dict(self) -> Dict:
        return dict(self.__dict__)


@dataclass
class EntryPoint:
    function: str                # Function.key
    kind: str                    # http | internal | test
    file: str
    line: int
    framework: str = ""
    methods: List[str] = field(default_factory=list)
    path: str = ""
    trigger: str = ""            # what runs it: "GET /orders/{oid}", "module import", "click command", ...
    guards: List[Guard] = field(default_factory=list)

    @property
    def enforced(self) -> List[Guard]:
        return [g for g in self.guards if g.enforced]

    @property
    def access(self) -> str:
        """public | authenticated | internal | test"""
        if self.kind != "http":
            return self.kind
        return "authenticated" if self.enforced else "public"

    @property
    def guarded_from(self) -> int:
        """When every enforced guard is an inline check in the handler, code before the first check runs for anyone:
        the line from which the handler is guarded. 0 when guards cover the whole handler (or there are none)."""
        enf = self.enforced
        if enf and all(g.kind.startswith("inline") for g in enf):
            return min(g.line for g in enf)
        return 0

    def to_dict(self) -> Dict:
        d = {k: v for k, v in self.__dict__.items() if k != "guards"}
        d.update(access=self.access, guards=[g.to_dict() for g in self.guards])
        return d


class Program:
    def __init__(self, texts: Dict[str, str], index: Optional[PyIndex] = None):
        self.all_texts = texts
        self.index = index or PyIndex(texts)
        self.texts = self.index.texts
        self.trees = self.index.trees
        self.functions: Dict[str, Function] = {}
        self.classes: Dict[str, ClassInfo] = {}
        self.calls: List[CallSite] = []
        self.entries: List[EntryPoint] = []
        self.imports: Dict[str, Dict[str, Tuple]] = {}
        self.assigns: Dict[str, Dict[str, ast.AST]] = {}       # module-level single-name assignments
        self.module_files: Dict[str, List[str]] = {}
        self.file_module: Dict[str, str] = {}
        self.defined_names: set = set()
        self.by_file: Dict[str, List[Function]] = {}
        self.exports: Dict[str, set] = {}
        self.method_names: set = set()
        self.instance_attrs: Dict[str, Dict[str, List[Tuple[ast.AST, str]]]] = {}   # class -> self.X -> [(value, fn key)]
        self._guard_cache: Dict[str, Optional[str]] = {}
        for path in sorted(self.trees):
            self._register_module(path)
        for path in sorted(self.trees):
            self._collect(path, self.trees[path])
        for fn in self.functions.values():
            self._scan_locals(fn)
        for key in sorted(self.functions):
            self._edges(self.functions[key])
        self._entry_points()
        self.out: Dict[str, List[CallSite]] = {}
        for c in self.calls:
            if c.callee:
                self.out.setdefault(c.caller, []).append(c)

    # ------------------------------------------------------------------ collection
    def _register_module(self, path: str):
        parts = path[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            return
        self.file_module[path] = ".".join(parts)
        for i in range(len(parts)):
            self.module_files.setdefault(".".join(parts[i:]), []).append(path)

    def _collect(self, path: str, tree: ast.AST):
        lines = self.texts[path].count("\n") + 1
        mod = Function(f"{path}::{MODULE}", path, MODULE, MODULE, 1, 1, lines, node=tree)
        self.functions[mod.key] = mod
        self.by_file.setdefault(path, []).append(mod)
        imps: Dict[str, Tuple] = {}
        pkg = path.split("/")[:-1]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    imps[a.asname or a.name.split(".")[0]] = ("module", a.name if a.asname else a.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = pkg[:len(pkg) - (node.level - 1)] if node.level > 1 else pkg
                    modname = ".".join(base + ([node.module] if node.module else []))
                else:
                    modname = node.module or ""
                for a in node.names:
                    if a.name != "*":
                        imps[a.asname or a.name] = ("from", modname, a.name)
        self.imports[path] = imps
        assigns: Dict[str, ast.AST] = {}
        exports: set = set()
        for st in getattr(tree, "body", []):
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                assigns[st.targets[0].id] = st.value
                if st.targets[0].id == "__all__" and isinstance(st.value, (ast.List, ast.Tuple)):
                    exports |= {e.value for e in st.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                assigns[st.target.id] = st.value
        self.assigns[path] = assigns
        self.exports[path] = exports

        def visit(body, prefix: str, cls_key: Optional[str]):
            for n in body:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qual = prefix + n.name
                    start = min([d.lineno for d in n.decorator_list] + [n.lineno])
                    fn = Function(f"{path}::{qual}", path, qual, n.name, n.lineno, start, getattr(n, "end_lineno", n.lineno) or n.lineno,
                                  cls_key, n, [ast.unparse(d) for d in n.decorator_list],
                                  [a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs] +
                                  [a.arg for a in (n.args.vararg, n.args.kwarg) if a is not None])
                    self.functions[fn.key] = fn
                    self.by_file[path].append(fn)
                    self.defined_names.add(n.name)
                    if cls_key:
                        self.classes[cls_key].methods.setdefault(n.name, fn.key)
                        self.method_names.add(n.name)
                        for st in _walk_body(n.body):
                            if isinstance(st, ast.Assign):
                                for t in st.targets:
                                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                        self.instance_attrs.setdefault(cls_key, {}).setdefault(t.attr, []).append((st.value, fn.key))
                    visit(n.body, qual + ".", None)
                elif isinstance(n, ast.ClassDef):
                    qual = prefix + n.name
                    ck = f"{path}::{qual}"
                    self.classes[ck] = ClassInfo(ck, path, qual, n.name, n.lineno, list(n.bases), node=n)
                    self.defined_names.add(n.name)
                    visit(n.body, qual + ".", ck)
                elif isinstance(n, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.While)):
                    for sub in ("body", "orelse", "finalbody", "handlers"):
                        blk = getattr(n, sub, None) or []
                        if sub == "handlers":
                            for h in blk:
                                visit(h.body, prefix, cls_key)
                        else:
                            visit(blk, prefix, cls_key)
        visit(getattr(tree, "body", []), "", None)

    def _scan_locals(self, fn: Function):
        if fn.is_module:
            return
        assigns: Dict[str, List[Optional[ast.AST]]] = {p: [None] for p in fn.params}
        a = fn.node.args
        for arg in a.posonlyargs + a.args + a.kwonlyargs:
            ann = arg.annotation
            if isinstance(ann, ast.Subscript) and G.dotted(ann.value).split(".")[-1] in ("Optional", "Annotated"):
                ann = ann.slice.elts[0] if isinstance(ann.slice, ast.Tuple) else ann.slice
            if isinstance(ann, (ast.Name, ast.Attribute)):
                fn.annotations[arg.arg] = ann
        for n in _walk_body(fn.node.body):
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        assigns.setdefault(t.id, []).append(n.value)
                    else:
                        for e in ast.walk(t):
                            if isinstance(e, ast.Name):
                                assigns.setdefault(e.id, []).append(None)
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and isinstance(n.target, ast.Name):
                assigns.setdefault(n.target.id, []).append(n.value if isinstance(n, ast.AnnAssign) else None)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                for e in ast.walk(n.target):
                    if isinstance(e, ast.Name):
                        assigns.setdefault(e.id, []).append(None)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                for e in ast.walk(n.optional_vars):
                    if isinstance(e, ast.Name):
                        assigns.setdefault(e.id, []).append(n.context_expr if e is n.optional_vars else None)
            elif isinstance(n, ast.NamedExpr):
                assigns.setdefault(n.target.id, []).append(n.value)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                assigns.setdefault(n.name, []).append(None)
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                for name in n.names:
                    assigns.pop(name, None)
        fn.assigns = assigns

    # ------------------------------------------------------------------ symbols
    def module_file(self, dotted: str, near: str = "") -> Optional[str]:
        files = self.module_files.get(dotted)
        if not files:
            return None
        if len(files) == 1:
            return files[0]
        here = near.rsplit("/", 1)[0] if "/" in near else ""
        same = [f for f in files if (f.rsplit("/", 1)[0] if "/" in f else "") == here]
        return sorted(same or files, key=lambda f: (f.count("/"), f))[0]

    def symbol(self, file: str, name: str, depth: int = 0) -> Optional[Sym]:
        """A module-level name in `file`: a function, a class, a module, a module-level value, or something external."""
        key = f"{file}::{name}"
        if key in self.functions:
            return ("func", key)
        if key in self.classes:
            return ("class", key)
        imp = self.imports.get(file, {}).get(name)
        if imp:
            if imp[0] == "module":
                mf = self.module_file(imp[1], file)
                return ("module", mf) if mf else ("external", imp[1])
            _, mod, attr = imp
            mf = self.module_file(mod, file)
            if mf:
                if depth < 5 and mf != file:
                    s = self.symbol(mf, attr, depth + 1)
                    if s:
                        return s
                sub = self.module_file(f"{self.file_module.get(mf, mod)}.{attr}", file)
                return ("module", sub) if sub else None
            sub = self.module_file(f"{mod}.{attr}", file) if mod else self.module_file(attr, file)
            return ("module", sub) if sub else ("external", mod or attr)
        if name in self.assigns.get(file, {}):
            return ("value", key)
        return None

    def method(self, class_key: str, name: str, seen=None) -> Optional[str]:
        """Method lookup along repository base classes (depth-first, like a simple MRO)."""
        seen = seen or set()
        if class_key in seen or class_key not in self.classes:
            return None
        seen.add(class_key)
        ci = self.classes[class_key]
        if name in ci.methods:
            return ci.methods[name]
        for b in ci.bases:
            s = self.resolve(b, self.functions[f"{ci.file}::{MODULE}"])
            if s and s[0] == "class":
                m = self.method(s[1], name, seen)
                if m:
                    return m
        return None

    def external_bases(self, class_key: str, seen=None) -> bool:
        seen = seen or set()
        if class_key in seen or class_key not in self.classes:
            return False
        seen.add(class_key)
        ci = self.classes[class_key]
        for b in ci.bases:
            s = self.resolve(b, self.functions[f"{ci.file}::{MODULE}"])
            if not s or s[0] != "class" or self.external_bases(s[1], seen):
                return True
        return False

    def _scoped(self, fn: Function, name: str) -> Optional[Sym]:
        """Functions and classes defined in enclosing function scopes (closures), innermost first."""
        if fn.is_module:
            return None
        parts = fn.qualname.split(".")
        for i in range(len(parts), 0, -1):
            prefix = ".".join(parts[:i])
            if i < len(parts) and f"{fn.file}::{prefix}" in self.classes:
                continue        # class bodies are not enclosing scopes for their methods
            for kind, table in (("func", self.functions), ("class", self.classes)):
                k = f"{fn.file}::{prefix}.{name}"
                if k in table:
                    return (kind, k)
        return None

    def _value(self, value: Optional[ast.AST], fn: Function, depth: int) -> Optional[Sym]:
        """What a variable holds, from the expression assigned to it."""
        if value is None or depth > 3:
            return None
        if isinstance(value, LITERALS):
            return ("external", "built-in value")
        if isinstance(value, ast.Call):
            s = self.resolve(value.func, fn, depth + 1)
            if s and s[0] == "class":
                return ("instance", s[1])
            if s and s[0] == "external":
                return ("external", s[1])
            return None
        if isinstance(value, (ast.Name, ast.Attribute)):
            return self.resolve(value, fn, depth + 1)
        return None

    def resolve(self, expr: ast.AST, fn: Function, depth: int = 0) -> Optional[Sym]:
        if depth > 6:
            return None
        if isinstance(expr, ast.Name):
            n = expr.id
            s = self._scoped(fn, n)
            if s:
                return s
            if n in fn.assigns:
                vals = fn.assigns[n]
                if vals == [None] and n in fn.annotations:          # a parameter typed with a class or library type
                    a = self.resolve(fn.annotations[n], self._enclosing(fn), depth + 1)
                    if a and a[0] == "class":
                        return ("instance", a[1])
                    if a and a[0] == "external":
                        return a
                    return ("local", n)
                syms = {self._value(v, fn, depth) for v in vals}
                if len(syms) == 1 and None not in syms:
                    return syms.pop()
                return ("local", n)
            s = self.symbol(fn.file, n)
            if s and s[0] == "value":        # possibly defined in another module and imported here
                vfile, var = s[1].split("::", 1)
                return self._value(self.assigns[vfile][var], self.functions[f"{vfile}::{MODULE}"], depth) or s
            if s:
                return s
            if n in BUILTIN_NAMES:
                return ("external", "builtin")
            return None
        if isinstance(expr, ast.Attribute):
            attr = expr.attr
            if isinstance(expr.value, ast.Name) and expr.value.id in ("self", "cls") and fn.cls:
                m = self.method(fn.cls, attr)
                return ("func", m) if m else ("self_attr", attr)
            if isinstance(expr.value, ast.Call) and isinstance(expr.value.func, ast.Name) and expr.value.func.id == "super" and fn.cls:
                for b in self.classes[fn.cls].bases:
                    s = self.resolve(b, self.functions[f"{self.classes[fn.cls].file}::{MODULE}"], depth + 1)
                    if s and s[0] == "class":
                        m = self.method(s[1], attr)
                        if m:
                            return ("func", m)
                return ("external", "inherited from a library base class") if attr not in self.defined_names else None
            base = self.resolve(expr.value, fn, depth + 1)
            if not base:
                return None
            kind, val = base
            if kind == "module":
                s = self.symbol(val, attr)
                if s and s[0] == "value":
                    vfile, var = s[1].split("::", 1)
                    return self._value(self.assigns[vfile][var], self.functions[f"{vfile}::{MODULE}"], depth + 1) or s
                if s:
                    return s
                sub = self.module_file(f"{self.file_module.get(val, '')}.{attr}", fn.file)
                return ("module", sub) if sub else None
            if kind in ("class", "instance"):
                m = self.method(val, attr)
                if m:
                    return ("func", m)
                if attr not in self.defined_names:
                    return ("external", "attribute not defined in the repository")
                return None
            if kind == "external":
                return ("external", val)
            if kind == "self_attr" and fn.cls:       # self.client.get(...): what __init__ & co. assigned to self.client
                held = self._self_attr(fn.cls, val, depth + 1)
                if held and held[0] in ("instance", "class"):
                    m = self.method(held[1], attr)
                    if m:
                        return ("func", m)
                    return ("external", "attribute not defined in the repository") if attr not in self.method_names else None
                if held and held[0] == "external":
                    return held
            return None
        if isinstance(expr, ast.Call):           # the value a call returns: an instance of a class, or a library value
            s = self.resolve(expr.func, fn, depth + 1)
            if s and s[0] == "class":
                return ("instance", s[1])
            if s and s[0] == "external":
                return s
        return None

    def _self_attr(self, class_key: str, attr: str, depth: int) -> Optional[Sym]:
        vals = self.instance_attrs.get(class_key, {}).get(attr)
        if not vals or depth > 5:
            return None
        syms = {self._value(v, self.functions[k], depth) for v, k in vals}
        return syms.pop() if len(syms) == 1 and None not in syms else None

    def resolver(self, fn: Function) -> Callable[[ast.Call], Optional[ast.AST]]:
        def r(call: ast.Call):
            s = self.resolve(call.func, fn)
            return self.functions[s[1]].node if s and s[0] == "func" else None
        return r

    # ------------------------------------------------------------------ edges
    def _site(self, fn: Function, node: ast.AST, kind: str, target: ast.AST, ctx: Optional[Function] = None) -> CallSite:
        ctx = ctx or fn
        text = ast.unparse(target)[:120]
        site = CallSite(fn.key, fn.file, getattr(node, "lineno", fn.line), text, kind)
        s = self.resolve(target, ctx)
        name = text.rsplit(".", 1)[-1]
        if s and s[0] == "func":
            site.status, site.callee = "repo", s[1]
        elif s and s[0] == "class":
            init = self.method(s[1], "__init__")
            site.status, site.callee = "repo", init
            site.reason = "" if init else "constructor of a repository class without __init__"
        elif s and s[0] == "instance":
            call = self.method(s[1], "__call__")
            site.status, site.callee = ("repo", call) if call else ("unresolved", None)
            site.reason = "" if call else "calls an instance without __call__"
        elif s and s[0] == "external":
            site.status, site.reason = "external", s[1]
        elif s and s[0] == "module":
            site.status, site.reason = "external", "module object"
        elif s and s[0] == "local":
            site.reason = "higher-order call (a parameter or local variable)"
        else:
            if isinstance(target, ast.Name) and name not in self.defined_names:
                site.status, site.reason = "external", "no repository definition has this name"
            elif isinstance(target, ast.Name):
                site.reason = "unknown name"
            elif isinstance(target, ast.Attribute) and target.attr not in self.defined_names:
                site.status, site.reason = "external", "attribute not defined in the repository"
            elif isinstance(target, ast.Attribute) and target.attr not in self.method_names and self._object_base(target.value, ctx):
                # obj.f() on an object (not a module) dispatches to a method; no repository class has one named f
                site.status, site.reason = "external", "no repository method has this name"
            elif isinstance(target, ast.Attribute):
                site.reason = "dynamic attribute"
            else:
                site.reason = "computed callee"
            if site.status == "unresolved":
                site.candidates = sorted(k for k, f in self.functions.items() if f.name == name)[:8]
        return site

    def _object_base(self, base: ast.AST, ctx: Function) -> bool:
        """Is this expression certainly an object rather than a module (whose attributes could be plain functions)?"""
        if isinstance(base, (ast.Call, ast.Subscript, ast.Constant, ast.JoinedStr, ast.BinOp, ast.Dict, ast.List)):
            return True
        if isinstance(base, ast.Name):
            if base.id in ("self", "cls"):
                return True
            s = self.resolve(base, ctx)
            return bool(s) and s[0] in ("local", "instance", "self_attr")
        if isinstance(base, ast.Attribute):
            s = self.resolve(base, ctx)
            return s is None or s[0] in ("local", "instance", "self_attr")
        return False

    def _edges(self, fn: Function):
        node = fn.node
        enclosing = self._enclosing(fn)
        # The framework evaluates decorators and default arguments where the function is defined; the dependency and
        # decorator callables then run for every call of this function, so they are edges *from* it.
        if not fn.is_module:
            for d in node.decorator_list:
                tgt = d.func if isinstance(d, ast.Call) else d
                if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_DECORATORS):
                    self.calls.append(self._site(fn, d, "decorator", tgt, enclosing))
                self._scan(fn, d, enclosing, skip_top=d if not isinstance(d, ast.Call) else None)
            for dflt in list(node.args.defaults) + [k for k in node.args.kw_defaults if k is not None]:
                self._scan(fn, dflt, enclosing)
        self._scan(fn, ast.Module(body=node.body, type_ignores=[]), fn)

    def _enclosing(self, fn: Function) -> Function:
        if "." not in fn.qualname or fn.is_module:
            return self.functions[f"{fn.file}::{MODULE}"]
        parent = fn.qualname.rsplit(".", 1)[0]
        return self.functions.get(f"{fn.file}::{parent}") or self.functions[f"{fn.file}::{MODULE}"]

    def _scan(self, fn: Function, root: ast.AST, ctx: Function, skip_top=None):
        call_funcs, handled = set(), set()
        nodes = list(_walk_body([root]))
        for n in nodes:
            if isinstance(n, ast.Call):
                call_funcs.add(id(n.func))
                tgt = G.depends_target(n)
                if tgt is not None:
                    self.calls.append(self._site(fn, n, "dependency", tgt, ctx))
                    handled.add(id(tgt))
        attr_values = {id(n.value) for n in nodes if isinstance(n, ast.Attribute)}
        for n in nodes:
            if isinstance(n, ast.Call):
                f = n.func
                self.calls.append(self._site(fn, n, "call", f, ctx))
            elif isinstance(n, (ast.Name, ast.Attribute)) and isinstance(getattr(n, "ctx", None), ast.Load) and \
                    id(n) not in call_funcs and id(n) not in attr_values and id(n) not in handled and n is not skip_top:
                s = self.resolve(n, ctx)
                if s and s[0] in ("func", "class"):
                    site = self._site(fn, n, "reference", n, ctx)
                    if site.callee:
                        self.calls.append(site)

    # ------------------------------------------------------------------ entry points
    def _entry_points(self):
        http: Dict[str, EntryPoint] = {}
        router_of: Dict[str, Tuple[str, str]] = {}
        for f in self.index.funcs:
            if not f.route:
                continue
            key = f"{f.file}::{f.qualname}"
            if key not in self.functions:
                continue
            fn = self.functions[key]
            http[key] = EntryPoint(key, "http", f.file, fn.line, f.route.framework, list(f.route.methods), f.route.path,
                                   f"{'/'.join(f.route.methods) or 'ANY'} {f.route.path}")
            for d in fn.node.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_DECORATORS \
                        and isinstance(d.func.value, ast.Name):
                    router_of[key] = (f.file, d.func.value.id)
        # Registrations by call: add_url_rule / add_api_route / add_route, and Django class-based views.
        for path in sorted(self.trees):
            modfn = self.functions[f"{path}::{MODULE}"]
            for n in ast.walk(self.trees[path]):
                if not isinstance(n, ast.Call):
                    continue
                attr = n.func.attr if isinstance(n.func, ast.Attribute) else (n.func.id if isinstance(n.func, ast.Name) else "")
                view, rpath, fw = None, "", ""
                if attr in REGISTER_CALLS:
                    fw, pi, kws, vi = REGISTER_CALLS[attr]
                    view = next((k.value for k in n.keywords if k.arg in kws), None) or (n.args[vi] if len(n.args) > vi else None)
                    rpath = n.args[pi].value if len(n.args) > pi and isinstance(n.args[pi], ast.Constant) else ""
                elif attr in DJANGO_ROUTE_CALLS and path.endswith("urls.py") and len(n.args) >= 2:
                    fw, view = "django", n.args[1]
                    rpath = "/" + str(n.args[0].value).lstrip("^").rstrip("$") if isinstance(n.args[0], ast.Constant) else ""
                if view is None:
                    continue
                for key in self._view_functions(view, self._fn_at_node(path, n) or modfn):
                    if key not in http:
                        fn = self.functions[key]
                        methods = [fn.name.upper()] if fn.name in HTTP_VERBS else []
                        http[key] = EntryPoint(key, "http", fn.file, fn.line, fw, methods, rpath,
                                               f"{'/'.join(methods) or 'ANY'} {rpath}".strip())
        # Router-level dependencies (FastAPI APIRouter/FastAPI(dependencies=...), include_router(..., dependencies=...)).
        router_deps: Dict[Tuple[str, str], List[Tuple[ast.AST, Function]]] = {}
        for path in sorted(self.trees):
            modfn = self.functions[f"{path}::{MODULE}"]
            for name, val in self.assigns[path].items():
                if isinstance(val, ast.Call):
                    for dep in _dependencies_kw(val):
                        router_deps.setdefault((path, name), []).append((dep, modfn))
            for n in ast.walk(self.trees[path]):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "include_router" and n.args:
                    target = self.router_target(path, n.args[0])
                    if not target:
                        continue
                    extra = [(dep, modfn) for dep in _dependencies_kw(n)]
                    if isinstance(n.func.value, ast.Name):
                        extra += router_deps.get((path, n.func.value.id), [])
                    router_deps.setdefault(target, []).extend(extra)
        # Flask before_request hooks: entries of their own, and guards for the routes of the same app/blueprint.
        before: Dict[Tuple[str, str], List[Guard]] = {}
        for fn in sorted(self.functions.values(), key=lambda f: f.key):
            if fn.is_module:
                continue
            for d in fn.node.decorator_list:
                dd = G.dotted(d)
                if dd.split(".")[-1] in BEFORE_REQUEST and "." in dd:
                    obj = dd.split(".")[0]
                    enforced = G.denies(fn.node, self.resolver(fn))
                    g = Guard("before_request", fn.qualname, fn.file, fn.line, enforced,
                              f"{dd} hook {fn.qualname}() " + ("refuses unauthenticated requests" if enforced else "never refuses a request"))
                    before.setdefault((fn.file, obj), []).append(g)
                    if fn.key not in http:
                        http[fn.key] = EntryPoint(fn.key, "http", fn.file, fn.line, "flask", [], "*", "every request (before_request)")
                elif dd.split(".")[-1] in REQUEST_HOOKS and "." in dd and fn.key not in http:
                    http[fn.key] = EntryPoint(fn.key, "http", fn.file, fn.line, "", [], "*",
                                              f"any request ({REQUEST_HOOKS[dd.split('.')[-1]]} @{dd})")
        for key, ep in http.items():
            fn = self.functions[key]
            ep.guards = self._route_guards(fn)
            r = router_of.get(key)
            if r:
                for dep, ctx in router_deps.get(r, []):
                    g = self._dependency_guard(dep, ctx, "router_dependency")
                    ep.guards.append(Guard(g.kind, g.name, fn.file, fn.line, g.enforced, g.detail))
                    self.calls.append(self._site(fn, dep, "dependency", dep, ctx))
                ep.guards += before.get(r, [])
            self.entries.append(ep)
        # Internal entries: module import of every non-test file, CLI commands, tasks, receivers.
        for fn in sorted(self.functions.values(), key=lambda f: f.key):
            if fn.key in http:
                continue
            if is_test_path(fn.file):
                self.entries.append(EntryPoint(fn.key, "test", fn.file, fn.line, trigger="test runner"))
            elif fn.is_module:
                self.entries.append(EntryPoint(fn.key, "internal", fn.file, 1, trigger="module import"))
            else:
                dec = next((d for d in fn.decorators if INTERNAL_DECORATOR.search(d.split("(")[0])), None)
                if dec:
                    self.entries.append(EntryPoint(fn.key, "internal", fn.file, fn.line, trigger=f"@{dec.split('(')[0]}"))
        self.entries.sort(key=lambda e: ({"public": 0, "authenticated": 1, "internal": 2, "test": 3}[e.access], e.file, e.line, e.function))

    def router_target(self, path: str, expr: ast.AST) -> Optional[Tuple[str, str]]:
        """The (file, name) of the router or blueprint an expression in `path` refers to, following imports."""
        if isinstance(expr, ast.Name):
            sym = self.symbol(path, expr.id)
            if sym and sym[0] == "value":
                return tuple(sym[1].split("::", 1))
        elif isinstance(expr, ast.Attribute):
            b = self.resolve(expr.value, self.functions[f"{path}::{MODULE}"])
            if b and b[0] == "module":
                return b[1], expr.attr
        return None

    def _fn_at_node(self, path: str, node: ast.AST) -> Optional[Function]:
        return self.function_at(path, node.lineno)

    def _view_functions(self, view: ast.AST, ctx: Function) -> List[str]:
        """The repository functions a registered view runs: a function, or the HTTP-verb methods of a class-based view
        (`Cls.as_view(...)`, `Cls` itself)."""
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr in ("as_view", "as_asgi"):
            view = view.func.value
        s = self.resolve(view, ctx)
        if not s:
            return []
        if s[0] == "func":
            return [s[1]]
        if s[0] == "class":
            out = []
            for verb in sorted(HTTP_VERBS | {"dispatch_request", "dispatch"}):
                m = self.method(s[1], verb)
                if m and m not in out:
                    out.append(m)
            return out
        return []

    # ------------------------------------------------------------------ guards
    def _route_guards(self, fn: Function) -> List[Guard]:
        out: List[Guard] = []
        node = fn.node
        enclosing = self._enclosing(fn)
        for d in node.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_DECORATORS:
                for dep in _dependencies_kw(d):
                    out.append(self._dependency_guard(dep, enclosing, "route_dependency", d.lineno))
            elif G.is_auth_decorator(d):
                out.append(self._decorator_guard(d, enclosing))
            else:
                # A repository decorator with any name is a guard when its wrapper refuses requests *and* reads the
                # caller's credentials (a CSRF or rate-limit decorator refuses too, but is not authentication).
                s = self.resolve(d.func if isinstance(d, ast.Call) else d, enclosing)
                if s and s[0] == "func" and G.CREDENTIAL_CARRIER.search(ast.unparse(self.functions[s[1]].node)):
                    g = self._decorator_guard(d, enclosing)
                    if g.enforced:
                        out.append(g)
        defaults = [None] * (len(node.args.posonlyargs + node.args.args) - len(node.args.defaults)) + list(node.args.defaults) + \
            list(node.args.kw_defaults)
        for dflt in defaults:
            tgt = G.depends_target(dflt) if dflt is not None else None
            if tgt is not None:
                out.append(self._dependency_guard(tgt, enclosing, "dependency", dflt.lineno))
        for kind, st in G.inline_guards(node, self.resolver(fn)):
            if not self._credential_backed(fn, st.test):
                continue        # `if not user: 401` in a login handler checks submitted credentials, not a session
            out.append(Guard(kind, ast.unparse(st.test)[:80], fn.file, st.lineno, True,
                             f"the handler refuses the request when `{ast.unparse(st.test)[:60]}`"))
        for st in node.body[:8]:         # `p = security.require(request)`: an early call to a guard helper
            call = _statement_call(st)
            if call is None:
                continue
            s = self.resolve(call.func, fn)
            if s and s[0] == "func" and s[1] != fn.key:
                detail = self.guard_function(self.functions[s[1]])
                if detail:
                    out.append(Guard("inline_call", G.dotted(call.func), fn.file, st.lineno, True, detail))
        if fn.cls:                       # class-based views: auth mixins, Flask MethodView `decorators = [...]`
            ci = self.classes[fn.cls]
            for b in ci.bases:
                if AUTH_MIXINS.search(G.dotted(b)):
                    out.append(Guard("mixin", G.dotted(b), ci.file, ci.line, True, f"class {ci.name} inherits {G.dotted(b)}"))
            for st in ci.node.body:
                if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id in ("decorators", "method_decorators")
                                                      for t in st.targets) and isinstance(st.value, (ast.List, ast.Tuple)):
                    for d in st.value.elts:
                        if G.is_auth_decorator(d):
                            g = self._decorator_guard(d, self.functions[f"{ci.file}::{MODULE}"])
                            out.append(Guard("view_decorators", g.name, ci.file, st.lineno, g.enforced, g.detail))
        return out

    def guard_function(self, fn: Function, depth: int = 0) -> Optional[str]:
        """Is `fn` a helper that refuses callers without credentials, like `require(request, role)` raising 401/403 or
        `require_admin(request)` answering 404? Returns the evidence sentence, or None."""
        if fn.key in self._guard_cache:
            return self._guard_cache[fn.key]
        self._guard_cache[fn.key] = None          # recursion guard
        out = None
        for _kind, st in G.inline_guards(fn.node, self.resolver(fn), codes=G.HIDING_CODES):
            if self._credential_backed(fn, st.test):
                out = f"{fn.qualname}() ({fn.file}:{fn.line}) refuses the caller when `{ast.unparse(st.test)[:60]}`"
                break
        if out is None and depth < 2:
            for st in fn.node.body[:8]:
                call = _statement_call(st)
                s = self.resolve(call.func, fn) if call is not None else None
                if s and s[0] == "func" and s[1] != fn.key:
                    inner = self.guard_function(self.functions[s[1]], depth + 1)
                    if inner:
                        out = f"{fn.qualname}() calls {inner}"
                        break
        self._guard_cache[fn.key] = out
        return out

    def _credential_backed(self, fn: Function, test: ast.AST, depth: int = 0) -> bool:
        """Does an inline check test something that comes from the caller's credentials (cookie, header, session,
        token, the framework's current user), directly or through the variable it tests or the helper that set it?"""
        exprs = [test]
        a = fn.node.args
        positional = a.posonlyargs + a.args
        injected = {arg.arg for arg, d in zip(positional[len(positional) - len(a.defaults):], a.defaults) if G.depends_target(d) is not None}
        injected |= {arg.arg for arg, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None and G.depends_target(d) is not None}
        for n in ast.walk(test):
            if isinstance(n, ast.Name) and n.id in injected:
                return True     # a framework-injected dependency (Depends(current_user)): the caller's identity
            if isinstance(n, ast.Name) and n.id in fn.assigns:
                exprs += [v for v in fn.assigns[n.id] if v is not None]
        for e in exprs:
            if G.CREDENTIAL_CARRIER.search(ast.unparse(e)):
                return True
            if depth < 2:
                for c in ast.walk(e):
                    if isinstance(c, ast.Call):
                        s = self.resolve(c.func, fn)
                        if s and s[0] == "func":
                            body = self.functions[s[1]].node
                            if G.CREDENTIAL_CARRIER.search(ast.unparse(body)):
                                return True
        return False

    def _decorator_guard(self, d: ast.AST, ctx: Function) -> Guard:
        name = G.dotted(d)
        s = self.resolve(d.func if isinstance(d, ast.Call) else d, ctx)
        if s and s[0] == "func":
            target = self.functions[s[1]]
            r = self.resolver(target)
            enforced = any(G.denies(n, r) for n in ast.walk(target.node) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
            return Guard("decorator", name, ctx.file, d.lineno, enforced,
                         f"@{name} ({target.file}:{target.line}) " + ("refuses unauthenticated requests" if enforced
                                                                       else "is declared but never refuses a request"))
        return Guard("decorator", name, ctx.file, d.lineno, True, f"@{name}: an authentication decorator from outside the repository")

    def _dependency_guard(self, target: ast.AST, ctx: Function, kind: str, line: int = 0, depth: int = 0) -> Guard:
        name = G.dotted(target) or ast.unparse(target)[:60]
        line = line or getattr(target, "lineno", 0)
        assigned = self._assigned(target, ctx)
        s = self.resolve(target, ctx)
        if s and s[0] in ("func", "class", "instance"):
            fkey = s[1] if s[0] == "func" else (self.method(s[1], "__call__") or self.method(s[1], "__init__"))
            if s[0] in ("class", "instance") and fkey is None:
                ci = self.classes[s[1]]
                if any(G.dotted(b).split(".")[-1] in G.SECURITY_SCHEMES for b in ci.bases):
                    return Guard(kind, name, ctx.file, line, True, f"{name} is a security scheme that refuses missing credentials")
            if fkey:
                f2 = self.functions[fkey]
                if G.denies(f2.node, self.resolver(f2)):
                    return Guard(kind, name, ctx.file, line, True, f"{f2.qualname}() refuses unauthenticated requests")
                if depth < 3:
                    a = f2.node.args
                    for dflt in list(a.defaults) + [k for k in a.kw_defaults if k is not None]:
                        sub = G.depends_target(dflt)
                        if sub is not None:
                            g = self._dependency_guard(sub, f2, kind, line, depth + 1)
                            if g.enforced:
                                return Guard(kind, name, ctx.file, line, True, f"{f2.qualname}() depends on {g.name}: {g.detail}")
                return Guard(kind, name, ctx.file, line, False, f"{f2.qualname}() is declared as a dependency but never refuses a request")
        if s is None or s[0] in ("external", "value"):
            node = target if isinstance(target, ast.Call) else assigned
            if isinstance(node, ast.Call):
                e = G.security_scheme_enforces(node)
                if e is not None:
                    return Guard(kind, name, ctx.file, line, e, f"{ast.unparse(node)[:60]} " + (
                        "refuses requests without credentials" if e else "lets requests without credentials through (auto_error=False)"))
        last = name.split(".")[-1]
        enforced = bool(G.AUTH_DEPENDENCY_NAME.search(last))
        return Guard(kind, name, ctx.file, line, enforced, f"{name} is defined outside the repository; " + (
            "its name says it authenticates" if enforced else "nothing says it authenticates"))

    def _assigned(self, target: ast.AST, ctx: Function) -> Optional[ast.AST]:
        """The module-level expression a name (or module.attr) was assigned, following imports."""
        sym = None
        if isinstance(target, ast.Name):
            sym = self.symbol(ctx.file, target.id)
        elif isinstance(target, ast.Attribute):
            base = self.resolve(target.value, ctx)
            if base and base[0] == "module":
                sym = self.symbol(base[1], target.attr)
        if sym and sym[0] == "value":
            file, var = sym[1].split("::", 1)
            return self.assigns[file].get(var)
        return None

    # ------------------------------------------------------------------ queries
    def function_at(self, file: str, line: int) -> Optional[Function]:
        """The innermost function containing a line (decorator lines belong to the function they decorate); the module
        pseudo-function for module-level code; None for files that are not part of the model."""
        best = None
        for fn in self.by_file.get(file, []):
            if fn.is_module:
                continue
            if fn.start <= line <= fn.end_line and (best is None or fn.start >= best.start):
                best = fn
        return best or self.functions.get(f"{file}::{MODULE}")

    def entries_by_function(self) -> Dict[str, List[EntryPoint]]:
        out: Dict[str, List[EntryPoint]] = {}
        for e in self.entries:
            out.setdefault(e.function, []).append(e)
        return out

    def mentions(self, name: str, exclude: Optional[Function] = None, include_tests: bool = True) -> List[Tuple[str, int]]:
        """Every place outside `exclude` that mentions `name` as an identifier or a whole string, in any file (Python
        or not: a Procfile `app:create_app`, a setup.cfg entry point). Used to prove a function is never referenced."""
        out = []
        word = re.compile(rf"(?<![\w]){re.escape(name)}(?![\w])")
        for path in sorted(self.all_texts):
            if not include_tests and is_test_path(path):
                continue
            text = self.all_texts[path]
            if name not in text:
                continue
            for i, ln in enumerate(text.splitlines(), 1):
                if exclude is not None and path == exclude.file and exclude.start <= i <= exclude.end_line:
                    continue
                if word.search(ln):
                    out.append((path, i))
        return out

    def stats(self) -> Dict:
        sites = [c for c in self.calls if c.kind == "call"]
        reasons: Dict[str, int] = {}
        for c in sites:
            if c.status == "unresolved":
                reasons[c.reason] = reasons.get(c.reason, 0) + 1
        n = len(sites)
        resolved = sum(1 for c in sites if c.status != "unresolved")
        return {"files": len(self.trees), "functions": sum(1 for f in self.functions.values() if not f.is_module),
                "classes": len(self.classes), "call_sites": n, "resolved": resolved,
                "to_repository": sum(1 for c in sites if c.status == "repo"),
                "external": sum(1 for c in sites if c.status == "external"),
                "resolution_rate": round(resolved / n, 4) if n else 1.0, "unresolved_reasons": dict(sorted(reasons.items())),
                "entry_points": {k: sum(1 for e in self.entries if e.access == k) for k in ("public", "authenticated", "internal", "test")},
                "parse_errors": len(self.index.errors)}


def program_of(index: PyIndex) -> Program:
    """The program model of an index, built once and shared by everything that reads it."""
    pm = getattr(index, "_program", None)
    if pm is None:
        pm = index._program = Program(index.texts, index=index)
    return pm


def _statement_call(st: ast.AST) -> Optional[ast.Call]:
    """The call a simple statement makes: `f(x)`, `p = f(x)`, `p: T = f(x)`, `await f(x)`."""
    v = st.value if isinstance(st, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
    if isinstance(v, ast.Await):
        v = v.value
    return v if isinstance(v, ast.Call) else None


def _dependencies_kw(call: ast.Call) -> Iterable[ast.AST]:
    for k in call.keywords:
        if k.arg == "dependencies" and isinstance(k.value, (ast.List, ast.Tuple)):
            for e in k.value.elts:
                t = G.depends_target(e)
                if t is not None:
                    yield t


def _walk_body(nodes):
    """Walk statements without entering nested function or class bodies (they are functions of their own). Class
    bodies at this level *are* walked: their statements run where the class is defined."""
    stack = list(reversed(list(nodes)))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue        # a lambda's body stays with the function that defines it (conservative)
        children = list(ast.iter_child_nodes(n))
        if isinstance(n, ast.ClassDef):
            children = [c for c in children if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef))]
        stack.extend(reversed(children))
