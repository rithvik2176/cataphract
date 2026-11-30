"""Python code index (AST) and inter-procedural taint tracer.

Builds: functions, classes, imports, HTTP routes (FastAPI/Starlette/Flask/Django),
and traces request-controlled data (route parameters, request.args/form/json/...)
through assignments, string building and calls (depth-limited) into security sinks.
Every trace step references a real file/line taken from the AST.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

HTTP_VERBS = {"get", "post", "put", "delete", "patch", "head", "options"}
NON_SOURCE_ANN = re.compile(r"\b(Request|Response|BackgroundTasks|Session|AsyncSession|WebSocket|HTTPConnection|Connection)\b")
REQ_SOURCES = {"args", "form", "values", "json", "files", "cookies", "headers", "GET", "POST", "COOKIES", "META",
               "query_params", "path_params", "data", "body", "params", "query"}

SANITIZERS_ALL = {"int", "float", "bool", "len", "UUID", "abs", "round", "hash", "id"}
SANITIZERS = {
    "xss": {"escape", "html.escape", "markupsafe.escape", "bleach.clean", "cgi.escape", "quote", "quote_plus", "urlencode",
            "json.dumps", "tojson", "sanitize", "strip_tags"},
    "cmdi": {"shlex.quote", "quote", "pipes.quote"},
    "path": {"os.path.basename", "basename", "secure_filename", "werkzeug.utils.secure_filename"},
    "redirect": {"url_for", "reverse", "is_safe_url", "url_has_allowed_host_and_scheme"},
    "sqli": set(),
}
# Validator functions used as guards:  x if is_safe_url(x) else "/"
GUARD_RX = re.compile(r"(?:^|[._])(?:is_)?(?:safe|valid|allowed|permitted|trusted)\w*$|url_has_allowed_host_and_scheme|is_safe_url", re.I)
GUARD_CLASSES = {"redirect": re.compile(r"redirect|url|host|next", re.I), "path": re.compile(r"path|file|name", re.I)}
CLEAN_RESULT_CALLS = {"execute", "executemany", "fetchall", "fetchone", "fetchmany", "query", "first", "all", "commit",
                      "connect", "cursor", "count", "exists"}

SINKS = {
    # class: [(callable name suffixes, argument selector)]
    "sqli": {"execute", "executemany", "executescript", "raw", "extra", "read_sql", "read_sql_query", "text", "mogrify"},
    "cmdi": {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
             "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput", "popen", "system"},
    "code": {"eval", "exec", "compile"},
    "path": {"open", "io.open", "send_file", "FileResponse", "os.remove", "os.unlink", "shutil.rmtree", "read_text", "read_bytes",
             "write_text", "write_bytes", "codecs.open", "aiofiles.open"},
    "redirect": {"RedirectResponse", "redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect"},
    "xss": {"HTMLResponse", "Markup", "make_response", "HttpResponse", "mark_safe"},
    "ssti": {"render_template_string", "Template", "from_string", "jinja2.Template"},
    "deser": {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "yaml.load", "yaml.unsafe_load", "jsonpickle.decode",
              "dill.loads", "shelve.open"},
}
SINK_LOOKUP: Dict[str, str] = {}
for _cls, names in SINKS.items():
    for _n in names:
        SINK_LOOKUP[_n] = _cls


def dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func) + "()"
    return ""


@dataclass
class Route:
    methods: List[str]
    path: str
    framework: str
    regex: str


@dataclass
class Func:
    name: str
    qualname: str
    file: str
    line: int
    end_line: int
    params: List[str]
    node: ast.AST
    route: Optional[Route] = None
    source_params: Dict[str, str] = field(default_factory=dict)  # param -> request label
    decorators: List[str] = field(default_factory=list)

    def summary(self):
        return {"name": self.qualname, "file": self.file, "line": self.line, "end_line": self.end_line,
                "route": self.route.__dict__ if self.route else None, "decorators": self.decorators[:6]}


@dataclass
class SinkHit:
    vclass: str
    file: str
    line: int
    sink: str
    code: str
    labels: List[str]
    origin: str          # "request" (route-bound user input) | "function_param" (static potential)
    function: str
    route: Optional[Dict]
    steps: List[Dict]
    call_pos: Tuple[int, int, int, int]
    arg_pos: Optional[Tuple[int, int, int, int]]
    via_call: Optional[str] = None

    def to_dict(self):
        d = dict(self.__dict__)
        return d


def route_regex(path: str) -> str:
    rx = re.escape(path)
    rx = re.sub(r"\\\{[^}]*?:path\\\}", r".+", rx)
    rx = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", rx)
    rx = re.sub(r"<(?:[a-z]+:)?[^>]+>", r"[^/]+", rx)
    rx = re.sub(r"\\<(?:[a-z]+:)?[^>]+?\\>", r"[^/]+", rx)
    return "^" + rx.rstrip("/") + "/?$"


class PyIndex:
    def __init__(self, texts: Dict[str, str]):
        self.texts = {p: t for p, t in texts.items() if p.endswith(".py")}
        self.trees: Dict[str, ast.AST] = {}
        self.funcs: List[Func] = []
        self.by_name: Dict[str, List[Func]] = {}
        self.imports: Dict[str, Dict[str, str]] = {}  # file -> local name -> module.qual
        self.app_objects: List[Dict] = []  # FastAPI()/Flask() instances (for test generation)
        self.errors: List[str] = []
        for path, text in self.texts.items():
            try:
                tree = ast.parse(text, filename=path)
            except (SyntaxError, ValueError) as e:
                self.errors.append(f"{path}: {e}")
                continue
            self.trees[path] = tree
            self._index(path, tree)
        self._django_urls()

    # ------------------------------------------------------------------ index
    def _index(self, path: str, tree: ast.AST):
        imps = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    imps[a.asname or a.name] = f"{node.module}.{a.name}"
            elif isinstance(node, ast.Import):
                for a in node.names:
                    imps[a.asname or a.name.split(".")[0]] = a.name
        self.imports[path] = imps
        for node in tree.body if hasattr(tree, "body") else []:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                fn = dotted(node.value.func)
                if fn.split(".")[-1] in ("FastAPI", "Flask", "Starlette", "APIRouter", "Blueprint") and node.targets and isinstance(node.targets[0], ast.Name):
                    self.app_objects.append({"file": path, "var": node.targets[0].id, "kind": fn.split(".")[-1], "line": node.lineno})

        def visit(body, prefix=""):
            for n in body:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._add_func(path, n, prefix)
                    visit(n.body, prefix + n.name + ".")
                elif isinstance(n, ast.ClassDef):
                    visit(n.body, prefix + n.name + ".")
        visit(getattr(tree, "body", []))

    def _add_func(self, path, n, prefix):
        params = [a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs]
        f = Func(n.name, prefix + n.name, path, n.lineno, getattr(n, "end_lineno", n.lineno), params, n,
                 decorators=[ast.get_source_segment(self.texts[path], d) or dotted(d) for d in n.decorator_list])
        for d in n.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
                attr = d.func.attr
                if attr in HTTP_VERBS | {"route", "api_route", "websocket"} and d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
                    methods = [attr.upper()] if attr in HTTP_VERBS else ["GET"]
                    for kw in d.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            methods = [e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant)]
                    fw = "flask" if attr == "route" else "fastapi"
                    rp = d.args[0].value
                    f.route = Route(methods, rp, fw, route_regex(rp))
        if f.route:
            f.source_params = self._route_params(n, f.route)
        self.funcs.append(f)
        self.by_name.setdefault(n.name, []).append(f)

    def _route_params(self, n, route: Route) -> Dict[str, str]:
        out = {}
        args = n.args.posonlyargs + n.args.args + n.args.kwonlyargs
        defaults = [None] * (len(n.args.posonlyargs + n.args.args) - len(n.args.defaults)) + list(n.args.defaults) + list(n.args.kw_defaults)
        for a, dflt in zip(args, defaults):
            if a.arg in ("self", "cls", "request", "req"):
                continue
            ann = ast.unparse(a.annotation) if a.annotation is not None else ""
            if NON_SOURCE_ANN.search(ann):
                continue
            dsrc = ast.unparse(dflt) if dflt is not None else ""
            if "Depends(" in dsrc or "Security(" in dsrc:
                continue
            alias = re.search(r"alias\s*=\s*['\"]([^'\"]+)", dsrc)
            out[a.arg] = alias.group(1) if alias else a.arg
        return out

    def _django_urls(self):
        for path, tree in self.trees.items():
            if not path.endswith("urls.py"):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and dotted(node.func) in ("path", "re_path", "url") and len(node.args) >= 2:
                    pat, view = node.args[0], node.args[1]
                    if isinstance(pat, ast.Constant) and isinstance(pat.value, str):
                        name = dotted(view).split(".")[-1].replace("()", "")
                        for f in self.by_name.get(name, []):
                            if f.route is None:
                                rp = "/" + pat.value.lstrip("^").rstrip("$")
                                f.route = Route(["GET", "POST"], rp, "django", route_regex(rp))
                                f.source_params = {p: p for p in f.params[1:]}

    def routes(self) -> List[Dict]:
        return [{"methods": f.route.methods, "path": f.route.path, "handler": f.qualname, "file": f.file, "line": f.line,
                 "params": list(f.source_params.values()), "framework": f.route.framework} for f in self.funcs if f.route]

    def find_route(self, url_path: str, method: Optional[str] = None) -> List[Func]:
        url_path = url_path.rstrip("/") or "/"
        hits = []
        for f in self.funcs:
            if f.route and re.match(f.route.regex, url_path):
                if method is None or method.upper() in f.route.methods or not f.route.methods:
                    hits.append(f)
        return hits

    def resolve_call(self, path: str, call: ast.Call) -> Optional[Func]:
        if isinstance(call.func, ast.Name):
            name = call.func.id
            local = [f for f in self.by_name.get(name, []) if f.file == path and "." not in f.qualname]
            if local:
                return local[0]
            mod = self.imports.get(path, {}).get(name)
            if mod:
                cands = [f for f in self.by_name.get(name, []) if f.file.replace("/", ".").removesuffix(".py").endswith(mod.rsplit(".", 1)[0].split(".")[-1])]
                return cands[0] if cands else None
        return None

    # ------------------------------------------------------------------ taint
    def trace_all(self) -> List[SinkHit]:
        hits: List[SinkHit] = []
        seen = set()
        for f in self.funcs:
            if f.route:
                env = {}
                for p, label in f.source_params.items():
                    env[p] = ({label: frozenset()}, [self._step(f.file, f.line, f"Request parameter '{label}' enters handler {f.qualname}()")])
                hits += _Tracer(self, f, env, "request", 0, f).run()
        for f in self.funcs:  # static potential: helper functions building sinks from their parameters
            if f.route or f.name.startswith("test"):
                continue
            env = {p: ({f"param:{p}": frozenset()}, [self._step(f.file, f.line, f"Parameter '{p}' of {f.qualname}()")])
                   for p in f.params if p not in ("self", "cls")}
            hits += _Tracer(self, f, env, "function_param", 0, None).run()
        out = []
        for h in hits:
            # One request hit per (sink, route): routes sharing a helper (one query() used by many handlers) are separate
            # findings with separate fix sites, so they must not collapse into whichever route was traced first.
            entry = (h.route or {}).get("path") or h.function if h.origin == "request" else None
            k = (h.vclass, h.file, h.line, h.origin == "request", entry)
            if k in seen:
                continue
            seen.add(k)
            out.append(h)
        # prefer request-origin hits over function_param duplicates at the same location
        req_locs = {(h.vclass, h.file, h.line) for h in out if h.origin == "request"}
        return [h for h in out if h.origin == "request" or (h.vclass, h.file, h.line) not in req_locs]

    def _step(self, file, line, note):
        lines = self.texts.get(file, "").splitlines()
        code = lines[line - 1].strip() if 0 < line <= len(lines) else ""
        return {"file": file, "line": line, "code": code[:240], "note": note}


Taint = Tuple[Dict[str, frozenset], List[Dict]]


class _Tracer:
    def __init__(self, idx: PyIndex, func: Func, env: Dict[str, Taint], origin: str, depth: int, route_func: Optional[Func],
                 via: Optional[str] = None):
        self.idx, self.f, self.env, self.origin, self.depth = idx, func, dict(env), origin, depth
        self.route_func, self.via = route_func, via
        self.hits: List[SinkHit] = []
        self.path = func.file

    def run(self) -> List[SinkHit]:
        self._block(self.f.node.body)
        return self.hits

    # --- taint of expressions
    def t(self, e) -> Taint:
        if e is None:
            return {}, []
        if isinstance(e, ast.Name):
            return self.env.get(e.id, ({}, []))
        if isinstance(e, ast.Constant):
            return {}, []
        if isinstance(e, ast.JoinedStr):
            return self._union([v.value for v in e.values if isinstance(v, ast.FormattedValue)])
        if isinstance(e, ast.FormattedValue):
            return self.t(e.value)
        if isinstance(e, (ast.BinOp,)):
            return self._union([e.left, e.right])
        if isinstance(e, ast.BoolOp):
            return self._union(e.values)
        if isinstance(e, ast.IfExp):
            labels, steps = self._union([e.body, e.orelse])
            guard = e.test.operand if isinstance(e.test, ast.UnaryOp) and isinstance(e.test.op, ast.Not) else e.test
            negated = guard is not e.test
            if labels and isinstance(guard, ast.Call) and GUARD_RX.search(dotted(guard.func)):
                guarded = {ast.dump(a) for a in guard.args}
                kept = e.orelse if negated else e.body      # branch taken when the guard passes
                other = e.body if negated else e.orelse
                if ast.dump(kept) in guarded and not self.t(other)[0]:
                    vcls = {c for c, rx in GUARD_CLASSES.items() if rx.search(dotted(guard.func))} or {"redirect", "path"}
                    return ({k: v | frozenset(vcls) for k, v in labels.items()},
                            steps + [self.idx._step(self.path, e.lineno, f"Validated by {dotted(guard.func)}() before use")])
            return labels, steps
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return self._union(e.elts)
        if isinstance(e, ast.Dict):
            return self._union([v for v in e.values if v is not None])
        if isinstance(e, ast.Compare):
            return {}, []
        if isinstance(e, ast.Subscript):
            src = self._request_source(e)
            if src:
                return src
            return self.t(e.value)
        if isinstance(e, ast.Attribute):
            src = self._request_source(e)
            if src:
                return src
            return self.t(e.value)
        if isinstance(e, ast.Call):
            return self._call_taint(e)
        if isinstance(e, ast.Await):
            return self.t(e.value)
        return {}, []

    def _union(self, exprs) -> Taint:
        labels: Dict[str, frozenset] = {}
        steps: List[Dict] = []
        best = (-1, -1)
        for x in exprs:
            l, s = self.t(x)
            for k, v in l.items():
                labels[k] = labels[k] & v if k in labels else v
            if l:
                # prefer the trace of the operand that is *least* sanitised (the one that matters)
                score = (sum(1 for v in l.values() if not v), len(s))
                if score > best:
                    best, steps = score, s
        return labels, steps

    def _request_source(self, e) -> Optional[Taint]:
        """request.args['x'], request.args.get('x'), request.json, request.GET.get('x')..."""
        node, key = e, None
        if isinstance(e, ast.Subscript) and isinstance(e.slice, ast.Constant):
            key, node = str(e.slice.value), e.value
        chain = dotted(node)
        parts = chain.split(".")
        if len(parts) >= 2 and parts[0] in ("request", "req", "self.request") and parts[1] in REQ_SOURCES:
            label = key or parts[1]
            return ({label: frozenset()}, [self.idx._step(self.path, e.lineno, f"Untrusted input request.{parts[1]}[{label!r}]")])
        return None

    def _call_taint(self, c: ast.Call) -> Taint:
        name = dotted(c.func)
        short = name.split(".")[-1]
        # request.args.get('x') style sources
        if isinstance(c.func, ast.Attribute) and c.func.attr in ("get", "getlist", "get_json") :
            chain = dotted(c.func.value).split(".")
            if (len(chain) >= 2 and chain[0] in ("request", "req") and chain[1] in REQ_SOURCES) or (c.func.attr == "get_json" and chain[0] in ("request", "req")):
                key = c.args[0].value if c.args and isinstance(c.args[0], ast.Constant) else (chain[1] if len(chain) > 1 else "json")
                return ({str(key): frozenset()}, [self.idx._step(self.path, c.lineno, f"Untrusted input {name}({key!r})")])
        if short in SANITIZERS_ALL:
            return {}, []
        for vcls, names in SANITIZERS.items():
            if name in names or short in names:
                labels, steps = self._union(c.args)
                return ({k: v | {vcls} for k, v in labels.items()},
                        steps + ([self.idx._step(self.path, c.lineno, f"Sanitised for {vcls} by {name}()")] if labels else []))
        callee = self.idx.resolve_call(self.path, c)
        if short in CLEAN_RESULT_CALLS:
            # The call itself may be a sink; its *result* (cursor/rows) is not request-controlled. A project function
            # with one of these names (a `query()` / `execute()` helper wrapping the driver) is still followed, so a
            # tainted SQL string passed to it reaches the real sink inside.
            if callee and self.depth < 2:
                labels, _ = self._union(list(c.args) + [k.value for k in c.keywords])
                if labels:
                    self._descend(callee, c)
            return {}, []
        args = list(c.args) + [k.value for k in c.keywords]
        if isinstance(c.func, ast.Attribute):
            args.append(c.func.value)  # method on tainted object, e.g. "...".format(x), x.strip()
        labels, steps = self._union(args)
        if callee and labels and self.depth < 2:
            self._descend(callee, c)
        if labels:
            steps = steps + [self.idx._step(self.path, c.lineno, f"Flows through {name}()")]
        return labels, steps

    def _descend(self, callee: Func, c: ast.Call):
        env = {}
        params = [p for p in callee.params if p not in ("self", "cls")]
        for p, a in zip(params, c.args):
            l, s = self.t(a)
            if l:
                env[p] = (l, s + [self.idx._step(self.path, c.lineno, f"Passed to {callee.qualname}() as '{p}'"),
                                  self.idx._step(callee.file, callee.line, f"Enters {callee.qualname}({p})")])
        for k in c.keywords:
            if k.arg in params:
                l, s = self.t(k.value)
                if l:
                    env[k.arg] = (l, s + [self.idx._step(self.path, c.lineno, f"Passed to {callee.qualname}() as '{k.arg}'")])
        if env:
            sub = _Tracer(self.idx, callee, env, self.origin, self.depth + 1, self.route_func, via=f"{self.path}:{c.lineno}")
            self.hits += sub.run()

    # --- statements
    def _block(self, body):
        for st in body:
            self._stmt(st)

    def _assign_target(self, tgt, taint: Taint, line: int):
        labels, steps = taint
        if isinstance(tgt, ast.Name):
            if labels:
                self.env[tgt.id] = (labels, steps + [self.idx._step(self.path, line, f"Assigned to '{tgt.id}'")])
            else:
                self.env.pop(tgt.id, None)
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for t in tgt.elts:
                self._assign_target(t, taint, line)

    def _calls(self, *exprs):
        """Calls inside expressions, not descending into nested functions/lambdas."""
        stack = [e for e in exprs if e is not None]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(n, ast.Call):
                yield n
            stack.extend(ast.iter_child_nodes(n))

    def _scan_calls(self, *exprs):
        for c in self._calls(*exprs):
            self._check_sink(c)
            if self.depth < 2 and self.idx.resolve_call(self.path, c) is not None:
                self._call_taint(c)  # descends into repo functions receiving tainted args

    def _stmt(self, st):
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(st, (ast.For, ast.AsyncFor)):
            self._scan_calls(st.iter)
        elif isinstance(st, (ast.If, ast.While)):
            self._scan_calls(st.test)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            self._scan_calls(*[i.context_expr for i in st.items])
        elif not isinstance(st, ast.Try):
            self._scan_calls(st)
        if isinstance(st, ast.Assign):
            tv = self.t(st.value)
            for tgt in st.targets:
                self._assign_target(tgt, tv, st.lineno)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self._assign_target(st.target, self.t(st.value), st.lineno)
        elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
            a, b = self.env.get(st.target.id, ({}, [])), self.t(st.value)
            labels = dict(a[0]); labels.update(b[0])
            if labels:
                self.env[st.target.id] = (labels, (b[1] or a[1]) + [self.idx._step(self.path, st.lineno, f"Appended to '{st.target.id}'")])
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            self._assign_target(st.target, self.t(st.iter), st.lineno)
            self._block(st.body); self._block(st.orelse)
        elif isinstance(st, (ast.If, ast.While)):
            self._block(st.body); self._block(st.orelse)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for it in st.items:
                if it.optional_vars is not None:
                    self._assign_target(it.optional_vars, self.t(it.context_expr), st.lineno)
            self._block(st.body)
        elif isinstance(st, ast.Try):
            self._block(st.body)
            for h in st.handlers:
                self._block(h.body)
            self._block(st.orelse); self._block(st.finalbody)
        elif isinstance(st, ast.Return) and st.value is not None and self.f.route and self.f.route.framework in ("flask", "django"):
            labels, steps = self.t(st.value)
            if labels and isinstance(st.value, (ast.JoinedStr, ast.BinOp)) and self._unsanitized(labels, "xss"):
                self._hit("xss", st.value, "return <html string>", labels, steps, st.value, st.value)

    def _unsanitized(self, labels: Dict[str, frozenset], vcls: str) -> Dict[str, frozenset]:
        return {k: v for k, v in labels.items() if vcls not in v}

    def _check_sink(self, c: ast.Call):
        name = dotted(c.func)
        short = name.split(".")[-1]
        vcls = SINK_LOOKUP.get(name) or SINK_LOOKUP.get(short)
        if not vcls:
            return
        if vcls == "sqli" and short == "text" and "sqlalchemy" not in str(self.idx.imports.get(self.path, {}).values()):
            return
        if vcls == "ssti" and short == "Template" and "jinja2" not in str(self.idx.imports.get(self.path, {}).values()) and name != "jinja2.Template":
            return
        if vcls == "path" and short in ("read_text", "read_bytes", "write_text", "write_bytes"):
            arg = c.func.value if isinstance(c.func, ast.Attribute) else None
        else:
            arg = c.args[0] if c.args else next((k.value for k in c.keywords if k.arg in ("content", "url", "sql", "statement", "source", "args", "file", "path")), None)
        if arg is None or isinstance(arg, ast.Constant):
            return
        if vcls == "cmdi" and short not in ("system", "popen", "getoutput", "getstatusoutput"):
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords)
            if not shell and isinstance(arg, (ast.List, ast.Tuple)):
                return
        if vcls == "deser" and short == "load" and name.startswith("yaml"):
            if any(k.arg == "Loader" and "Safe" in dotted(k.value) for k in c.keywords):
                return
        if vcls == "xss" and short == "make_response":
            pass
        labels, steps = self.t(arg)
        labels = self._unsanitized(labels, vcls)
        if labels:
            self._hit(vcls, c, name, labels, steps, c, arg)

    def _hit(self, vcls, node, sink, labels, steps, call, arg):
        line = node.lineno
        rf = self.route_func
        self.hits.append(SinkHit(
            vclass=vcls, file=self.path, line=line, sink=sink,
            code=self.idx._step(self.path, line, "")["code"], labels=sorted(labels), origin=self.origin,
            function=self.f.qualname, route=(rf.route.__dict__ | {"handler": rf.qualname, "file": rf.file, "line": rf.line}) if rf and rf.route else None,
            steps=steps + [self.idx._step(self.path, line, f"Reaches {vcls} sink {sink}()")],
            call_pos=(call.lineno, call.col_offset, call.end_lineno, call.end_col_offset),
            arg_pos=(arg.lineno, arg.col_offset, arg.end_lineno, arg.end_col_offset) if arg is not None else None,
            via_call=self.via))
