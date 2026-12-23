"""Python checks that need the syntax tree: the same weaknesses as rules in sast.py, written in ways one line can't show.

A pattern sees `CORS(app, supports_credentials=True)`; it does not see an origin read into a variable, stored in a header
three lines later and never compared with anything. These follow the value inside one function (and, for keys, to where
the module or a parameter default defines it). They report under the rule that names the weakness, so a finding both
engines see is one finding.

  error-detail-in-response               a stack trace returned to the client, unless a debug setting guards it
  cors-any-origin-with-credentials-py    the request's Origin copied into the response together with credentials
  cookie-flags-disabled                  a session cookie set without HttpOnly
  jwt-alg-none                           hand-written verification that accepts a token whose algorithm is "none"
  mass-assignment                        a loop that copies every field the client sent onto a record
  plaintext-password-compare             a stored password compared with the submitted one
  upload-any-type                        an upload stored under the client's file name, with nothing checking its type
  named-signing-key                      a literal used as the key of hmac or jwt, whatever it is called, or used when the setting is missing
"""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterable, List, Optional, Set

from .guards import dotted
from .sast import PY, RULE_BY_ID, SUPPRESS, TEST_PATH, Rule, finding

ERROR_DETAIL = Rule(
    "error-detail-in-response", "Stack trace returned to the client", PY, "", "medium", "CWE-209", "exceptional", "debug",
    "Stack traces show file paths, library versions, queries and sometimes values, which make other weaknesses easier to find and use.",
    "Log the exception with a request id on the server and return a generic message that carries only that id.",
    "log.exception('request %s failed', rid)\nreturn JSONResponse({'error': 'internal', 'request_id': rid}, 500)", confidence="firm")
UPLOAD_ANY_TYPE = Rule(
    "upload-any-type", "Uploaded file kept under the client's name without checking its type", PY, "", "high", "CWE-434", "design", "upload",
    "Whatever the client sends is kept with the name and extension it chose. An .html or .svg file served back from the site runs its "
    "scripts there; served by a server that runs files, it can be a program.",
    "Allow-list the extensions and check the content (for images, open them with an image library), store under a name you generate, and serve "
    "uploads from another domain or with Content-Disposition: attachment.",
    "ext = Path(f.filename).suffix.lower()\nif ext not in {'.png', '.jpg'}:\n    abort(400)\nname = f'{uuid4().hex}{ext}'", confidence="firm")
RULES = [ERROR_DETAIL, UPLOAD_ANY_TYPE]

_RESPONSE = re.compile(r"(?:Response|jsonify|HTTPException|make_response|abort|render_template)$")
_HANDLER = re.compile(r"\.(?:exception_handler|errorhandler|app_errorhandler|route|get|post|put|patch|delete)$")
_SESSION_COOKIE = re.compile(r"sess|(?:^|[_-])sid$|auth|token|jwt|remember|login", re.I)
_CSRF = re.compile(r"csrf|xsrf", re.I)
_PASSWORD = {"password", "passwd", "pwd"}
_NOT_A_KEY = re.compile(r"example|placeholder|your[-_ ]|BEGIN (?:RSA |EC )?PUBLIC KEY", re.I)


def scan(texts: Dict[str, str], index) -> List[Dict]:
    out: List[Dict] = []
    extra_models = _open_models({p: t for p, t in index.trees.items() if "allow" in texts.get(p, "")})
    for path in sorted(index.trees):
        text = texts.get(path, "")
        # A word each check cannot do without: most files have none, and walking every function of them is the slow part.
        per_function = [run for word, run in _PER_FUNCTION if word.search(text)]
        per_module = [run for word, run in _PER_MODULE if word.search(text)]
        if not per_function and not per_module:
            continue
        lines = text.splitlines()
        is_test = bool(TEST_PATH.search(path))
        seen: Set = set()

        def report(rule, node, description):
            src = lines[node.lineno - 1] if node.lineno <= len(lines) else ""
            if (rule.id, node.lineno) in seen or SUPPRESS.search(src):
                return
            seen.add((rule.id, node.lineno))
            out.append(finding(rule, path, node.lineno, src.strip()[:300], is_test, extra={"description": description}))

        tree = index.trees[path]
        for fn in ast.walk(tree) if per_function else ():
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for run in per_function:
                    run(fn, extra_models, report)
        for run in per_module:
            run(tree, lines, report)
    return out


def _own(fn: ast.AST) -> Iterable[ast.AST]:
    """The function's own nodes: nested functions are looked at on their own."""
    stack = list(fn.body)
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(n))


def _names(node: ast.AST) -> Set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _calls(node: ast.AST, *names: str) -> bool:
    return any(isinstance(n, ast.Call) and dotted(n.func).split(".")[-1] in names for n in ast.walk(node))


# --------------------------------------------------------------------------------------------------------- stack traces
def _traces(fn, _models, report) -> None:
    held = {t.id for n in _own(fn) if isinstance(n, ast.Assign) and _calls(n.value, "format_exc", "format_exception", "format_tb")
            for t in n.targets if isinstance(t, ast.Name)}
    answers = any(_HANDLER.search("." + dotted(d)) for d in fn.decorator_list)

    def visit(body, debug: bool):
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(st, (ast.Return, ast.Raise)) and not debug:
                value = st.value if isinstance(st, ast.Return) else st.exc
                wrapped = any(isinstance(n, ast.Call) and _RESPONSE.search(dotted(n.func)) for n in ast.walk(value)) if value is not None else False
                if value is not None and (wrapped or (answers and isinstance(st, ast.Return))) and (
                        _calls(value, "format_exc", "format_exception", "format_tb") or held & _names(value)):
                    if not (isinstance(value, ast.IfExp) and re.search(r"debug", ast.unparse(value.test), re.I)):
                        report(ERROR_DETAIL, st, f"{fn.name}() puts the formatted traceback into the response it returns.")
            guarded = debug or (isinstance(st, ast.If) and bool(re.search(r"debug|\bdev\b|development", ast.unparse(st.test), re.I)))
            for part in ("body", "orelse", "finalbody"):
                visit(getattr(st, part, []) or [], guarded)
            for h in getattr(st, "handlers", []) or []:
                visit(h.body, guarded)
    visit(fn.body, False)


# ----------------------------------------------------------------------------------------------------------------- CORS
def _header_values(fn, name: str) -> Iterable:
    """(node, value) wherever the function gives the response header `name` a value."""
    for n in _own(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and str(t.slice.value).lower() == name:
                    yield n, n.value
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if isinstance(k, ast.Constant) and str(k.value).lower() == name:
                    yield v, v


def _reads_origin(node: ast.AST) -> bool:
    return bool(re.search(r"headers(?:\.get\(|\[)['\"]origin['\"]|environ(?:\.get\(|\[)['\"]HTTP_ORIGIN", ast.unparse(node), re.I))


def _reflected_origin(fn, _models, report) -> None:
    allow = list(_header_values(fn, "access-control-allow-origin"))
    if not allow or not any(isinstance(v, ast.Constant) and str(v.value).lower() == "true"
                            for _, v in _header_values(fn, "access-control-allow-credentials")):
        return
    held = {t.id for n in _own(fn) if isinstance(n, ast.Assign) and _reads_origin(n.value) for t in n.targets if isinstance(t, ast.Name)}
    # Compared with something, or handed to a function whose answer decides: that may be the allow-list.
    for n in _own(fn):
        test = n.test if isinstance(n, (ast.If, ast.IfExp, ast.Assert)) else None
        for c in ast.walk(test) if test is not None else ():
            if isinstance(c, (ast.Compare, ast.Call)) and (held & _names(c) or _reads_origin(c)) and not _presence(c):
                return
    for node, value in allow:
        if _reads_origin(value) or (isinstance(value, (ast.Name, ast.BoolOp)) and held & _names(value)):
            report(RULE_BY_ID["cors-any-origin-with-credentials-py"], node,
                   f"{fn.name}() copies the request's Origin header into Access-Control-Allow-Origin and allows credentials, without comparing it "
                   "with a list of allowed origins.")


def _presence(n: ast.AST) -> bool:
    if isinstance(n, ast.Call):
        return _reads_origin(n)              # request.headers.get("origin") on its own
    return all(isinstance(c, ast.Constant) and c.value in (None, "") for c in n.comparators)


# -------------------------------------------------------------------------------------------------------------- cookies
def _cookies(tree, _lines, report) -> None:
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "set_cookie") or any(k.arg is None for k in n.keywords):
            continue
        name = n.args[0] if n.args else next((k.value for k in n.keywords if k.arg in ("key", "name")), None)
        if not (isinstance(name, ast.Constant) and isinstance(name.value, str)) or not _SESSION_COOKIE.search(name.value) or _CSRF.search(name.value):
            continue
        flag = next((k.value for k in n.keywords if (k.arg or "").lower() == "httponly"), None)
        if len(n.args) > 7 or (flag is not None and not (isinstance(flag, ast.Constant) and not flag.value)):
            continue
        report(RULE_BY_ID["cookie-flags-disabled"], n, f"The cookie '{name.value}' looks like a session or sign-in cookie and is set "
               + ("with httponly=False" if flag is not None else "without httponly=True, which is off by default") + ", so scripts on the page can read it.")


# ------------------------------------------------------------------------------------------------------ tokens and keys
def _unsigned_tokens(fn, _models, report) -> None:
    if any(re.search(r"algorithms|allowed|registry", a.arg) for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs):
        return                               # the caller says which algorithms are acceptable
    for n in _own(fn):
        if not isinstance(n, ast.If) or "alg" not in ast.unparse(n.test):
            continue
        none = any(isinstance(c, ast.Compare) and len(c.ops) == 1 and isinstance(c.ops[0], (ast.Eq, ast.In)) and any(
            isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value.lower() == "none" for x in ast.walk(c)) for c in ast.walk(n.test))
        last = n.body[-1]
        if none and isinstance(last, ast.Return) and last.value is not None and not (
                isinstance(last.value, ast.Constant) and not last.value.value) and not re.search(r"error|invalid|Response|abort", ast.unparse(last.value), re.I):
            report(RULE_BY_ID["jwt-alg-none"], n, f"{fn.name}() returns the token's contents when its header names the algorithm 'none', before any "
                                                  "signature is checked.")


def _key_argument(call: ast.Call) -> Optional[ast.AST]:
    name = dotted(call.func)
    kw = {k.arg: k.value for k in call.keywords}
    if name in ("hmac.new", "hmac.digest"):
        key = call.args[0] if call.args else kw.get("key")
    elif name in ("jwt.encode", "jwt.decode", "jose.jwt.encode", "jose.jwt.decode"):
        key = call.args[1] if len(call.args) > 1 else kw.get("key")
    else:
        return None
    if isinstance(key, ast.Call) and isinstance(key.func, ast.Attribute) and key.func.attr == "encode":
        key = key.func.value
    return key


def _literal_keys(tree, lines, report) -> None:
    module = {st.targets[0].id: st for st in tree.body if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name)}
    rebound = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
               and not (n.id in module and module[n.id].targets[0] is n)}

    def literal(v) -> bool:
        return isinstance(v, ast.Constant) and isinstance(v.value, (str, bytes)) and len(v.value) > 0 and \
            not _NOT_A_KEY.search(v.value if isinstance(v.value, str) else v.value.decode("latin-1"))

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        a = fn.args
        positional = a.posonlyargs + a.args
        defaults = dict(zip([p.arg for p in positional[len(positional) - len(a.defaults):]], a.defaults))
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        params = {p.arg for p in positional + a.kwonlyargs}
        for c in _own(fn):
            key = _key_argument(c) if isinstance(c, ast.Call) else None
            if not isinstance(key, ast.Name):
                continue
            use = f"{dotted(c.func)}() in {fn.name}()"
            if key.id in params:
                if literal(defaults.get(key.id)):
                    report(RULE_BY_ID["named-signing-key"], fn, f"The parameter '{key.id}' defaults to a literal and is the key of {use}: a caller that "
                                                                "leaves it out signs with a key anyone can read in the source.")
            elif key.id in module and key.id not in rebound and (var := _env_fallback(module[key.id].value, literal)):
                if not _must_be_set(tree, var, key.id):
                    report(RULE_BY_ID["named-signing-key"], module[key.id], f"When {var} is not set, the key of {use} is a literal in the source, so anyone "
                           "with the code can forge what it signs. Nothing in this file stops the program when the variable is missing.")
            elif key.id in module and key.id not in rebound and literal(module[key.id].value):
                st = module[key.id]
                if re.match(r"\s*(?:app\.)?secret_key\s*=", lines[st.lineno - 1], re.I):
                    continue                 # session-hardcoded-secret reports these
                report(RULE_BY_ID["named-signing-key"], st, f"'{key.id}' is a literal in the source and is the key of {use}, so anyone with the code can "
                                                            "forge what it signs.")


def _env_fallback(v, literal) -> str:
    """X in `os.environ.get("X", "literal")`, `os.getenv("X", "literal")` or `os.getenv("X") or "literal"`."""
    spare = None
    if isinstance(v, ast.BoolOp) and isinstance(v.op, ast.Or) and len(v.values) == 2:
        v, spare = v.values
    if not (isinstance(v, ast.Call) and re.search(r"(?:^|\.)(?:environ\.get|getenv)$", dotted(v.func)) and v.args and isinstance(v.args[0], ast.Constant)):
        return ""
    spare = spare or (v.args[1] if len(v.args) > 1 else next((k.value for k in v.keywords if k.arg == "default"), None))
    return str(v.args[0].value) if literal(spare) else ""


def _must_be_set(tree, var: str, name: str) -> bool:
    """Does the file stop when the variable is missing or the key is still the one in the source?"""
    return any(isinstance(n, ast.If) and re.search(rf"\b(?:{re.escape(var)}|{re.escape(name)})\b", ast.unparse(n.test))
               and any(isinstance(x, ast.Raise) or (isinstance(x, ast.Call) and dotted(x.func) in ("sys.exit", "exit")) for x in ast.walk(n)) for n in ast.walk(tree))


# ------------------------------------------------------------------------------------------------------ mass assignment
def _open_models(trees) -> Set[str]:
    """Pydantic models that keep fields they don't declare."""
    out = set()
    for tree in trees.values():
        for n in ast.walk(tree):
            if isinstance(n, ast.ClassDef) and re.search(r"[\"']extra[\"']\s*:\s*[\"']allow[\"']|\bextra\s*=\s*(?:[\"']allow[\"']|Extra\.allow)",
                                                       "\n".join(ast.unparse(st) for st in n.body if not isinstance(st, ast.FunctionDef))):
                out.add(n.name)
    return out


def _copied_fields(fn, open_models: Set[str], report) -> None:
    a = fn.args
    loose = set()                            # parameters that hold whatever the client sent
    if any(_HANDLER.search("." + dotted(d)) for d in fn.decorator_list):
        for p in a.posonlyargs + a.args + a.kwonlyargs:
            t = ast.unparse(p.annotation) if p.annotation is not None else ""
            if re.fullmatch(r"(?:typing\.)?[Dd]ict(?:\[.*\])?", t) or t.split(".")[-1] in open_models:
                loose.add(p.arg)

    def sent(e: ast.AST) -> bool:
        text = ast.unparse(e)
        return bool(re.search(r"request\.(?:json|form|args|values|get_json\(|data\b|POST\b)", text)) or bool(loose & _names(e))

    for n in _own(fn):
        if isinstance(n, ast.Assign) and sent(n.value):
            loose |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    for n in _own(fn):
        if not (isinstance(n, ast.For) and isinstance(n.target, ast.Tuple) and len(n.target.elts) == 2 and isinstance(n.target.elts[0], ast.Name)
                and isinstance(n.iter, ast.Call) and isinstance(n.iter.func, ast.Attribute) and n.iter.func.attr == "items" and sent(n.iter)):
            continue
        k = n.target.elts[0].id
        # A dictionary made in this function is the request in another shape, not a record.
        fresh = {ast.unparse(t) for x in _own(fn) if isinstance(x, (ast.Assign, ast.AnnAssign)) and x.value is not None and (
            isinstance(x.value, ast.Dict) or (isinstance(x.value, ast.Call) and re.search(r"(?:^|\.)(?:\w*[dD]ict)$", dotted(x.value.func))))
            for t in (x.targets if isinstance(x, ast.Assign) else [x.target])}
        inside = [x for st in n.body for x in ast.walk(st)]
        # `if k in ALLOWED` or `if k not in FIELDS: continue`; `k != "id"` only leaves one field out.
        listed = any(isinstance(c, ast.Compare) and isinstance(c.left, ast.Name) and c.left.id == k and isinstance(c.ops[0], (ast.In, ast.NotIn)) for c in inside)
        checked = any(isinstance(c, ast.Call) and k in _names(c) and re.search(r"allow|valid|permit|editable|hasattr", dotted(c.func), re.I) for c in inside)
        if listed or checked:
            continue
        for x in inside:
            stores = isinstance(x, ast.Assign) and any(isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Name) and t.slice.id == k
                                                       and not (isinstance(t.value, ast.Name) and t.value.id in fresh) for t in x.targets)
            sets = isinstance(x, ast.Call) and dotted(x.func) == "setattr" and len(x.args) == 3 and isinstance(x.args[1], ast.Name) and x.args[1].id == k
            if stores or sets:
                report(RULE_BY_ID["mass-assignment"], n, f"{fn.name}() copies every field in the request onto the record, so a client can also set the "
                                                         "ones it should not, such as a role, an owner or a balance.")
                break


# ------------------------------------------------------------------------------------------------------------- uploads
_TYPE_CHECK = re.compile(r"endswith|splitext|suffix|content_type|mimetype|mime_type|guess_type|imghdr|filetype|magic|Image\.open|ALLOWED|allowed|EXTENSIONS|"
                         r"extension|whitelist|allowlist|accept", re.I)


def _uploads(fn, _models, report) -> None:
    """A name taken from an upload's filename (directly, or through secure_filename or a substitution) that a file is
    stored under, in a function where nothing looks at the extension or the content type."""
    held: Set[str] = set()
    for _ in range(2):                       # name = secure_filename(f.filename); path = os.path.join(DIR, name)
        for n in _own(fn):
            if isinstance(n, ast.Assign) and any(isinstance(x, ast.Attribute) and x.attr == "filename" for x in ast.walk(n.value)) | bool(held & _names(n.value)):
                held |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    if not held or any(_TYPE_CHECK.search(ast.unparse(n.test)) for n in _own(fn) if isinstance(n, (ast.If, ast.IfExp, ast.Assert, ast.While))) \
            or any(isinstance(n, ast.Call) and _TYPE_CHECK.search(dotted(n.func)) for n in _own(fn)):
        return
    for n in _own(fn):
        stored = None
        if isinstance(n, ast.Assign):
            stored = next((t for t in n.targets if isinstance(t, ast.Subscript) and held & _names(t.slice)), None)
        elif isinstance(n, ast.Call) and (dotted(n.func).split(".")[-1] in ("save", "write_bytes", "upload_fileobj", "put_object") or
                                          (dotted(n.func) == "open" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and "w" in str(n.args[1].value))):
            stored = n if held & {x for a in n.args + [k.value for k in n.keywords] for x in _names(a)} else None
            if stored is None and isinstance(n.func, ast.Attribute) and held & _names(n.func.value):
                stored = n                   # Path(DIR / name).write_bytes(...)
        if stored is not None:
            report(UPLOAD_ANY_TYPE, n, f"{fn.name}() stores the upload under the name the client gave it, and nothing in it checks the file's "
                                       "extension or content type.")
            return


# ----------------------------------------------------------------------------------------------------------- passwords
def _last(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value
    return ""


def _passwords(tree, _lines, report) -> None:
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq))):
            continue
        left, right = n.left, n.comparators[0]
        if _last(left).lower() not in _PASSWORD or _last(right).lower() not in _PASSWORD or (isinstance(left, ast.Name) and isinstance(right, ast.Name)):
            continue
        base = [ast.unparse(s.value) if isinstance(s, (ast.Attribute, ast.Subscript)) else "" for s in (left, right)]
        if base[0] == base[1]:
            continue                         # two fields of one form
        report(RULE_BY_ID["plaintext-password-compare"], n, "The stored password is compared directly with the submitted one, so passwords are kept in "
                                                            "a form anyone who reads the database can use.")


_PER_FUNCTION = [(re.compile(r"format_(?:exc|tb)"), _traces), (re.compile(r"access-control-allow-origin", re.I), _reflected_origin),
                 (re.compile(r"[\"']none[\"']", re.I), _unsigned_tokens), (re.compile(r"\.items\(\)"), _copied_fields),
                 (re.compile(r"\.filename\b"), _uploads)]
_PER_MODULE = [(re.compile(r"set_cookie"), _cookies), (re.compile(r"passwd|password|pwd", re.I), _passwords), (re.compile(r"hmac|jwt"), _literal_keys)]


# ------------------------------------------------------------------------------------------------- what is not a weakness
_NUMBER = {"int", "float", "len", "round", "abs", "bool"}


def refute(findings: List[Dict], index) -> List[Dict]:
    """Drop pattern findings the syntax tree disproves: SQL text whose every inserted value is a number the code itself
    converted, or a constant written in the same file. Neither can carry input into the query."""
    return [f for f in findings if not (f.get("rule") == "sql-python-format" and f.get("file") in index.trees
                                        and _only_fixed_parts(index.trees[f["file"]], f["line"], f.get("end_line") or f["line"]))]


def _only_fixed_parts(tree, line: int, end: int) -> bool:
    texts = [n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) and n.lineno <= end and (n.end_lineno or n.lineno) >= line]
    if not texts:
        return False                         # %, .format() and + are left alone
    fns = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= (n.end_lineno or n.lineno)]
    fn = max(fns, key=lambda n: n.lineno) if fns else None
    here = {} if fn is None else _bindings(fn.body)
    module = _bindings(tree.body)
    assigned_global = {name for n in ast.walk(tree) if isinstance(n, ast.Global) for name in n.names}
    params = set() if fn is None else {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs + [x for x in (fn.args.vararg, fn.args.kwarg) if x]}

    def fixed(v, depth: int = 0) -> bool:
        if isinstance(v, ast.Constant):
            return True
        if isinstance(v, ast.Call):
            return isinstance(v.func, ast.Name) and v.func.id in _NUMBER
        if isinstance(v, ast.IfExp):
            return fixed(v.body, depth) and fixed(v.orelse, depth)
        if isinstance(v, ast.JoinedStr):
            return all(fixed(p.value, depth) for p in v.values if isinstance(p, ast.FormattedValue))
        if isinstance(v, ast.BinOp):
            return fixed(v.left, depth) and fixed(v.right, depth)
        if isinstance(v, ast.Name) and depth < 4 and v.id not in params:
            values = here.get(v.id) if v.id in here else (module.get(v.id) if v.id not in assigned_global else None)
            return bool(values) and all(x is not None and fixed(x, depth + 1) for x in values)
        return False
    return all(fixed(t) for t in texts)


def _bindings(body) -> Dict[str, List[Optional[ast.AST]]]:
    """Every value each name is given in these statements; None where it can't be read off (a loop, a with, an unpacking)."""
    out: Dict[str, List[Optional[ast.AST]]] = {}
    plain = set()
    stack = list(body)
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    out.setdefault(t.id, []).append(n.value)
                    plain.add(id(t))
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
            out.setdefault(n.target.id, []).append(n.value)
            plain.add(id(n.target))
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and id(n) not in plain:
            out.setdefault(n.id, []).append(None)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                out.setdefault(a.asname or a.name.split(".")[0], []).append(None)
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(n))
    return out
