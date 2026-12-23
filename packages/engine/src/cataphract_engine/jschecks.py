"""JavaScript and TypeScript checks that need the syntax tree: what pychecks.py does for Python, for Express-style code.

A pattern sees one line. These follow a value to where it was declared, so they see an options object defined above the
call, an origin read into a variable, or a key that falls back to a literal when an environment variable is missing. They
report under the rule that names the weakness, so a finding both engines see is one finding.

  error-detail-in-response               err.stack in a response, unless a debug or NODE_ENV condition guards it
  cors-any-origin-with-credentials-js    the request's Origin copied into the response together with credentials
  cookie-flags-disabled                  a session cookie set without httpOnly
  jwt-alg-none                           hand-written verification that accepts a token whose algorithm is "none"
  mass-assignment                        every field of req.body copied or passed on to a record
  plaintext-password-compare             a stored password compared with the submitted one
  named-signing-key                      a literal used as the key of jwt or createHmac, or used when the setting is missing

Without tree-sitter there is nothing to report. A value that can't be resolved is not reported.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

from . import jsindex
from .jsindex import JS_EXT, _line, _str, _t
from .pychecks import _CSRF, _NOT_A_KEY, _PASSWORD, _SESSION_COOKIE, ERROR_DETAIL
from .sast import RULE_BY_ID, SUPPRESS, TEST_PATH, finding

MAX_FILE = 400_000                       # generated bundles
FUNCTIONS = {"function_declaration", "generator_function_declaration", "function_expression", "function", "arrow_function", "method_definition"}
_SCOPES = FUNCTIONS | {"statement_block", "program", "for_statement", "for_in_statement", "class_body"}
_BODY = re.compile(r"(?:\b(?:req|request)|\bctx\.request)\.body")
_ENV = re.compile(r"NODE_ENV|debug|\bdev\b|isDev|development|isProd|production", re.I)
_ACAO, _ACAC = "access-control-allow-origin", "access-control-allow-credentials"


def scan(texts: Dict[str, str]) -> List[Dict]:
    out: List[Dict] = []
    if not jsindex.available():
        return out
    for path in sorted(texts):
        ext, text = Path(path).suffix.lower(), texts[path]
        if ext not in JS_EXT or len(text) > MAX_FILE or ".min." in path:
            continue
        # A word each check cannot do without: most files have none, and parsing is the slow part.
        checks = [run for word, run in _CHECKS if word.search(text)]
        parser = jsindex._parser(JS_EXT[ext]) if checks else None
        if parser is None:
            continue
        f = _File(text, parser)
        lines, is_test, seen = text.splitlines(), bool(TEST_PATH.search(path)), set()

        def report(rule, node, description):
            line = _line(node)
            src = lines[line - 1] if line <= len(lines) else ""
            if (rule.id, line) in seen or SUPPRESS.search(src):
                return
            seen.add((rule.id, line))
            out.append(finding(rule, path, line, src.strip()[:300], is_test, extra={"description": description}))
        for run in checks:
            run(f, report)
    if out:
        _routes(texts, out)
    return out


def _routes(texts: Dict[str, str], findings: List[Dict]) -> None:
    """Name the route whose handler contains each finding, a public one if there are several: it decides reachability."""
    spans: Dict[str, List] = {}
    project = jsindex.Project(texts)
    wanted = {f["file"] for f in findings}
    for file in sorted(project.texts):
        fx = project.index(file)
        for h, tfx in project.handlers(fx) if fx is not None else ():
            if tfx.file in wanted:
                spans.setdefault(tfx.file, []).append((h.access != "public", _line(h.fn), h.fn.end_point[0] + 1, h))
    for f in findings:
        inside = [s for s in spans.get(f["file"], []) if s[1] <= f["line"] <= s[2]]
        if inside:
            r = min(inside, key=lambda s: s[:3])[3].route()
            f["route"] = {k: r[k] for k in ("path", "methods", "handler", "framework", "entry")}


class _Decl:
    def __init__(self, node, value, key: str = "", param: bool = False):
        self.node, self.value, self.key, self.param, self.changed = node, value, key, param, False


class _File:
    """A parsed file: nodes by type, and what each name is declared as in each scope."""

    def __init__(self, text: str, parser):
        self.src = text.encode("utf-8")
        self.root = parser.parse(self.src).root_node
        self.by: Dict[str, List] = {}
        self.scopes: Dict[int, Dict[str, _Decl]] = {}
        self.parents: Dict[int, object] = {}     # node.parent searches from the root each time
        stack = [self.root]
        while stack:
            n = stack.pop()
            self.by.setdefault(n.type, []).append(n)
            children = n.named_children
            for c in children:
                self.parents[c.id] = n
            stack.extend(reversed(children))
        for d in self.by.get("variable_declarator", []):
            self._declare(self._scope(d), d.child_by_field_name("name"), d.child_by_field_name("value"), d)
        for kind in FUNCTIONS:
            for fn in self.by.get(kind, []):
                ps = fn.child_by_field_name("parameters")
                one = fn.child_by_field_name("parameter")
                for p in ([one] if one is not None else ps.named_children if ps is not None else []):
                    value = p.child_by_field_name("value") or p.child_by_field_name("right")
                    self._declare(fn, p.child_by_field_name("pattern") or p.child_by_field_name("left") or p, value, p, True)
        for a in self.by.get("assignment_expression", []) + self.by.get("augmented_assignment_expression", []):
            left = a.child_by_field_name("left")
            d = self.decl(left) if left is not None and left.type == "identifier" else None
            if d is not None:
                d.changed = True

    def t(self, n) -> str:
        return _t(n, self.src) if n is not None else ""

    def _scope(self, n):
        return next((p for p in self.up(n) if p.type in _SCOPES), self.root)

    def up(self, n):
        n = self.parents.get(n.id)
        while n is not None:
            yield n
            n = self.parents.get(n.id)

    def handler(self, n):
        """The outermost function around a node."""
        found = [p for p in self.up(n) if p.type in FUNCTIONS]
        return found[-1] if found else None

    def _declare(self, scope, name, value, node, param=False) -> None:
        table = self.scopes.setdefault(scope.id, {})
        if name is None:
            return
        if name.type == "identifier":
            table[self.t(name)] = _Decl(node, value, param=param)
        elif name.type == "object_pattern":
            for p in name.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    table[self.t(p)] = _Decl(node, value, self.t(p), param)
                elif p.type == "pair_pattern" and p.child_by_field_name("value").type == "identifier":
                    table[self.t(p.child_by_field_name("value"))] = _Decl(node, value, self.t(p.child_by_field_name("key")), param)

    def decl(self, ident) -> Optional[_Decl]:
        name = self.t(ident)
        return next((self.scopes[p.id][name] for p in self.up(ident) if name in self.scopes.get(p.id, ())), None)

    def value(self, n):
        """The expression a name stands for when it is declared once and never changed; the node itself otherwise."""
        n = _bare(n)
        for _ in range(4):
            if n is None or n.type != "identifier":
                break
            d = self.decl(n)
            if d is None or d.changed or d.param or d.key or d.value is None:
                break
            n = _bare(d.value)
        return n

    def expr(self, n) -> str:
        """The text of what a node reads: `body` declared by `const { body } = req` is `req.body`."""
        n = self.value(n)
        if n is not None and n.type == "identifier":
            d = self.decl(n)
            if d is not None and d.key and not d.changed and d.value is not None:
                return self.expr(d.value) + "." + d.key
        return re.sub(r"\s+|\?(?=\.)", "", self.t(n))

    def call(self, c):
        """(callee text without whitespace or arguments, argument nodes)."""
        args = c.child_by_field_name("arguments")
        return re.sub(r"\([^()]*\)|\s+|\?(?=\.)", "", self.t(c.child_by_field_name("function"))), \
            [a for a in args.named_children if a.type != "comment"] if args is not None and args.type == "arguments" else []

    def pairs(self, obj) -> Dict[str, object]:
        return {self.t(p.child_by_field_name("key")).strip("'\""): p.child_by_field_name("value") for p in obj.named_children if p.type == "pair"}


def _bare(n):
    while n is not None and n.type in ("parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression") and n.named_children:
        n = n.named_children[0]
    return n


def _walk(n, into_functions: bool = True):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(c for c in reversed(x.named_children) if into_functions or c.type not in FUNCTIONS)


# --------------------------------------------------------------------------------------------------------- stack traces
def _debug_only(f: _File, n) -> bool:
    """Is this reached only under a condition on the environment (an if, a ternary, `dev && x`, or an earlier return)?"""
    child = n
    for p in f.up(n):
        test = p.child_by_field_name("condition") if p.type in ("if_statement", "ternary_expression") else \
            p.child_by_field_name("left") if p.type == "binary_expression" else None
        if test is not None and test.id != child.id and _ENV.search(f.t(test)):
            return True
        if p.type == "statement_block":
            for st in p.named_children:
                if st.start_byte >= child.start_byte:
                    break
                if st.type == "if_statement" and _ENV.search(f.t(st.child_by_field_name("condition"))) and \
                        any(x.type in ("return_statement", "throw_statement") for x in _walk(st, False)):
                    return True
        if p.type in FUNCTIONS:
            return False
        child = p
    return False


def _shows_stack(f: _File, n, depth: int = 0) -> bool:
    for x in _walk(n, False):
        if x.type == "member_expression" and f.t(x.child_by_field_name("property")) == "stack":
            thing = f.t(x.child_by_field_name("object")).split(".")[-1].rstrip("?")
            if re.fullmatch(r"e|ex|\w*err|\w*error|\w*exception|reason", thing, re.I) and not _debug_only(f, x):
                return True
        elif x.type in ("identifier", "shorthand_property_identifier") and depth < 2:
            d = f.decl(x)
            if d is not None and not d.param and not d.key and d.value is not None and d.value.type not in FUNCTIONS and _shows_stack(f, d.value, depth + 1):
                return True
            if d is not None and d.key == "stack" and re.fullmatch(r"e|ex|\w*err|\w*error", f.t(d.value), re.I) and not _debug_only(f, x):
                return True
    return False


def _traces(f: _File, report) -> None:
    for c in f.by.get("call_expression", []):
        name, args = f.call(c)
        if args and re.match(r"(?:res|response|reply)\.(?:\w+\.)*(?:json|send|end|write|render|jsonp)$|(?:Next)?Response\.json$", name) \
                and any(_shows_stack(f, a) for a in args) and not _debug_only(f, c):
            report(ERROR_DETAIL, c, "The error's stack trace is put into the response.")
    for a in f.by.get("assignment_expression", []):
        if re.fullmatch(r"ctx\.(?:response\.)?body", f.t(a.child_by_field_name("left"))) and _shows_stack(f, a.child_by_field_name("right")) \
                and not _debug_only(f, a):
            report(ERROR_DETAIL, a, "The error's stack trace is put into the response.")


# ----------------------------------------------------------------------------------------------------------------- CORS
_ORIGIN = re.compile(r"^(?:req|request|ctx|ctx\.request|ctx\.req)\.(?:headers?\.origin|headers\[['\"]origin['\"]\]|(?:get|header)\(['\"]origin['\"]\)|headers\.get\(['\"]origin['\"]\))$", re.I)


def _is_origin(f: _File, n) -> bool:
    v = f.value(n)
    if v is not None and v.type == "binary_expression" and f.t(v.child_by_field_name("operator")) in ("||", "??"):
        return _is_origin(f, v.child_by_field_name("left"))
    return v is not None and bool(_ORIGIN.match(f.expr(v)))


def _compared(f: _File, scope) -> bool:
    """Does anything in the function look at the origin beyond asking whether it is there? That may be the allow-list."""
    for x in _walk(scope):
        if x.type == "call_expression":
            name, args = f.call(x)
            if any(_is_origin(f, a) for a in args) and not re.search(r"\.(?:setHeader|header|set|append|log|info|debug|warn|error)$", name):
                return True
            fn = x.child_by_field_name("function")
            if fn.type == "member_expression" and _is_origin(f, fn.child_by_field_name("object")):
                return True                  # origin.endsWith(...)
        elif x.type == "binary_expression" and f.t(x.child_by_field_name("operator")) in ("==", "===", "!=", "!==", "in"):
            sides = [x.child_by_field_name("left"), x.child_by_field_name("right")]
            if any(_is_origin(f, s) for s in sides) and not any(f.t(s) in ("null", "undefined", "''", '""') for s in sides):
                return True
        elif x.type == "subscript_expression" and _is_origin(f, x.child_by_field_name("index")):
            return True                      # ALLOWED[origin]
    return False


def _reflected_origin(f: _File, report) -> None:
    rule = RULE_BY_ID["cors-any-origin-with-credentials-js"]
    given: Dict[str, List] = {_ACAO: [], _ACAC: []}
    for c in f.by.get("call_expression", []):
        name, args = f.call(c)
        key = (_str(args[0], f.src) or "").lower() if len(args) > 1 else ""
        if key in given and re.search(r"\.(?:setHeader|header|set|append)$", name):
            given[key].append((c, args[1]))
        if name == "cors" and args:
            opts = f.value(args[0])
            p = f.pairs(opts) if opts.type == "object" else {}
            fn = p.get("origin")
            if fn is not None and fn.type in FUNCTIONS and f.t(p.get("credentials")) == "true" and _lets_all_in(f, fn):
                report(rule, fn, "The origin function accepts every origin, and credentials are allowed, so any website can make signed-in requests and read the answers.")
    for p in f.by.get("pair", []):
        key = f.t(p.child_by_field_name("key")).strip("'\"").lower()
        if key in given:
            given[key].append((p, p.child_by_field_name("value")))
    for node, value in given[_ACAO]:
        scope = f.handler(node)
        if scope is None or not _is_origin(f, value):
            continue
        same = [v for n, v in given[_ACAC] if (o := f.handler(n)) is not None and o.id == scope.id]
        if any(f.t(v).strip("'\"").lower() == "true" for v in same) and not _compared(f, scope):
            report(rule, node, "The request's Origin header is copied into Access-Control-Allow-Origin and credentials are allowed, without comparing it with "
                               "a list of allowed origins.")


def _lets_all_in(f: _File, fn) -> bool:
    params = [f.t(p.child_by_field_name("pattern") or p) for p in (fn.child_by_field_name("parameters").named_children if fn.child_by_field_name("parameters") else [])]
    if len(params) < 2:
        return False
    nodes = list(_walk(fn.child_by_field_name("body")))
    if any(x.type in ("if_statement", "ternary_expression", "switch_statement", "binary_expression", "await_expression") for x in nodes):
        return False
    calls = [f.call(x) for x in nodes if x.type == "call_expression"]
    return bool(calls) and all(n == params[1] or n.startswith("console.") for n, _ in calls) and any(
        n == params[1] and len(a) == 2 and f.t(a[0]) in ("null", "undefined") and f.t(a[1]) in ("true", params[0]) for n, a in calls)


# -------------------------------------------------------------------------------------------------------------- cookies
def _cookies(f: _File, report) -> None:
    for c in f.by.get("call_expression", []):
        name, args = f.call(c)
        if not re.match(r"(?:res|response|reply)\.(?:\w+\.)*(?:cookie|setCookie|cookies\.set)$|cookies\.set$", name) or len(args) < 2:
            continue
        cookie = _str(args[0], f.src)
        if not cookie or not _SESSION_COOKIE.search(cookie) or _CSRF.search(cookie) or f.t(args[1]) in ("''", '""', "null", "undefined"):
            continue
        if len(args) > 2:
            opts = f.value(args[2])
            if opts.type != "object" or any(x.type == "spread_element" for x in opts.named_children) or "httpOnly" in f.t(opts):
                continue                     # not readable here, or set; `httpOnly: false` is the pattern rule's
        report(RULE_BY_ID["cookie-flags-disabled"], c, f"The cookie '{cookie}' looks like a session or sign-in cookie and is set without httpOnly: true, "
                                                       "which is off by default, so scripts on the page can read it.")


# ------------------------------------------------------------------------------------------------------ tokens and keys
def _unsigned_tokens(f: _File, report) -> None:
    for st in f.by.get("if_statement", []):
        test = st.child_by_field_name("condition")
        if not any(x.type == "binary_expression" and f.t(x.child_by_field_name("operator")) in ("==", "===") and re.search(r"\balg", f.t(x)) and
                   any((_str(s, f.src) or "").lower() == "none" for s in x.named_children) for x in _walk(test)):
            continue
        body = st.child_by_field_name("consequence")
        last = body.named_children[-1] if body is not None and body.type == "statement_block" and body.named_children else body
        if last is None or last.type != "return_statement" or not last.named_children:
            continue
        given = f.t(last.named_children[0])
        if given not in ("null", "false", "undefined") and not re.search(r"error|invalid|\bres\b|status|reject|next\(|valid:\s*false", given, re.I):
            report(RULE_BY_ID["jwt-alg-none"], st, "The token's contents are returned when its header names the algorithm 'none', before any signature is checked.")


def _literal_keys(f: _File, report) -> None:
    rule = RULE_BY_ID["named-signing-key"]

    def literal(n) -> bool:
        v = _str(_bare(n), f.src) if n is not None else None
        return bool(v) and not _NOT_A_KEY.search(v)

    for c in f.by.get("call_expression", []):
        name, args = f.call(c)
        if not re.search(r"(?:^|\.)(?:jwt|jsonwebtoken|JWT)\.(?:sign|verify)$|(?:^|\.)createHmac$", name) or len(args) < 2:
            continue
        given = _bare(args[1])
        d = f.decl(given) if given.type == "identifier" else None
        if d is not None and d.param and not d.key and literal(d.value):
            report(rule, d.node, f"The parameter '{f.t(given)}' defaults to a literal and is the key of {name}(): a caller that leaves it out signs with a key "
                                 "anyone can read in the source.")
            continue
        key = f.value(given)
        at = c if d is None else d.node
        if key.type == "binary_expression" and f.t(key.child_by_field_name("operator")) in ("||", "??") and literal(key.child_by_field_name("right")):
            env = re.search(r"process\.env(?:\.(\w+)|\[['\"](\w+)['\"]\])", f.t(key.child_by_field_name("left")))
            var = env and (env.group(1) or env.group(2))
            if var and not _must_be_set(f, var):
                report(rule, at, f"When {var} is not set, the key of {name}() is a literal in the source, so anyone with the code can forge what it signs. "
                                 "Nothing in this file stops the program when the variable is missing.")
        elif given.type == "identifier" and literal(key):
            report(rule, at, f"'{f.t(given)}' is a literal in the source and is the key of {name}(), so anyone with the code can forge what it signs.")


def _must_be_set(f: _File, var: str) -> bool:
    return any(var in f.t(st.child_by_field_name("condition")) and re.search(r"\bthrow\b|process\.exit", f.t(st)) for st in f.by.get("if_statement", []))


# ------------------------------------------------------------------------------------------------------ mass assignment
_WRITES = re.compile(r"(?:^|\.)(?:create|update|findByIdAndUpdate|findOneAndUpdate|updateOne|insert|insertOne|build|upsert)$")


def _copied_fields(f: _File, report) -> None:
    rule = RULE_BY_ID["mass-assignment"]
    whole = re.compile(r"^(?:req|request|ctx\.request)\.body$")

    def body(n) -> bool:
        return bool(whole.match(f.expr(n)))

    for c in f.by.get("call_expression", []):
        name, args = f.call(c)
        if _WRITES.search(name):
            for a in args:
                v = f.value(a)
                inner = f.pairs(v).get("data") if v.type == "object" and "data" in f.pairs(v) else v       # prisma: create({ data: ... })
                spread = inner.type == "object" and any(x.type == "spread_element" and x.named_children and body(x.named_children[0]) for x in inner.named_children)
                if body(inner) or spread:
                    report(rule, c, f"Every field in the request is passed to {name}(), so a client can also set the ones it should not, such as a role, an "
                                    "owner or a balance.")
                    break
        elif name == "Object.assign" and len(args) > 1 and args[0].type in ("identifier", "member_expression") and any(body(a) for a in args[1:]) \
                and not _fresh(f, args[0]):
            report(rule, c, "Object.assign() copies every field in the request onto the record, so a client can also set the ones it should not.")
        m = re.match(r"\s*Object\s*\.\s*(?:keys|entries)\s*\(([^()]+)\)\s*\.\s*forEach$", f.t(c.child_by_field_name("function")))
        if m and args and args[0].type in FUNCTIONS:
            over = next((x for x in _walk(c.child_by_field_name("function")) if x.type == "arguments"), None)
            if over is not None and over.named_children and _BODY.match(f.expr(over.named_children[0])):
                _loop(f, c, args[0].child_by_field_name("parameters") or args[0].child_by_field_name("parameter"), args[0].child_by_field_name("body"), rule, report)
    for st in f.by.get("for_in_statement", []):
        over = _bare(st.child_by_field_name("right"))
        if over is not None and over.type == "call_expression" and re.fullmatch(r"Object\.(?:keys|entries)", f.t(over.child_by_field_name("function"))):
            over = f.call(over)[1][0] if f.call(over)[1] else None
        if over is not None and _BODY.match(f.expr(over)):
            _loop(f, st, st.child_by_field_name("left"), st.child_by_field_name("body"), rule, report)


def _fresh(f: _File, target) -> bool:
    """An object made in this file's code is the request in another shape, not a record."""
    v = f.value(target)
    return v is not None and (v.type == "object" or (v.type == "call_expression" and re.search(r"Object\.create$", f.call(v)[0]) is not None))


def _loop(f: _File, node, names, block, rule, report) -> None:
    first = re.search(r"[A-Za-z_$][\w$]*", f.t(names)) if names is not None else None
    if first is None or block is None:
        return
    k = first.group(0)
    for x in _walk(block):
        if x.type in ("if_statement", "ternary_expression") and re.search(rf"\([^()]*\b{re.escape(k)}\b|\b{re.escape(k)}\s+in\b|\[\s*{re.escape(k)}\s*\]",
                                                                         f.t(x.child_by_field_name("condition"))[1:]):
            return                           # ALLOWED.includes(k), k in FIELDS, EDITABLE[k]
    for x in _walk(block):
        if x.type == "assignment_expression":
            left = x.child_by_field_name("left")
            if left.type == "subscript_expression" and f.t(left.child_by_field_name("index")) == k and not _fresh(f, left.child_by_field_name("object")):
                report(rule, node, "The loop copies every field in the request onto the record, so a client can also set the ones it should not, such as a role, "
                                   "an owner or a balance.")
                return


# ----------------------------------------------------------------------------------------------------------- passwords
def _passwords(f: _File, report) -> None:
    for n in f.by.get("binary_expression", []):
        if f.t(n.child_by_field_name("operator")) not in ("==", "===", "!=", "!=="):
            continue
        sides = [_bare(n.child_by_field_name("left")), _bare(n.child_by_field_name("right"))]
        parts = [f.t(s).replace("?", "").rsplit(".", 1) for s in sides if s.type in ("identifier", "member_expression")]
        if len(parts) != 2 or any(p[-1].strip().lower() not in _PASSWORD for p in parts) or all(len(p) == 1 for p in parts) or parts[0][:-1] == parts[1][:-1]:
            continue
        report(RULE_BY_ID["plaintext-password-compare"], n, "The stored password is compared directly with the submitted one, so passwords are kept in a form "
                                                            "anyone who reads the database can use.")


_CHECKS = [(re.compile(r"\.stack\b|\bstack\s*[,}]"), _traces), (re.compile(r"access-control-allow-credentials|\bcors\(", re.I), _reflected_origin),
           (re.compile(r"\.(?:cookie|setCookie|set)\("), _cookies), (re.compile(r"[\"']none[\"']", re.I), _unsigned_tokens),
           (re.compile(r"createHmac|jwt|jsonwebtoken", re.I), _literal_keys), (re.compile(r"\bbody\b"), _copied_fields),
           (re.compile(r"passwd|password|pwd", re.I), _passwords)]
