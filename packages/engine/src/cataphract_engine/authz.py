"""Authorization rules that need the program model: what guards a route, and what its handler checks.

The structural rules in sast.py read one file as text and compare a route with its siblings. These read the syntax tree
and the resolved guards (ir/program.py), so they see a check made in the handler's body or in a helper, and they are not
misled by a comment that mentions an owner. For Python:

  admin-route-without-role-check   an administrative route asks who the caller is, never what they may do
  route-missing-auth               an administrative route that asks nothing at all
  role-check-skipped-without-session   `if user and user.role != "admin": 403`, and nothing refuses a caller with no session
  object-without-ownership-check   a record loaded by the URL's id, and nothing in the handler refers to the caller

and the first of them for Express routes with an inline handler.

Each is an indicator, reported as potential. Anything that might be the missing check (a helper whose name speaks of roles
or permissions, middleware that refuses requests) keeps a rule quiet: a missed route costs less than a report nobody trusts.
"""
from __future__ import annotations

import ast
import re
from typing import Dict, Iterable, List, Optional

from . import guards as G
from .sast import (AUTH_MW, BOLA_RULE, EXPRESS_ROUTE, JS, MISSING_AUTH, OWNERSHIP, PY, SUPPRESS, TEST_PATH, Rule, _line_of,
                   finding)

ADMIN_ROLE_RULE = Rule(
    "admin-route-without-role-check", "Administrative route checks sign-in but not the caller's role", JS + PY, "", "high", "CWE-862",
    "access", "authz", "Any signed-in user can use an administrative function by requesting its address.",
    "Check the caller's role or permission on the server for this route, ideally once for the whole administrative router.",
    "router = APIRouter(prefix='/admin', dependencies=[Depends(require_role('admin'))])", confidence="tentative")
ROLE_SKIP_RULE = Rule(
    "role-check-skipped-without-session", "Role check runs only when there is a session", PY, "", "high", "CWE-306",
    "access", "authz", "A request without a session skips the check and is served like an entitled user's.",
    "Refuse the request when there is no user first, then check the role.",
    "if user is None:\n    abort(401)\nif user.role != 'admin':\n    abort(403)", confidence="firm")
RULES = [ADMIN_ROLE_RULE, ROLE_SKIP_RULE]
STRUCTURAL = {MISSING_AUTH.id, BOLA_RULE.id} | {r.id for r in RULES}      # their `code` is a route, not a source line

_ADMIN_WORDS = {"admin", "admins", "administrator", "administration", "backoffice", "superuser", "sysadmin", "superadmin"}
_NOT_A_FUNCTION = re.compile(r"log[-_]?(?:in|out)|sign[-_]?(?:in|out)|register|forgot|reset|health|static|assets|callback", re.I)
# A call that decides what the caller may do. Not just any name with "admin" in it: list_admin_users() decides nothing.
_DECIDES = re.compile(r"role|permission|privilege|authori[sz]e|polic(?:y|ies)|entitle|scope|(?:^|[._])(?:can|may|allow(?:ed|s)?|enforce)(?:_|$)|"
                      r"(?:is|has|check|ensure|require|requires|verify|assert|only|must_be)_?(?:super_?)?(?:admin|staff|superuser|access)|"
                      r"admin_?(?:only|required|user_required|auth)|staff_member_required|current_(?:active_)?(?:admin|superuser|staff)", re.I)
_MIXIN_DECIDES = re.compile(r"PermissionRequired|UserPassesTest|Admin|Staff|Superuser|Role", re.I)
# Records meant for everyone: an id in these addresses names an item, not somebody's data.
_SHARED = re.compile(r"/(?:catalog(?:ue)?|products?|items?|articles?|posts?|blog|news|pages?|categor(?:y|ies)|tags?|docs?|help|faq|public|"
                     r"countries|locations|courses|events|plans)/[^/]*[<{:]", re.I)
_LOADS = re.compile(r"^(?:get|get_or_404|get_object_or_404|first_or_404|filter|filter_by|query|execute|scalar|find|find_one|find_by_id|"
                    r"get_by_id|fetch\w*|load\w*|retrieve\w*)$")


def is_admin_path(path: str) -> bool:
    words = re.split(r"[/\-_.]+", re.sub(r"[<{][^>}]*[>}]", "", path.lower()))
    return bool(_ADMIN_WORDS & set(words)) and not _NOT_A_FUNCTION.search(path)


def scan(texts: Dict[str, str], index=None, complete: bool = True) -> List[Dict]:
    """`complete` False: only some of the repository's files are here. The missing check could be in one of the others,
    so nothing is reported."""
    if not complete:
        return []
    out = _express(texts)
    if index is not None:
        from .ir.program import program_of
        out += _python(texts, program_of(index))
    return out


# ------------------------------------------------------------------------------------------------------------ Python
def _python(texts: Dict[str, str], pm) -> List[Dict]:
    out: List[Dict] = []
    gates = _refusing_middleware(pm)
    shielded = bool(gates) or any(re.search(r"LoginRequiredMiddleware|add_middleware\(\s*\w*Auth\w*", t) for t in pm.texts.values())
    gate_decides = any(_decides_in(f.node) for f in gates)
    mounts = _mounts(pm)
    for ep in pm.entries:
        fn = pm.functions[ep.function]
        if ep.kind != "http" or not ep.path or ep.path == "*" or fn.is_module:
            continue
        path, line = _address(pm, fn, ep.path, mounts)
        if _suppressed(texts, fn):
            continue
        method = "/".join(ep.methods) or "ANY"

        def report(rule, description, title=""):
            out.append(finding(rule, fn.file, line, f"{method} {path} → {fn.name}()", bool(TEST_PATH.search(fn.file)),
                               extra={"description": description, "route": {"path": path, "methods": list(ep.methods), "handler": fn.name},
                                      **({"title": title} if title else {})}))

        skipped = _skipped_role_check(pm, fn) if ep.access == "public" else None
        if skipped is not None and not shielded:
            report(ROLE_SKIP_RULE, f"{fn.name}() refuses the request when `{ast.unparse(skipped)[:80]}`, but nothing refuses a request "
                                   "without a session, so an anonymous caller passes.")
            continue
        if is_admin_path(path):
            decided = gate_decides or _decides(pm, ep, fn)
            if ep.access == "authenticated" and not decided:
                report(ADMIN_ROLE_RULE, f"{fn.name}() is behind {ep.enforced[0].name or 'a sign-in check'}, which establishes who the caller is. "
                                        "Neither it nor the handler checks a role or permission.")
            elif ep.access == "public" and not decided and not shielded and not _fixed_page(fn.node) and not G.denies(fn.node, pm.resolver(fn), codes=G.HIDING_CODES):
                report(MISSING_AUTH, f"{path} looks administrative, and neither a guard nor {fn.name}() refuses anyone.",
                       "Administrative route without authentication")
        elif ep.access == "authenticated":
            name = _unscoped_load(pm, ep, fn, path)
            if name:
                report(BOLA_RULE, f"{fn.name}() loads an object by '{name}' from the URL, and nothing in it refers to the signed-in user, "
                                  "a tenant or a permission.")
    return out


def _suppressed(texts: Dict[str, str], fn) -> bool:
    lines = texts.get(fn.file, "").splitlines()[max(0, fn.start - 1):fn.line]
    return any(SUPPRESS.search(ln) for ln in lines)


def _literal_prefix(call: ast.Call) -> str:
    for k in call.keywords:
        if k.arg in ("prefix", "url_prefix") and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str):
            return "/" + k.value.value.strip("/") if k.value.value.strip("/") else ""
    return ""


def _mounts(pm) -> Dict:
    """Prefixes given where a router or blueprint is mounted: include_router(admin.router, prefix="/admin")."""
    out = {}
    for path in sorted(pm.trees):
        for n in ast.walk(pm.trees[path]):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("include_router", "register_blueprint") and n.args:
                target, prefix = pm.router_target(path, n.args[0]), _literal_prefix(n)
                if target and prefix:
                    out.setdefault(target, prefix)
    return out


def _address(pm, fn, path: str, mounts: Dict):
    """The route's address with the prefixes of its router, and the line of the decorator that declares it."""
    for d in fn.node.decorator_list:
        obj = d.func.value if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) else None
        if not isinstance(obj, ast.Name) or not d.args or not isinstance(d.args[0], ast.Constant):
            continue
        made = pm.assigns.get(fn.file, {}).get(obj.id)
        own = _literal_prefix(made) if isinstance(made, ast.Call) else ""
        # Flask's register_blueprint(url_prefix=) replaces the blueprint's own prefix; FastAPI's include_router adds to it.
        mount = mounts.get((fn.file, obj.id), "")
        blueprint = isinstance(made, ast.Call) and G.dotted(made.func).split(".")[-1] == "Blueprint"
        prefix = (mount or own) if blueprint else mount + own
        return ("" if prefix and path.startswith(prefix + "/") else prefix) + path, d.lineno
    return path, fn.start


def _refusing_middleware(pm) -> List:
    """Functions in front of every route that turn requests away, so "this route has no guard" cannot be concluded."""
    out = []
    for fn in pm.functions.values():
        if fn.is_module:
            continue
        cls = pm.classes[fn.cls] if fn.cls else None
        middleware = any(re.search(r"middleware|before_request|before_app_request", d) for d in fn.decorators) or (
            cls is not None and (re.search(r"Middleware", cls.name) or any("Middleware" in G.dotted(b) for b in cls.bases)))
        if middleware and G.denies(fn.node, pm.resolver(fn), codes=G.HIDING_CODES):
            out.append(fn)
    return out


def _fixed_page(node: ast.AST) -> bool:
    """The handler only returns text written in the source: there is no data or action to protect."""
    body = [st for st in node.body if not (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant))]
    if len(body) != 1 or not isinstance(body[0], ast.Return) or body[0].value is None:
        return False
    v = body[0].value
    parts = list(v.args) + [k.value for k in v.keywords] if isinstance(v, ast.Call) and not re.search(r"render|template", G.dotted(v.func), re.I) else [v]
    return bool(parts) and all(isinstance(n, (ast.Constant, ast.Dict, ast.List, ast.Tuple, ast.Load)) for p in parts for n in ast.walk(p))


def _tests(node: ast.AST) -> Iterable[ast.AST]:
    for n in ast.walk(node):
        if isinstance(n, (ast.If, ast.IfExp, ast.While, ast.Assert)):
            yield n.test
        elif isinstance(n, ast.comprehension):
            yield from n.ifs


def _decides_in(node: ast.AST) -> bool:
    if any(G.ROLE_WORDS.search(ast.unparse(t)) for t in _tests(node)):
        return True
    return any(isinstance(n, ast.Call) and (_DECIDES.search(G.dotted(n.func)) or any(
        isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.lower() in _ADMIN_WORDS | {"staff", "owner", "manager"}
        for a in list(n.args) + [k.value for k in n.keywords]) and re.search(r"require|check|ensure|guard|auth", G.dotted(n.func), re.I))
        for st in getattr(node, "body", []) for n in ast.walk(st))


def _decides(pm, ep, fn) -> bool:
    """Does anything between the request and the handler's work look at a role or a permission?"""
    node = fn.node
    for d in node.decorator_list:
        route = isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.args and isinstance(d.args[0], ast.Constant) \
            and str(d.args[0].value).startswith("/")
        text = " ".join(ast.unparse(k.value) for k in d.keywords if k.arg == "dependencies") if route else ast.unparse(d)
        if _DECIDES.search(text) or G.ROLE_WORDS.search(text):
            return True
    for dflt in list(node.args.defaults) + [k for k in node.args.kw_defaults if k is not None]:
        if G.depends_target(dflt) is not None and (_DECIDES.search(ast.unparse(dflt)) or G.ROLE_WORDS.search(ast.unparse(dflt))):
            return True
    for g in ep.guards:
        if G.ROLE_WORDS.search(g.name) or (g.kind == "mixin" and _MIXIN_DECIDES.search(g.name)):
            return True
    if _decides_in(node):
        return True
    # Helpers it calls or depends on, two levels down, and hooks that run before it.
    seen, level = {fn.key}, [fn.key]
    level += [f.key for f in pm.functions.values() if any(g.kind == "before_request" and g.name == f.qualname and g.file == f.file for g in ep.guards)]
    for _ in range(2):
        nxt = []
        for key in level:
            for c in pm.out.get(key, []):
                if c.callee in pm.functions and c.callee not in seen:
                    seen.add(c.callee)
                    nxt.append(c.callee)
        if any(_decides_in(pm.functions[k].node) for k in nxt + level if not pm.functions[k].is_module and k != fn.key):
            return True
        level = nxt
    return False


def _presence(test: ast.AST) -> bool:
    """`user`, `user is not None`: true when someone is signed in."""
    if isinstance(test, (ast.Name, ast.Attribute, ast.Call)):
        return True
    return isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.IsNot) and \
        isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None


def _skipped_role_check(pm, fn) -> Optional[ast.AST]:
    r = pm.resolver(fn)

    def refuses(body) -> bool:
        return G._terminates(body) and G.denies(ast.Module(body=body, type_ignores=[]), r)

    for st in fn.node.body[:12]:
        if not isinstance(st, ast.If) or (st.orelse and G.denies(ast.Module(body=st.orelse, type_ignores=[]), r)):
            continue
        t = st.test
        if isinstance(t, ast.BoolOp) and isinstance(t.op, ast.And) and refuses(st.body):
            present = [v for v in t.values if _presence(v) and pm._credential_backed(fn, v)]
            if present and any(G._role_check(v) for v in t.values):
                return t
        if _presence(t) and pm._credential_backed(fn, t):
            inner = st.body[0]
            if isinstance(inner, ast.If) and G._role_check(inner.test) and refuses(inner.body) and not inner.orelse and len(st.body) == 1:
                return ast.BoolOp(op=ast.And(), values=[t, inner.test])
    return None


def _unscoped_load(pm, ep, fn, path: str) -> str:
    """The URL id a record is loaded by when nothing in the handler refers to the caller; "" otherwise."""
    ids = [p for p in re.findall(r"[<{](?:\w+:)?(\w+)(?::\w+)?[>}]", path) if re.search(r"(?:id|slug|uuid)$", p, re.I) and p in fn.params]
    if not ids or _SHARED.search(path) or _decides(pm, ep, fn):
        return ""
    a = fn.node.args
    positional = a.posonlyargs + a.args
    principals = {arg.arg for arg, d in list(zip(positional[len(positional) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
                  if d is not None and G.depends_target(d) is not None and _is_guard(ep, d)}
    presence = {id(st) for kind, st in G.inline_guards(fn.node, pm.resolver(fn)) if kind == "inline_check" and not isinstance(st.test, ast.BoolOp)}
    body = [st for st in fn.node.body if id(st) not in presence
            and not (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant))]
    # A caller read into a variable (`who = user_of(request)`) and used after the sign-in check also scopes the handler.
    principals |= {t.id for st in body if isinstance(st, ast.Assign) for t in st.targets
                   if isinstance(t, ast.Name) and pm._credential_backed(fn, st.value)}
    work = [st for st in body if not (isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id in principals for t in st.targets))]
    used = {n.id for st in work for n in ast.walk(st) if isinstance(n, ast.Name)}
    if used & principals or OWNERSHIP.search("\n".join(ast.unparse(st) for st in work)):
        return ""
    for st in work:
        for n in ast.walk(st):
            if isinstance(n, ast.Call) and _LOADS.match(G.dotted(n.func).split(".")[-1]):
                given = {x.id for v in list(n.args) + [k.value for k in n.keywords] for x in ast.walk(v) if isinstance(x, ast.Name)}
                hit = next((p for p in ids if p in given), "")
                if hit:
                    return hit
    return ""


def _is_guard(ep, dflt: ast.AST) -> bool:
    name = G.dotted(G.depends_target(dflt))
    return any(g.enforced and g.name == name for g in ep.guards)


# ----------------------------------------------------------------------------------------------------------- Express
_JS_DECIDES = re.compile(r"role|permission|privilege|scope|polic(?:y|ies)|\bacl\b|authorize|\bcan\(|allowed|"
                         r"(?:is|has|require|ensure|check|verify|only|assert)_?(?:super)?admin|admin(?:only|auth|guard|required|middleware)", re.I)


def _express(texts: Dict[str, str]) -> List[Dict]:
    js = {p: t for p, t in texts.items() if "." in p and "." + p.rsplit(".", 1)[-1].lower() in JS and len(t) <= 1_500_000}
    # Role middleware mounted anywhere (`app.use('/admin', requireAdmin, router)`) may cover any of these routes.
    if any(_JS_DECIDES.search(m.group(0)) for t in js.values() for m in re.finditer(r"\.use\([^\n]*", t)):
        return []
    out = []
    for path, text in js.items():
        routes = list(EXPRESS_ROUTE.finditer(text))
        lines = text.splitlines()
        for i, m in enumerate(routes):
            verb, rpath, rest = m.group(1), m.group(3), m.group(4)
            if not is_admin_path(re.sub(r":\w+", "", rpath)):
                continue
            head = re.split(r"=>|\bfunction\b", rest)[0]
            signed_in = AUTH_MW.search(head)
            if not signed_in or head == rest:
                continue                 # not behind a sign-in check, or the handler is elsewhere and may check the role
            line = _line_of(text, m.start(2))
            last = _line_of(text, routes[i + 1].start(2)) - 1 if i + 1 < len(routes) else len(lines)
            body = "\n".join(re.sub(r"//.*", "", ln) for ln in lines[line - 1:min(last, line + 60)])
            if _JS_DECIDES.search(body.replace(rpath, "")) or SUPPRESS.search(lines[line - 1]):
                continue
            out.append(finding(ADMIN_ROLE_RULE, path, line, f"{verb.upper()} {rpath}", bool(TEST_PATH.search(path)),
                               extra={"description": f"{verb.upper()} {rpath} is behind a sign-in check. Neither its middleware nor its handler "
                                                     "checks a role or permission.", "route": {"path": rpath, "methods": [verb.upper()], "handler": "the inline handler", "entry": {
                                                         "access": "authenticated", "file": path, "line": line,
                                                         "guards": [{"kind": "middleware", "evidence": signed_in.group(0).strip("(, ")}]}}}))
    return out
