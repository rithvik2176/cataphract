"""Authentication guards: what stands between an HTTP request and a handler's code (SI-S1, C1).

Two layers, sharing one vocabulary:
  * the regular expressions the structural SAST rules use (sast.structural imports them from here, unchanged);
  * AST predicates the program model uses to decide whether a route really requires a signed-in user.

A guard counts as *enforced* only when the code shows it denying a request: raising or returning 401/403, aborting
with them, raising an Unauthorized/Forbidden-style exception, or redirecting to a login page. A dependency that is
declared but never denies anything (FastAPI `Depends(optional_user)` returning None) is recorded as declared-only, and
the route stays public. Names alone decide only for code outside the repository (a library's `login_required`).
"""
from __future__ import annotations

import ast
import re
from typing import Callable, Optional

# -------------------------------------------------------------------------- shared with sast.structural (unchanged)
AUTH_MW = re.compile(r"\b(?:authenticate\w*|requireAuth\w*|isAuthenticated|ensureAuth\w*|verifyToken|checkAuth|authMiddleware|protect|"
                     r"passport\.authenticate\([^)]*\)|requireLogin|withAuth|auth(?:orize)?(?:\(\s*\))?|jwtAuth|isLoggedIn)\b")
PY_AUTH = re.compile(r"login_required|jwt_required|permission_required|roles_required|auth_required|requires_auth|Depends\(\s*(?:get_current_\w+|current_\w+|require_\w+|auth\w*|verify_\w+)|Security\(", re.I)
OWNERSHIP = re.compile(r"current_user|request\.user|g\.user|req\.user|user_id\s*==|owner|tenant|\.user\.id|session\[\s*[\"']user|claims\[|identity|permission|authorize|can_access|policy", re.I)

# -------------------------------------------------------------------------- AST vocabulary
AUTH_DECORATOR = re.compile(
    r"(?:^|\.)(?:\w+_)?(?:login|auth|authenticated|admin|role|roles|permission|permissions|token|jwt|user|staff|superuser|scope|scopes)_required$"
    r"|(?:^|\.)requires?_(?:auth\w*|login|roles?|permissions?|admin|user|scopes?)$"
    r"|(?:^|\.)(?:authenticated|protected|fresh_jwt_required|auth\.login_required)$", re.I)
# Only for dependencies defined outside the repository, where the body cannot be read.
AUTH_DEPENDENCY_NAME = re.compile(r"^(?:get_)?current_\w+$|^require\w*$|^auth\w*$|^verify_\w+$|^get_(?:current_)?user\w*$|^\w*(?:token|auth|login)\w*$", re.I)
SECURITY_SCHEMES = {"HTTPBearer", "HTTPBasic", "HTTPDigest", "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2",
                    "APIKeyHeader", "APIKeyCookie", "APIKeyQuery", "OpenIdConnect"}
DENY_EXCEPTION = re.compile(r"(?:Unauthori[sz]ed|Forbidden|PermissionDenied|NotAuthenticated|AuthenticationFailed|AuthError|"
                            r"LoginRequired|AccessDenied|InvalidToken)\w*$")
DENY_STATUS_ATTR = re.compile(r"HTTP_40[13]_|^(?:UNAUTHORIZED|FORBIDDEN)$")
LOGIN_TARGET = re.compile(r"log_?in|sign_?in|auth", re.I)
ROLE_WORDS = re.compile(r"role|admin|is_staff|is_superuser|permission|scope|group", re.I)
DEPENDS = {"Depends", "Security"}
# Where a signed-in caller's identity comes from. An inline check counts as an authentication guard only when the value
# it tests is read from one of these (a login handler's `if not user` tests submitted credentials instead).
CREDENTIAL_CARRIER = re.compile(r"\.(?:cookies|COOKIES|session|headers|META)\b|\bsession\[|\bsession\.get\(|\bin session\b|[Aa]uthorization|[Bb]earer|"
                                r"\bcurrent_user\b|\bg\.user\b|request\.user\b|\.identity\b|get_jwt|verify_jwt|is_authenticated|"
                                r"\bprincipal\b")


def dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def is_auth_decorator(dec: ast.AST) -> bool:
    return bool(AUTH_DECORATOR.search(dotted(dec)))


DENY_CODES = (401, 403)
# A guard helper may also hide what it protects (`require_admin` answering 404); 404 counts only there, inside a check
# on the caller's credentials, never as a handler's own "not found".
HIDING_CODES = (401, 403, 404)


def _is_deny_value(n: ast.AST, codes=DENY_CODES) -> bool:
    return (isinstance(n, ast.Constant) and n.value in codes) or \
           (isinstance(n, ast.Attribute) and bool(DENY_STATUS_ATTR.search(n.attr))) or \
           (isinstance(n, ast.Name) and bool(DENY_STATUS_ATTR.search(n.id)))


def _walk_no_defs(node):
    """ast.walk that does not enter nested function or class definitions (their code runs elsewhere)."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        for c in ast.iter_child_nodes(n):
            if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                stack.append(c)


def denies(node: ast.AST, resolve: Optional[Callable[[ast.Call], Optional[ast.AST]]] = None, depth: int = 0,
           codes=DENY_CODES) -> bool:
    """Does this code refuse a request? `resolve` maps a call to the repository function it calls (or None), so a
    denial made by a helper (`return wall()` where wall() returns a 401 page) counts."""
    for n in _walk_no_defs(node):
        if isinstance(n, ast.Raise) and n.exc is not None:
            exc = n.exc.func if isinstance(n.exc, ast.Call) else n.exc
            if DENY_EXCEPTION.search(dotted(exc)):
                return True
            if isinstance(n.exc, ast.Call) and any(_is_deny_value(a, codes) for a in list(n.exc.args) + [k.value for k in n.exc.keywords]):
                return True
        if isinstance(n, ast.Call):
            name = dotted(n.func).split(".")[-1]
            args = list(n.args) + [k.value for k in n.keywords]
            if name in ("abort", "HTTPException", "JSONResponse", "HTMLResponse", "PlainTextResponse", "Response", "make_response",
                        "jsonify") and any(_is_deny_value(a, codes) for a in args):
                return True
            if name in ("redirect", "RedirectResponse", "HttpResponseRedirect", "redirect_to_login") and (
                    name == "redirect_to_login" or any(isinstance(c, ast.Constant) and isinstance(c.value, str) and LOGIN_TARGET.search(c.value)
                                                       for a in args for c in ast.walk(a))):
                return True
            if resolve is not None and depth < 2:
                target = resolve(n)
                if target is not None and denies(target, resolve, depth + 1, codes):
                    return True
        if isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and any(_is_deny_value(e, codes) for e in n.value.elts):
            return True     # Flask: return "nope", 401
    return False


def _negative_presence(test: ast.AST) -> bool:
    """`not user`, `user is None`, `not request.user.is_authenticated`, or an `or` containing one of these."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return isinstance(test.operand, (ast.Name, ast.Attribute, ast.Call, ast.Subscript))
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is) and \
            isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None:
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return any(_negative_presence(v) or _role_check(v) for v in test.values)
    return False


def _role_check(test: ast.AST) -> bool:
    """`user.role != "admin"`, `"admin" not in roles`, `not user.is_staff`."""
    if isinstance(test, ast.Compare) and any(isinstance(o, (ast.NotEq, ast.NotIn)) for o in test.ops):
        return bool(ROLE_WORDS.search(ast.unparse(test)))
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return bool(ROLE_WORDS.search(ast.unparse(test.operand)))
    return False


def _terminates(body) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise)) or any(
        isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and dotted(s.value.func).split(".")[-1] == "abort" for s in body)


def inline_guards(fn: ast.AST, resolve=None, max_statements: int = 12, codes=DENY_CODES):
    """Early-exit checks at the top of a function body that refuse unauthenticated (or unprivileged) callers.
    Yields (kind, if-node); kind is "inline_check" (presence of a user) or "inline_role_check"."""
    for st in list(getattr(fn, "body", []))[:max_statements]:
        if not isinstance(st, ast.If):
            continue
        if not _terminates(st.body) or not denies(ast.Module(body=st.body, type_ignores=[]), resolve, codes=codes):
            continue
        if _negative_presence(st.test):
            yield "inline_check", st
        elif _role_check(st.test):
            yield "inline_role_check", st


def security_scheme_enforces(call: ast.Call) -> Optional[bool]:
    """FastAPI security schemes refuse missing credentials unless auto_error=False. None: not a scheme."""
    if dotted(call.func).split(".")[-1] not in SECURITY_SCHEMES:
        return None
    for k in call.keywords:
        if k.arg == "auto_error" and isinstance(k.value, ast.Constant):
            return bool(k.value.value)
    return True


def depends_target(call: ast.AST) -> Optional[ast.AST]:
    """The dependency expression inside Depends(x) / Security(x), or None."""
    if isinstance(call, ast.Call) and dotted(call.func).split(".")[-1] in DEPENDS:
        if call.args:
            return call.args[0]
        for k in call.keywords:
            if k.arg == "dependency":
                return k.value
    return None
