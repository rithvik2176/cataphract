"""Deterministic, AST-guided remediation playbooks (Remediation Engineer, no-LLM mode).

Each playbook makes the smallest edit that removes the traced root cause and returns
None when the code shape is not one it can transform with certainty - in which case
the engine falls back to the LLM engineer (if enabled) or reports `no_fix`.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

Edit = Tuple[int, int, str]  # (start_offset, end_offset, replacement)


def read_src(p: Path) -> str:
    """Read preserving the file's original newlines (never translate LF/CRLF)."""
    with open(p, encoding="utf-8", newline="") as fh:
        return fh.read()


def write_src(p: Path, text: str):
    with open(p, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _nl(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _line_offsets(text: str) -> List[int]:
    offs, total = [0], 0
    for line in text.splitlines(keepends=True):
        total += len(line)
        offs.append(total)
    return offs


def _off(text: str, offs: List[int], line: int, col_bytes: int) -> int:
    start = offs[line - 1]
    line_text = text[start:offs[line] if line < len(offs) else len(text)]
    return start + len(line_text.encode("utf-8")[:col_bytes].decode("utf-8", errors="ignore"))


def _node_span(text, offs, n) -> Tuple[int, int]:
    return _off(text, offs, n.lineno, n.col_offset), _off(text, offs, n.end_lineno, n.end_col_offset)


def _apply(text: str, edits: List[Edit]) -> str:
    for s, e, rep in sorted(edits, key=lambda x: -x[0]):
        text = text[:s] + rep + text[e:]
    return text


def _find_call(tree, pos) -> Optional[ast.Call]:
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and (n.lineno, n.col_offset, n.end_lineno, n.end_col_offset) == tuple(pos):
            return n
    return None


def _enclosing_func(tree, line):
    best = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= line <= n.end_lineno:
            if best is None or n.lineno > best.lineno:
                best = n
    return best


def _ensure_import(text: str, tree, module: str) -> List[Edit]:
    for n in tree.body:
        if isinstance(n, ast.Import) and any(a.name == module and a.asname is None for a in n.names):
            return []
    last = None
    for n in tree.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            last = n
        elif last is not None:
            break
    offs = _line_offsets(text)
    if last is None:
        doc = tree.body[0] if tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(getattr(tree.body[0], "value", None), ast.Constant) else None
        pos = offs[doc.end_lineno] if doc else 0
    else:
        pos = offs[last.end_lineno]
    return [(pos, pos, f"import {module}{_nl(text)}")]


# ------------------------------------------------------------------------- SQLi
def _placeholder_style(text: str) -> Optional[str]:
    if re.search(r"^\s*(?:import sqlite3|from sqlite3|import aiosqlite)", text, re.M):
        return "qmark"
    if re.search(r"^\s*(?:import|from)\s+(?:psycopg2?|pymysql|MySQLdb|mysql\.connector|asyncpg)", text, re.M):
        return "asyncpg" if "asyncpg" in text else "format"
    return None


def _parts(node) -> Optional[List[Tuple[str, object]]]:
    """Flatten an f-string or '+' concatenation into [('lit', str) | ('expr', ast)]."""
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(("lit", v.value))
            elif isinstance(v, ast.FormattedValue):
                if v.format_spec is not None or v.conversion not in (-1, None):
                    return None
                out.append(("expr", v.value))
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        l, r = _parts(node.left), _parts(node.right)
        return None if l is None or r is None else l + r
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [("lit", node.value)]
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
        return [("expr", node)]
    return None


def _open_quote(sql: str) -> int:
    """Index of the unterminated SQL string literal's opening quote in `sql`, or -1."""
    start, q, i = -1, None, 0
    while i < len(sql):
        ch = sql[i]
        if q is None and ch in ("'", '"'):
            q, start = ch, i
        elif q is not None and ch == q:
            if i + 1 < len(sql) and sql[i + 1] == q:  # escaped '' inside literal
                i += 1
            else:
                q, start = None, -1
        i += 1
    return start


def _parameterize(text, parts, style) -> Optional[Tuple[str, List[str]]]:
    """Turn [literal | expr] parts into (sql_with_placeholders, [param_expr_source]).

    An interpolation inside a quoted SQL literal  ...LIKE '%{x}%'...  binds the *whole*
    literal as one parameter:  LIKE ?  with  '%' + str(x) + '%'.  A placeholder inside
    quotes would be literal text and silently break the query."""
    sql, params, n = "", [], 0
    pending: Optional[List[str]] = None  # pieces of a quoted literal being bound as one parameter
    quote_ch = ""
    for kind, v in parts:
        if kind == "lit":
            if pending is None:
                sql += v
                continue
            close, j = -1, 0
            while j < len(v):  # find the closing quote, skipping SQL-escaped doubled quotes
                if v[j] == quote_ch:
                    if j + 1 < len(v) and v[j + 1] == quote_ch:
                        j += 2
                        continue
                    close = j
                    break
                j += 1
            unq = lambda s: s.replace(quote_ch * 2, quote_ch)  # noqa: E731  SQL '' -> literal '
            if close < 0:
                pending.append(repr(unq(v))) if v else None
                continue
            if v[:close]:
                pending.append(repr(unq(v[:close])))
            if len(pending) == 1 and pending[0].startswith("str("):
                pending = [pending[0][4:-1]]  # '{x}' alone: bind x itself
            params.append(" + ".join(pending))
            pending = None
            n += 1
            sql += {"qmark": "?", "format": "%s", "asyncpg": f"${n}"}[style] + v[close + 1:]
            continue
        src = ast.get_source_segment(text, v)
        if src is None:
            return None
        if pending is not None:
            pending.append(f"str({src})")
            continue
        start = _open_quote(sql)
        if start >= 0:
            quote_ch = sql[start]
            prefix = sql[start + 1:]
            sql = sql[:start]
            pending = ([repr(prefix.replace(quote_ch * 2, quote_ch))] if prefix else []) + [f"str({src})"]
            continue
        n += 1
        sql += {"qmark": "?", "format": "%s", "asyncpg": f"${n}"}[style]
        params.append(src)
    if pending is not None:
        return None  # unterminated literal: not a shape we can rewrite safely
    if style == "format" and "%" in sql.replace("%s", ""):
        return None  # literal % would need escaping with format-style placeholders
    if not params:
        return None
    return sql, params


def fix_sqli(text: str, hit: Dict) -> Optional[Tuple[str, str]]:
    tree = ast.parse(text)
    call = _find_call(tree, hit["call_pos"])
    if call is None or not call.args or len(call.args) > 1 and not isinstance(call.args[1], ast.Constant):
        return None
    if len(call.args) > 1:
        return None  # already passes parameters; shape not handled
    style = _placeholder_style(text)
    if style is None:
        return None
    offs = _line_offsets(text)
    arg = call.args[0]
    edits: List[Edit] = []
    if isinstance(arg, ast.Name):  # query = f"..." ; cur.execute(query)
        func = _enclosing_func(tree, call.lineno)
        assign = None
        for n in ast.walk(func) if func else []:
            if isinstance(n, ast.Assign) and n.lineno < call.lineno and any(isinstance(t, ast.Name) and t.id == arg.id for t in n.targets):
                if assign is None or n.lineno > assign.lineno:
                    assign = n
        if assign is None:
            return None
        parts = _parts(assign.value)
        if parts is None:
            return None
        res = _parameterize(text, parts, style)
        if res is None:
            return None
        sql, params = res
        names = {x.id for p in params for x in ast.walk(ast.parse(p)) if isinstance(x, ast.Name)}
        for n in ast.walk(func):  # params must not be reassigned between the two statements
            if isinstance(n, ast.Assign) and assign.lineno < n.lineno < call.lineno and any(isinstance(t, ast.Name) and t.id in names for t in n.targets):
                return None
        s, e = _node_span(text, offs, assign.value)
        edits.append((s, e, repr(sql)))
        ps = _node_span(text, offs, arg)[1]
        edits.append((ps, ps, ", (" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"))
    else:
        parts = _parts(arg)
        if parts is None or all(k == "expr" for k, _ in parts):
            return None
        res = _parameterize(text, parts, style)
        if res is None:
            return None
        sql, params = res
        s, e = _node_span(text, offs, arg)
        edits.append((s, e, repr(sql) + ", (" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"))
    new = _apply(text, edits)
    ast.parse(new)
    return new, f"Replaced string-built SQL with a parameterised query ({style} placeholders) bound to {', '.join(params)}."


def fix_sqli_via_wrapper(texts: Dict[str, str], hit: Dict) -> Optional[Tuple[str, str, str]]:
    """String-built SQL passed to a project helper that forwards it to the driver, e.g.

        def query(sql, params=()): return conn.execute(sql, params).fetchall()     # db.py
        rows = query(f"SELECT ... WHERE c = '{category}'")                          # caller

    becomes  query("SELECT ... WHERE c = ?", (category,)). Applied only when the helper passes its first parameter as
    the SQL and its second as the bound parameters straight into the sink call, and the caller passes exactly one
    argument. Placeholders follow the driver imported by the helper's module. Returns (file, new_text, note)."""
    sink_text = texts.get(hit["file"])
    if sink_text is None:
        return None
    stree = ast.parse(sink_text)
    sink = _find_call(stree, hit["call_pos"])
    helper = _enclosing_func(stree, hit["line"])
    if sink is None or helper is None or len(sink.args) < 2:
        return None
    params = [a.arg for a in helper.args.args if a.arg not in ("self", "cls")]
    if len(params) < 2 or not (isinstance(sink.args[0], ast.Name) and sink.args[0].id == params[0]
                               and isinstance(sink.args[1], ast.Name) and sink.args[1].id == params[1]):
        return None
    style = _placeholder_style(sink_text)
    if style is None:
        return None
    # the caller: the step where the tainted value was passed into the helper's SQL parameter
    passed = [st for st in hit.get("steps") or [] if st.get("note") == f"Passed to {helper.name}() as '{params[0]}'"]
    if not passed:
        return None
    cfile, cline = passed[-1]["file"], passed[-1]["line"]
    ctext = texts.get(cfile)
    if ctext is None:
        return None
    ctree = ast.parse(ctext)
    calls = [n for n in ast.walk(ctree) if isinstance(n, ast.Call) and n.lineno == cline
             and (getattr(n.func, "id", None) == helper.name or getattr(n.func, "attr", None) == helper.name)]
    if len(calls) != 1 or len(calls[0].args) != 1 or calls[0].keywords:
        return None
    call = calls[0]
    parts = _parts(call.args[0])
    if parts is None or all(k == "expr" for k, _ in parts):
        return None
    res = _parameterize(ctext, parts, style)
    if res is None:
        return None
    sql, bound = res
    offs = _line_offsets(ctext)
    s_, e_ = _node_span(ctext, offs, call.args[0])
    new = _apply(ctext, [(s_, e_, repr(sql) + ", (" + ", ".join(bound) + ("," if len(bound) == 1 else "") + ")")])
    ast.parse(new)
    return cfile, new, (f"Replaced the string-built SQL passed to {helper.name}() with a parameterised query "
                        f"({style} placeholders) bound to {', '.join(bound)}; {helper.name}() forwards it to the driver.")


# ------------------------------------------------------------------------- XSS
def _tainted_names(hit: Dict) -> set:
    names = set(hit.get("labels", []))
    for s in hit.get("steps", []):
        m = re.search(r"Assigned to '(\w+)'|Appended to '(\w+)'|as '(\w+)'", s.get("note", ""))
        if m:
            names.add(next(g for g in m.groups() if g))
    return names


def _is_escaped(v) -> bool:
    return isinstance(v, ast.Call) and (ast.unparse(v.func).split(".")[-1] in ("escape", "quote", "dumps"))


def fix_xss(text_by_file: Dict[str, str], hit: Dict, route_file: str, route_line: int) -> Optional[Tuple[str, str, str]]:
    """Escape tainted interpolations in the f-strings that build HTML in the route handler
    (the caller), so helpers that intentionally emit markup keep working."""
    text = text_by_file.get(route_file)
    if text is None:
        return None
    tree = ast.parse(text)
    func = _enclosing_func(tree, route_line + 1) or _enclosing_func(tree, route_line)
    if func is None:
        return None
    names = _tainted_names(hit) | {a.arg for a in func.args.args}
    names -= {"self", "request", "req"}
    offs = _line_offsets(text)
    edits: List[Edit] = []
    wrapped = []
    for n in ast.walk(func):
        if isinstance(n, ast.JoinedStr):
            lits = "".join(v.value for v in n.values if isinstance(v, ast.Constant))
            if "<" not in lits:
                continue
            for v in n.values:
                if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name) and v.value.id in names and not _is_escaped(v.value):
                    s, e = _node_span(text, offs, v.value)
                    edits.append((s, e, f"html.escape(str({v.value.id}))"))
                    wrapped.append(f"{v.value.id} (line {v.value.lineno})")
    if not edits:
        return None
    edits += _ensure_import(text, tree, "html")
    new = _apply(text, edits)
    ast.parse(new)
    return route_file, new, f"HTML-escaped untrusted values interpolated into markup: {', '.join(wrapped)}."


# ------------------------------------------------------------------------- open redirect
HELPER = '''

def _cataphract_is_safe_redirect(target) -> bool:
    """Allow only same-site relative paths as redirect targets (added by Cataphract)."""
    from urllib.parse import urlsplit
    value = str(target or "").replace("\\\\", "/").strip()
    parts = urlsplit(value)
    return value.startswith("/") and not value.startswith("//") and not parts.scheme and not parts.netloc
'''


def fix_redirect(text: str, hit: Dict) -> Optional[Tuple[str, str]]:
    tree = ast.parse(text)
    call = _find_call(tree, hit["call_pos"])
    if call is None:
        return None
    arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "url"), None)
    if not isinstance(arg, (ast.Name, ast.Attribute)):
        return None
    offs = _line_offsets(text)
    src = ast.get_source_segment(text, arg)
    s, e = _node_span(text, offs, arg)
    edits: List[Edit] = [(s, e, f'({src} if _cataphract_is_safe_redirect({src}) else "/")')]
    if "_cataphract_is_safe_redirect" not in text:
        last = None
        for n in tree.body:
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                last = n
        pos = offs[last.end_lineno] if last else 0
        edits.append((pos, pos, HELPER.replace("\n", _nl(text))))
    new = _apply(text, edits)
    ast.parse(new)
    return new, f"Redirect target '{src}' is now restricted to same-site relative paths; anything else falls back to '/'."


def bump_requirement(text: str, name: str, current: str, fixed: str) -> Optional[str]:
    """`name==current` -> `name==fixed` in a pip requirements file, keeping extras, markers and comments. Only exact pins
    are rewritten: a range (>=, ~=) is the project's own choice and is left to a human."""
    norm = re.sub(r"[-_.]+", "-", name).lower()
    out, n = [], 0
    for ln in text.splitlines(keepends=True):
        m = re.match(r"^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?(\s*==\s*)([A-Za-z0-9.+!_-]+)(.*)$", ln.rstrip("\r\n"))
        if m and re.sub(r"[-_.]+", "-", m.group(2)).lower() == norm and m.group(5) == current:
            ln = f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{m.group(4)}{fixed}{m.group(6)}" + ln[len(ln.rstrip("\r\n")):]
            n += 1
        out.append(ln)
    return "".join(out) if n == 1 else None


def apply_playbook(worktree: Path, analysis: Dict) -> Optional[Dict]:
    prim = analysis.get("primary")
    vcls = analysis.get("vclass")
    if analysis.get("classification") == "dependency" and analysis.get("fixed") and analysis.get("manifest"):
        manifest = analysis["manifest"]
        if re.search(r"(^|/)requirements[\w.-]*\.txt$", manifest) and (worktree / manifest).is_file():
            new = bump_requirement(read_src(worktree / manifest), analysis["package"], analysis.get("current") or "", analysis["fixed"])
            if new:
                write_src(worktree / manifest, new)
                return {"files": [manifest], "playbook": "pip-requirement-bump",
                        "notes": f"Pinned {analysis['package']} to {analysis['fixed']} (was {analysis.get('current')}), the advisory's fixed version."}
        return None
    if not prim or analysis.get("classification") != "confirmed_source" or not prim["file"].endswith(".py"):
        return None
    f = worktree / prim["file"]
    text = read_src(f)
    if vcls == "sqli":
        res = fix_sqli(text, prim)
        if res:
            write_src(f, res[0])
            return {"files": [prim["file"]], "notes": res[1], "playbook": "python-sqli-parameterize"}
        files = {prim["file"]} | {st["file"] for st in prim.get("steps") or [] if st.get("file", "").endswith(".py")}
        texts = {fn: read_src(worktree / fn) for fn in files if (worktree / fn).is_file()}
        res = fix_sqli_via_wrapper(texts, prim)
        if res:
            write_src(worktree / res[0], res[1])
            return {"files": [res[0]], "notes": res[2], "playbook": "python-sqli-parameterize-helper"}
    elif vcls == "redirect":
        res = fix_redirect(text, prim)
        if res:
            write_src(f, res[0])
            return {"files": [prim["file"]], "notes": res[1], "playbook": "python-redirect-allowlist"}
    elif vcls == "xss" and prim.get("route"):
        rfile, rline = prim["route"]["file"], prim["route"]["line"]
        texts = {rfile: read_src(worktree / rfile)}
        res = fix_xss(texts, prim, rfile, rline)
        if res:
            write_src(worktree / res[0], res[1])
            return {"files": [res[0]], "notes": res[2], "playbook": "python-xss-escape"}
    return None
