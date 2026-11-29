"""Non-Python indexing: Tree-sitter function chunking (when available) and route
extraction for Express/Koa/Next, Spring, Laravel, Gin and Rails-style routers."""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from .pyindex import route_regex

TS_LANG = {".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
           ".tsx": "tsx", ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".kt": "kotlin",
           ".rs": "rust", ".scala": "scala", ".py": "python"}
FUNC_NODES = {"function_declaration", "function_definition", "method_definition", "method_declaration", "arrow_function",
              "function_expression", "function", "method", "func_literal", "constructor_declaration", "function_item",
              "local_function_statement", "singleton_method", "lambda_expression"}

ROUTE_PATTERNS = [
    ("express", re.compile(r"\b(?:app|router|server|api|route[rs]?)\s*\.\s*(get|post|put|delete|patch|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]")),
    ("spring", re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\"([^\"]+)\"")),
    ("laravel", re.compile(r"Route::(get|post|put|delete|patch|any)\s*\(\s*['\"]([^'\"]+)['\"]")),
    ("gin", re.compile(r"\.\s*(GET|POST|PUT|DELETE|PATCH)\s*\(\s*\"([^\"]+)\"")),
    ("rails", re.compile(r"^\s*(get|post|put|patch|delete)\s+['\"]([^'\"]+)['\"]", re.M)),
]

_parsers: Dict[str, object] = {}


def _parser(lang: str):
    if lang in _parsers:
        return _parsers[lang]
    try:
        from tree_sitter_language_pack import get_parser
        _parsers[lang] = get_parser(lang)
    except Exception:
        _parsers[lang] = None
    return _parsers[lang]


def treesitter_available() -> bool:
    return _parser("javascript") is not None


def chunks(path: str, text: str) -> List[Dict]:
    """Function-level chunks [{file, start, end, name, kind}] using Tree-sitter;
    falls back to fixed 60-line windows when no grammar is available."""
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    lang = TS_LANG.get(ext)
    out: List[Dict] = []
    p = _parser(lang) if lang else None
    if p is not None:
        try:
            tree = p.parse(text.encode("utf-8", errors="replace"))
            stack = [tree.root_node]
            while stack:
                n = stack.pop()
                if n.type in FUNC_NODES and (n.end_point[0] - n.start_point[0]) >= 1:
                    name = _name(n, text)
                    out.append({"file": path, "start": n.start_point[0] + 1, "end": n.end_point[0] + 1, "name": name,
                                "kind": n.type})
                    if n.end_point[0] - n.start_point[0] < 120:
                        continue  # keep small functions whole; descend into large ones too
                stack.extend(n.children)
        except Exception:
            out = []
    if not out:
        lines = text.count("\n") + 1
        for s in range(1, lines + 1, 50):
            out.append({"file": path, "start": s, "end": min(lines, s + 59), "name": "", "kind": "window"})
    return out


def _name(n, text: str) -> str:
    for c in n.children:
        if c.type in ("identifier", "property_identifier", "field_identifier", "name", "constant"):
            return text.encode()[c.start_byte:c.end_byte].decode(errors="replace")
    par = n.parent
    if par is not None and par.type in ("variable_declarator", "pair", "assignment_expression"):
        for c in par.children:
            if c.type in ("identifier", "property_identifier"):
                return text.encode()[c.start_byte:c.end_byte].decode(errors="replace")
    return ""


def routes(texts: Dict[str, str]) -> List[Dict]:
    out = []
    for path, t in texts.items():
        if path.endswith(".py"):
            continue
        for fw, rx in ROUTE_PATTERNS:
            for m in rx.finditer(t):
                verb, rp = m.group(1).upper(), m.group(2)
                if not rp.startswith("/"):
                    continue
                line = t.count("\n", 0, m.start()) + 1
                rx_path = re.sub(r":(\w+)", "{\\1}", rp)  # express :id -> {id}
                out.append({"methods": [verb if verb not in ("REQUEST", "ALL", "ANY") else "GET"], "path": rp, "handler": "",
                            "file": path, "line": line, "params": re.findall(r"[:{](\w+)", rp), "framework": fw,
                            "regex": route_regex(rx_path)})
    return out


def find_route(routes_: List[Dict], url_path: str) -> List[Dict]:
    url_path = url_path.rstrip("/") or "/"
    return [r for r in routes_ if re.match(r["regex"], url_path)]
