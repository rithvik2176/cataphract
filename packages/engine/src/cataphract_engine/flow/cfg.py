"""Statement-level control-flow graph for one Python function (SI-S2, C2).

Nodes are statements, plus a synthetic entry and exit. Compound statements contribute a header node (the `if`/`while`
test, the `for` iterator and target, the `with` items, a `match` subject) and their bodies become sub-graphs. Every
edge may carry a condition, `(test, polarity)`: the branch is taken when `test` evaluates to `polarity`. The dataflow
uses those conditions to refine taint on the branch where a validator passed, which is what makes guard *dominance*
work: `if not is_safe(x): abort(400)` leaves only the passing edge into the code after it.

Calls that never return (`abort()`, `sys.exit()`, a `raise`) end their path. Exception edges are approximate: every
statement of a `try` body may jump to each handler, which over-approximates (a may-analysis stays sound).
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

Cond = Optional[Tuple[ast.AST, bool]]
NORETURN = {"abort", "sys.exit", "exit", "quit", "os._exit", "flask.abort", "os.abort"}


@dataclass
class Node:
    id: int
    stmt: Optional[ast.AST]          # None for entry, exit and joins
    kind: str = "stmt"               # entry | exit | stmt | if | while | for | with | match | case | handler
    line: int = 0


@dataclass
class CFG:
    nodes: List[Node] = field(default_factory=list)
    succ: Dict[int, List[Tuple[int, Cond]]] = field(default_factory=dict)
    pred: Dict[int, List[Tuple[int, Cond]]] = field(default_factory=dict)
    entry: int = 0
    exit: int = 1

    def add(self, stmt, kind="stmt") -> int:
        n = Node(len(self.nodes), stmt, kind, getattr(stmt, "lineno", 0) if stmt is not None else 0)
        self.nodes.append(n)
        self.succ[n.id] = []
        self.pred[n.id] = []
        return n.id

    def edge(self, a: int, b: int, cond: Cond = None):
        if (b, cond) not in self.succ[a]:
            self.succ[a].append((b, cond))
            self.pred[b].append((a, cond))

    def reachable(self) -> Set[int]:
        seen, stack = {self.entry}, [self.entry]
        while stack:
            for b, _ in self.succ[stack.pop()]:
                if b not in seen:
                    seen.add(b)
                    stack.append(b)
        return seen


def is_noreturn_call(st: ast.AST, extra: Optional[Set[str]] = None) -> bool:
    if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
        name = _dotted(st.value.func)
        return name in NORETURN or name.split(".")[-1] == "abort" or bool(extra and name in extra)
    return False


def _dotted(n) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = _dotted(n.value)
        return f"{b}.{n.attr}" if b else n.attr
    return ""


Pending = List[Tuple[int, Cond]]


class _Builder:
    def __init__(self, noreturn: Optional[Set[str]] = None):
        self.g = CFG()
        self.g.add(None, "entry")
        self.g.add(None, "exit")
        self.loops: List[Tuple[int, List[int]]] = []      # (continue target, break sources)
        self.handlers: List[List[int]] = []                 # open try bodies collect their node ids
        self.noreturn = noreturn or set()

    def connect(self, pending: Pending, n: int):
        for a, c in pending:
            self.g.edge(a, n, c)

    def node(self, st, pending: Pending, kind="stmt") -> int:
        n = self.g.add(st, kind)
        self.connect(pending, n)
        for body in self.handlers:
            body.append(n)
        return n

    def seq(self, stmts, pending: Pending) -> Pending:
        for st in stmts:
            if not pending:
                break                                       # unreachable code after return/raise/break
            pending = self.stmt(st, pending)
        return pending

    def stmt(self, st, pending: Pending) -> Pending:
        g = self.g
        if isinstance(st, ast.If):
            t = self.node(st, pending, "if")
            out = self.seq(st.body, [(t, (st.test, True))])
            out += self.seq(st.orelse, [(t, (st.test, False))]) if st.orelse else [(t, (st.test, False))]
            return out
        if isinstance(st, ast.While):
            t = self.node(st, pending, "while")
            self.loops.append((t, []))
            body = self.seq(st.body, [(t, (st.test, True))])
            self.connect(body, t)
            _, breaks = self.loops.pop()
            out = self.seq(st.orelse, [(t, (st.test, False))]) if st.orelse else [(t, (st.test, False))]
            return out + [(b, None) for b in breaks]
        if isinstance(st, (ast.For, ast.AsyncFor)):
            h = self.node(st, pending, "for")
            self.loops.append((h, []))
            body = self.seq(st.body, [(h, None)])
            self.connect(body, h)
            _, breaks = self.loops.pop()
            out = self.seq(st.orelse, [(h, None)]) if st.orelse else [(h, None)]
            return out + [(b, None) for b in breaks]
        if isinstance(st, (ast.With, ast.AsyncWith)):
            h = self.node(st, pending, "with")
            return self.seq(st.body, [(h, None)])
        if isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
            collected: List[int] = []
            self.handlers.append(collected)
            body = self.seq(st.body, pending)
            self.handlers.pop()             # (node() already recorded these ids in any enclosing try, too)
            entry_points = [(a, c) for a, c in pending] + [(n, None) for n in collected]
            out = self.seq(st.orelse, body) if st.orelse else body
            for h in st.handlers:
                hn = self.node(h, entry_points, "handler")
                out += self.seq(h.body, [(hn, None)])
            if st.finalbody:
                # finally runs on every way out; v1 approximation: after the normal and handler paths
                out = self.seq(st.finalbody, out) if out else []
            return out
        if isinstance(st, ast.Match):
            s = self.node(st, pending, "match")
            out: Pending = []
            for case in st.cases:
                cn = self.node(case, [(s, None)], "case")
                out += self.seq(case.body, [(cn, None)])
            return out + [(s, None)]
        if isinstance(st, (ast.Return,)):
            n = self.node(st, pending)
            g.edge(n, g.exit)
            return []
        if isinstance(st, ast.Raise) or is_noreturn_call(st, self.noreturn):
            self.node(st, pending)
            return []
        if isinstance(st, ast.Break):
            n = self.node(st, pending)
            if self.loops:
                self.loops[-1][1].append(n)
            return []
        if isinstance(st, ast.Continue):
            n = self.node(st, pending)
            if self.loops:
                g.edge(n, self.loops[-1][0])
            return []
        return [(self.node(st, pending), None)]


def build(fn: ast.AST, noreturn: Optional[Set[str]] = None) -> CFG:
    """The CFG of a function (or a module's top-level statements)."""
    b = _Builder(noreturn)
    out = b.seq(list(getattr(fn, "body", [])), [(b.g.entry, None)])
    b.connect(out, b.g.exit)
    return b.g
