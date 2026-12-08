"""C3 Reachability v1 (Python): can an attacker's request get to this line, and as whom?

For a location (file, line) the verdict is one of intel_schema.REACHABILITY, computed over the C1 program model:

  reachable_public         an HTTP entry point with no enforced authentication guard leads here
  reachable_authenticated  only entry points behind an enforced guard lead here (the guards are listed)
  reachable_internal       only non-HTTP entries lead here (module import, CLI command, task, signal receiver)
  test_only                the code is test code, or only tests reach it and nothing else names it
  unreachable              no entry leads here and nothing in the tree calls, references or names the function
  unknown                  anything else, with the reason (unresolved calls that could reach it, no entry points, ...)

Demotion is asymmetric. `unreachable` and `test_only` need a proof that the graph is complete for that function: its
name appears nowhere else in the tree (no call, reference, string, `__all__` entry or config file), it is not a method
or decorated, and the tree has HTTP entry points at all. Short of that the verdict is `unknown`, never a demotion.

Every verdict other than `unknown` comes with witness evidence: the entry point (its trigger and the guards that apply),
then one call edge per hop, each with a code locator that verify_code() can re-check.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..evidence import code_locator
from ..intel_schema import Evidence, Reachability
from ..ir import CallSite, EntryPoint, Function, Program, is_test_path

REACH_VERSION = "reach-1"
LEVELS = ("public", "authenticated", "internal", "test")
VERDICT = {"public": "reachable_public", "authenticated": "reachable_authenticated", "internal": "reachable_internal",
           "test": "test_only"}
EDGE_VERB = {"call": "calls", "reference": "passes or stores a reference to", "dependency": "declares as a dependency",
             "decorator": "is decorated with", "registration": "registers"}


@dataclass
class ReachResult:
    reachability: Reachability
    evidence: List[Evidence] = field(default_factory=list)
    function: Optional[str] = None
    reasons: List[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return self.reachability.verdict

    def to_dict(self) -> Dict:
        return {"verdict": self.verdict, "function": self.function, "reasons": self.reasons,
                "reachability": self.reachability.to_dict(), "evidence": [e.to_dict() for e in self.evidence]}


@dataclass
class _Visit:
    level: str
    parent: Optional[str]
    site: Optional[CallSite]
    entry: Optional[EntryPoint]       # set on the entry itself, and on code an entry runs before its guard


class Reach:
    def __init__(self, program: Program, commit: Optional[str] = None):
        self.pm = program
        self.commit = commit
        self.best: Dict[str, _Visit] = {}
        self._proofs: Dict[Tuple[str, bool], List[str]] = {}
        self._compute()

    # ------------------------------------------------------------------ graph search
    def _compute(self):
        """Breadth-first from the entry points, one access level at a time (public first), so each function keeps the
        most exposed way in and the shortest witness for it. Ties break on the sorted entry and edge order."""
        out = {k: sorted(v, key=lambda c: (c.line, c.callee or "", c.kind)) for k, v in self.pm.out.items()}
        for level in LEVELS:
            queue: deque = deque()
            for e in self.pm.entries:
                if e.access == level and e.function not in self.best:
                    self.best[e.function] = _Visit(level, None, None, e)
                    queue.append(e.function)
                if level == "public" and e.kind == "http":
                    # Code an HTTP entry runs before its guard decides runs for anyone: FastAPI dependencies and
                    # decorators (they *are* the authentication), and calls ahead of an inline check.
                    gf = e.guarded_from
                    for c in out.get(e.function, []):
                        # (a guard helper called on the guard's own line runs before it has decided, too)
                        if c.callee and c.callee not in self.best and (c.kind in ("dependency", "decorator") or (gf and c.line <= gf)):
                            self.best[c.callee] = _Visit("public", e.function, c, e)
                            queue.append(c.callee)
            while queue:
                k = queue.popleft()
                for c in out.get(k, []):
                    if c.callee and c.callee not in self.best:
                        self.best[c.callee] = _Visit(level, k, c, None)
                        queue.append(c.callee)

    # ------------------------------------------------------------------ evidence
    def _ev(self, kind: str, claim: str, file: str, start: int, end: Optional[int] = None, derived: Optional[List[str]] = None,
            finding_ref: Optional[str] = None) -> Evidence:
        loc, excerpt, verified = code_locator(file, start, end or start, texts=self.pm.texts, commit=self.commit)
        return Evidence(kind, claim, loc, "deterministic", "reach", REACH_VERSION, finding_ref, excerpt,
                        list(derived or []), verified)

    def _entry_evidence(self, e: EntryPoint, finding_ref, before_guard: bool = False) -> List[Evidence]:
        fn = self.pm.functions[e.function]
        declared = [g for g in e.guards if not g.enforced]
        if e.kind == "http":
            if before_guard or e.access == "public":
                claim = f"{e.trigger} runs {fn.label}" + (" before its authentication check" if before_guard
                                                         else ": no enforced authentication guard")
                if declared:
                    claim += "; declared but not enforced: " + ", ".join(f"{g.name} ({g.kind})" for g in declared[:3])
            else:
                claim = f"{e.trigger} runs {fn.label} behind " + ", ".join(f"{g.name} ({g.kind})" for g in e.enforced[:3])
        elif e.kind == "internal":
            claim = f"{fn.label} runs on {e.trigger}"
        else:
            claim = f"{fn.label} is test code, run by the test runner"
        out = [self._ev("entrypoint", claim, fn.file, fn.start if not fn.is_module else 1, fn.line if not fn.is_module else 1,
                        finding_ref=finding_ref)]
        if e.kind == "http" and not before_guard:
            for g in e.enforced:
                out.append(self._ev("guard", g.detail, g.file, g.line, derived=[out[0].id], finding_ref=finding_ref))
        return out

    def _witness(self, key: str, finding_ref) -> Tuple[List[Evidence], List[Dict], EntryPoint]:
        hops: List[CallSite] = []
        k = key
        v = self.best[k]
        while v.parent is not None:
            hops.append(v.site)
            if v.entry is not None:          # code an entry runs ahead of its guard
                break
            k = v.parent
            v = self.best[k]
        entry = v.entry
        before_guard = v.parent is not None
        evs = self._entry_evidence(entry, finding_ref, before_guard)
        guards = [{"kind": g.kind, "name": g.name, "evidence": e.id}
                  for g, e in zip(entry.enforced, evs[1:])] if entry.kind == "http" and not before_guard else []
        prev = evs[0].id
        for site in reversed(hops):
            caller, callee = self.pm.functions[site.caller], self.pm.functions[site.callee]
            ev = self._ev("call_edge", f"{caller.label} {EDGE_VERB.get(site.kind, 'calls')} {callee.label} at {site.file}:{site.line}",
                          site.file, site.line, derived=[prev], finding_ref=finding_ref)
            evs.append(ev)
            prev = ev.id
        return evs, guards, entry

    # ------------------------------------------------------------------ completeness proof
    def no_path_reasons(self, fn: Function, include_tests: bool = True) -> List[str]:
        """Why the graph cannot prove that nothing reaches `fn` (empty: it can)."""
        ck = (fn.key, include_tests)
        if ck in self._proofs:
            return self._proofs[ck]
        r = []
        if not any(e.kind == "http" for e in self.pm.entries):
            r.append("the tree has no HTTP entry point, so it may be a library whose callers live elsewhere")
        if fn.cls:
            r.append("a method can be called through an instance the call graph cannot type")
        if fn.decorators:
            r.append("a decorator may register the function with a framework")
        if fn.name.startswith("__") and fn.name.endswith("__"):
            r.append("a special method is called by the runtime")
        if fn.name in self.pm.exports.get(fn.file, ()):
            r.append(f"exported in {fn.file} __all__")
        if self.pm.index.errors:
            r.append(f"{len(self.pm.index.errors)} file(s) failed to parse, so the graph is incomplete")
        mentions = self.pm.mentions(fn.name, exclude=fn, include_tests=include_tests)
        r += [f"'{fn.name}' is named at {p}:{n}" for p, n in mentions[:3]]
        if len(mentions) > 3:
            r.append(f"... and {len(mentions) - 3} more mentions")
        self._proofs[ck] = r
        return r

    # ------------------------------------------------------------------ queries
    def at(self, file: str, line: int, finding_ref: Optional[str] = None) -> ReachResult:
        if is_test_path(file):
            ev = self._ev("entrypoint", f"{file} is test code (its path follows the test layout); only the test runner runs it",
                          file, max(1, int(line or 1)), finding_ref=finding_ref)
            return ReachResult(Reachability("test_only", [ev.id]), [ev], None, ["test path"])
        fn = self.pm.function_at(file, int(line or 0))
        if fn is None:
            return ReachResult(Reachability("unknown"), [], None, ["not Python code the program model covers"])
        if fn.is_module:
            return self._module_level(fn, finding_ref)
        v = self.best.get(fn.key)
        if v is not None:
            evs, guards, entry = self._witness(fn.key, finding_ref)
            level = v.level
            if level == "authenticated" and entry.function == fn.key and entry.guarded_from and fn.line < int(line) < entry.guarded_from:
                # a statement of the handler body that runs above its inline check (the decorators and the signature
                # describe the whole route, so they keep the route's level)
                evs = self._entry_evidence(entry, finding_ref, before_guard=True)
                return ReachResult(Reachability("reachable_public", [e.id for e in evs]), evs, fn.key,
                                   [f"line {line} runs before the check at line {entry.guarded_from}"])
            if level == "test":
                why = self.no_path_reasons(fn, include_tests=False)
                if why:
                    return ReachResult(Reachability("unknown", unresolved=[{"call": "", "reason": w} for w in why]), [], fn.key,
                                       ["only tests reach it in the graph, but the graph is not provably complete"] + why)
            return ReachResult(Reachability(VERDICT[level], [e.id for e in evs], guards), evs, fn.key)
        why = self.no_path_reasons(fn)
        if why:
            unresolved = [{"call": c.text, "reason": c.reason, "file": c.file, "line": c.line}
                          for c in self.pm.calls if c.status == "unresolved" and fn.key in c.candidates][:5]
            return ReachResult(Reachability("unknown", unresolved=unresolved + [{"call": "", "reason": w} for w in why]),
                               [], fn.key, why)
        n_entries = sum(1 for e in self.pm.entries if e.kind != "test")
        n_files = len(self.pm.all_texts)
        ev = self._ev("absence", f"Nothing calls or names {fn.label}: the name appears nowhere else in the {n_files} "
                                 f"file{'s' if n_files != 1 else ''} of the tree, and no path leads here from its {n_entries} "
                                 f"entry point{'s' if n_entries != 1 else ''}",
                      fn.file, fn.start, fn.line, finding_ref=finding_ref)
        return ReachResult(Reachability("unreachable", [ev.id]), [ev], fn.key)

    def _module_level(self, mod: Function, finding_ref) -> ReachResult:
        """Module-level code runs when the module is imported. In a module that serves HTTP routes the value is part of
        the running application, exposed as much as its most exposed route; elsewhere how exposed it is depends on how
        the value is used, which v1 does not follow."""
        served = [e for e in self.pm.entries if e.kind == "http" and e.file == mod.file and e.access in ("public", "authenticated")]
        app = next((a for a in self.pm.index.app_objects if a["file"] == mod.file and a["kind"] in ("FastAPI", "Flask", "Starlette")), None)
        if not served and app:
            # The module builds the application object itself: its module-level configuration (middleware, CORS,
            # secret keys, debug flags) applies to every request the application serves.
            ev = self._ev("entrypoint", f"{mod.file} creates the application ({app['var']} = {app['kind']}()); its module-level "
                                        f"configuration applies to every request", mod.file, app["line"], finding_ref=finding_ref)
            return ReachResult(Reachability("reachable_public", [ev.id]), [ev], mod.key)
        if not served:
            return ReachResult(Reachability("unknown"), [], mod.key,
                               ["module-level code outside a module that serves HTTP routes; exposure depends on its users"])
        e = served[0]
        fn = self.pm.functions[e.function]
        ev = self._ev("entrypoint", f"Module-level code of {mod.file} runs when the application serving {e.trigger} "
                                    f"({fn.label}, {e.access}) imports it", fn.file, fn.start, fn.line, finding_ref=finding_ref)
        return ReachResult(Reachability(VERDICT[e.access], [ev.id]), [ev], mod.key)

    def for_finding(self, f: Dict) -> ReachResult:
        return self.at(f.get("file") or "", int(f.get("line") or 0), f.get("fingerprint"))

    def summary(self) -> Dict:
        counts: Dict[str, int] = {}
        for fn in self.pm.functions.values():
            if fn.is_module:
                continue
            v = self.best.get(fn.key)
            k = v.level if v else "none"
            counts[k] = counts.get(k, 0) + 1
        return {"functions_by_level": dict(sorted(counts.items())), **self.pm.stats()}


__all__ = ["REACH_VERSION", "Reach", "ReachResult"]
