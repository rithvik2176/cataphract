"""Assessments (SI-S3): one per finding, from the evidence (C4), reachability (C3), exploitability (C5) and confidence
(C6) components. Pure: the same tree and findings give byte-identical output, and nothing here touches a database.

    assess_findings(findings, texts, index=None, commit=None) -> [{"fingerprint", "assessment", "evidence"}]

The tree must be the one the findings came from (the server runs this on the worker, while the snapshot or worktree
is still there). Priority stays empty until the prioritizer v2 (SI-S4).
"""
from __future__ import annotations

import hashlib
import json
from typing import Dict, List, Optional

from . import ENGINE_VERSION, confidence, evidence as evidence_mod, exploit
from .intel_schema import MODEL_VERSION, Assessment, Assumption, Priority, Reachability

SUMMARY_KEYS = ("exploitability", "reachability", "confidence", "priority", "explanation")


def _tree_digest(texts: Dict[str, str]) -> str:
    h = hashlib.sha256()
    for k in sorted(texts):
        h.update(k.encode())
        h.update(hashlib.sha256(texts[k].encode("utf-8", "replace")).digest())
    return h.hexdigest()


def _finding_digest(f: Dict) -> Dict:
    return {k: f.get(k) for k in ("fingerprint", "file", "line", "end_line", "code", "rule", "vclass", "engine", "engines",
                                  "test_code", "status", "trace", "entrypoint", "runtime_proof")}


def inputs_hash(f: Dict, tree: str, reach_version: str) -> str:
    parts = [tree, _finding_digest(f), exploit.TABLE_ID, confidence.VERSION, reach_version, ENGINE_VERSION, MODEL_VERSION]
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


PARTIAL = ("the analysis covered only part of the repository (changed files), so finding no caller proves nothing; "
           "a full analysis can settle it")


class Assessor:
    """`complete`: the tree is the whole repository. On a partial tree (an upload of changed files) the completeness
    proof behind `unreachable` does not hold, so that verdict becomes `unknown` instead (asymmetric demotion)."""

    def __init__(self, texts: Dict[str, str], index=None, commit: Optional[str] = None, complete: bool = True):
        from .ir.program import Program, program_of
        from .reach import REACH_VERSION, Reach
        self.texts, self.commit, self.complete = texts, commit, complete
        self.reach_version = REACH_VERSION
        # The files themselves, not only the commit: two uploads of one commit can hold different subsets of it.
        self.tree = f"{commit or ''}:{_tree_digest(texts)}:{'full' if complete else 'partial'}"
        self.rc = None
        if any(p.endswith(".py") for p in texts):
            self.rc = Reach(program_of(index) if index is not None else Program(texts), commit)

    def _js_reach(self, f: Dict):
        """SI-S6: a JS/TS finding the tracer found inside a route handler is reachable through that route, publicly or
        behind the auth middleware it names; test code is test_only. Anything else is unknown (no JS call graph yet)."""
        from .intel_schema import Evidence
        from .jsindex import is_test
        from .reach import REACH_VERSION, ReachResult
        file, ref = f.get("file") or "", f.get("fingerprint")

        def ev(kind, claim, at, line, derived=()):
            loc, excerpt, verified = evidence_mod.code_locator(at, line, line, texts=self.texts, commit=self.commit)
            return Evidence(kind, claim, loc, "deterministic", "reach-js", REACH_VERSION, ref, excerpt, list(derived), verified)
        if is_test(file):
            e = ev("entrypoint", f"{file} is test code (its path follows the test layout); only the test runner runs it", file, 1)
            return ReachResult(Reachability("test_only", [e.id]), [e], None, ["test path"])
        route = f.get("route") or {}
        entry = route.get("entry")
        if not entry:
            return ReachResult(Reachability("unknown"), [], None, ["no JavaScript route handler is known to run this line"])
        methods = "/".join(route.get("methods") or []) or "ALL"
        e = ev("entrypoint", f"{methods} {route.get('path')} is registered at {entry['file']}:{entry['line']} and runs "
                             f"{route.get('handler')} ({entry['access']})", entry["file"], entry["line"])
        gs = [ev("guard", f"{g['evidence']} runs before the handler ({g['kind']})", entry["file"], entry["line"], [e.id])
              for g in entry.get("guards") or []]
        verdict = "reachable_authenticated" if entry["access"] == "authenticated" else "reachable_public"
        guards = [{"kind": g["kind"], "name": g["evidence"], "evidence": x.id} for g, x in zip(entry.get("guards") or [], gs)]
        return ReachResult(Reachability(verdict, [e.id] + [x.id for x in gs], guards), [e] + gs, route.get("handler"), [])

    def reach(self, f: Dict):
        from .jsindex import JS_EXT
        from .reach import ReachResult
        if evidence_mod.shape_of(f) == "code" and any((f.get("file") or "").lower().endswith(x) for x in JS_EXT):
            return self._js_reach(f)
        if self.rc is None or evidence_mod.shape_of(f) != "code":
            return ReachResult(Reachability("unknown"), [], None, ["no program model for this finding's source"])
        rr = self.rc.for_finding(f)
        if rr.verdict == "unreachable" and not self.complete:
            return ReachResult(Reachability("unknown"), [], rr.function, [PARTIAL])
        return rr

    def one(self, f: Dict) -> Dict:
        ref = f.get("fingerprint")
        b = evidence_mod.for_finding(f, self.texts, self.commit)
        rr = self.reach(f)
        for e in rr.evidence:
            b.add(e)
        for why in rr.reasons:
            if rr.verdict == "unknown":
                b.assume(Assumption(f"Reachability unknown: {why}", "neutral", "reachability"))
        ex, fx, missing, row = exploit.assess(f, rr.reachability)
        b.lack(*missing)
        conf = confidence.score(f, fx, b.missing, b.evidence)
        a = Assessment(finding_ref=ref or "", reachability=rr.reachability, exploitability=ex, confidence=conf,
                       priority=Priority(0.0, None, ["The prioritizer v2 arrives in SI-S4; the finding keeps its severity order"]),
                       evidence=[e.id for e in b.evidence], assumptions=b.assumptions, missing=b.missing,
                       explanation=explain(fx, ex.verdict, ex.rule, row, rr, b.evidence),
                       inputs_hash=inputs_hash(f, self.tree, self.reach_version))
        doc = a.to_dict()
        doc["exploitability"]["why"] = row["why"]
        doc["exploitability"]["kind"] = fx["kind"]
        doc["exploitability"]["attacker_control_reason"] = fx["attacker_control_reason"]
        doc["reachability"]["reasons"] = rr.reasons
        doc["reachability"]["function"] = rr.function
        return {"fingerprint": ref, "assessment": doc, "evidence": [e.to_dict() for e in b.evidence]}


def explain(fx: Dict, verdict: str, rule: str, row: Dict, rr, evs) -> Dict:
    """A template explanation: every sentence cites the evidence it rests on (section 3.1, rule 3)."""
    sentences, cites = [], []
    witness = list(rr.reachability.witness)
    reach_txt = {"reachable_public": "a public entry point runs this code", "reachable_authenticated": "an authenticated entry point runs this code",
                 "reachable_internal": "only internal entry points (jobs, commands) run this code",
                 "test_only": "only tests run this code", "unreachable": "nothing runs this code"}.get(rr.verdict)
    if reach_txt and witness:
        sentences.append({"text": f"Reachability: {reach_txt}.", "cites": witness})
    src = [e.id for e in evs if e.kind in ("source", "pattern_match", "credential", "config")][:1]
    sink = [e.id for e in evs if e.kind == "sink"][-1:]
    if src or sink:
        sentences.append({"text": f"Attacker control: {fx['attacker_control']} ({fx['attacker_control_reason'].rstrip('.')}).",
                          "cites": src + sink})
    if verdict != "unknown" and (witness or src or sink):
        sentences.append({"text": f"Exploitability {verdict} by {rule}: {row['why'].rstrip('.')}.", "cites": (witness or src + sink)[:3]})
    for s in sentences:
        cites += [c for c in s["cites"] if c not in cites]
    return {"text": " ".join(s["text"] for s in sentences), "sentences": sentences, "citations": cites, "produced_by": "template"}


def assess_findings(findings: List[Dict], texts: Dict[str, str], index=None, commit: Optional[str] = None,
                    complete: bool = True) -> List[Dict]:
    """Assess every finding that has a fingerprint. A finding that fails to assess is skipped with its error, never
    the batch. `complete`: see Assessor."""
    asr = Assessor(texts, index, commit, complete)
    out = []
    for f in findings:
        if not f.get("fingerprint"):
            continue
        try:
            out.append(asr.one(f))
        except Exception as e:  # one bad finding never loses the others
            out.append({"fingerprint": f.get("fingerprint"), "error": f"{type(e).__name__}: {e}"[:300]})
    return out


def summary(doc: Dict) -> Dict:
    """The short form the finding detail shows."""
    return {k: doc.get(k) for k in SUMMARY_KEYS} | {"inputs_hash": doc.get("inputs_hash"), "model_version": doc.get("model_version")}


__all__ = ["Assessor", "assess_findings", "inputs_hash", "explain", "summary"]
