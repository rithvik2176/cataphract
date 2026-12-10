"""Security-intelligence benchmark harness (M2_SECURITY_INTELLIGENCE_DESIGN.md, section 8).

Runs the server's code engines (the same CodeIntel + code_findings.build path a code analysis uses; Semgrep off so
results do not depend on an optional binary) over a labelled corpus and scores the result:

  corpus/twins/<case>/{vulnerable,fixed}/   purpose-built pairs; expectations are `# SI-EXPECT` markers in the code
  corpus/labs.yml                           labels for the runtime labs in testlab/ (located by substring, not line)

Scoring
  * a finding matches a label when it is in the label's file, its line is within [label line - 2, label line + span],
    and its weakness family is one of the label's vclass alternatives;
  * expected labels matched by at least one finding are hits; the rest are misses;
  * findings matching an `ambiguous` label are not counted; every other finding that matches no expected label is a
    false positive (including findings on `absent` trap labels, which are reported by name);
  * fixed twins carry no labels, so every finding there is a false positive.

Determinism: the corpus is analysed twice and the normalised results hashed; the hashes must be equal.

The gate (compare) is deliberately strict, like a golden file: a lost hit, a new false positive, a changed corpus or
a stale baseline (an improvement not yet recorded) all fail, so baseline.json always describes the engines in the
tree. Update it with `python benchmarks/run.py --write-baseline`.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
CORPUS = HERE / "corpus"
BASELINE = HERE / "baseline.json"
MARKER = re.compile(r"(?:#|//)\s*SI-EXPECT\s+(?P<vclass>[\w|]+)(?P<attrs>(?:\s+\w+=[\w|]+)*)")
FAMILY = {"deser": "deserialization", "code": "code", "secret": "secrets"}
LABELLED = (".py", ".js", ".ts", ".tsx", ".jsx", ".mjs")
JS = (".js", ".ts", ".tsx", ".jsx", ".mjs")
DEFAULT_SPAN = 2
SLACK_ABOVE = 2


@dataclass
class Label:
    id: str
    root: str
    file: str
    line: int
    vclass: Tuple[str, ...]
    expect: str = "true"            # true | ambiguous | absent
    span: int = DEFAULT_SPAN
    reach: Optional[str] = None
    exploit: Optional[str] = None
    note: str = ""

    def covers(self, f: Dict) -> bool:
        return (f.get("file") == self.file and self.line - SLACK_ABOVE <= int(f.get("line") or 0) <= self.line + self.span
                and family(f) in self.vclass)


@dataclass
class Root:
    name: str                       # twins/<case>/<variant> or labs
    path: Path
    labels: List[Label] = field(default_factory=list)
    fixed_twin: bool = False


def family(f: Dict) -> str:
    v = (f.get("vclass") or "").lower()
    if not v and "secrets" in (f.get("engines") or [f.get("engine")]):
        v = "secrets"
    return FAMILY.get(v, v)


# ---------------------------------------------------------------------------------------------------------- corpus
def _attrs(s: str) -> Dict[str, str]:
    return dict(kv.split("=", 1) for kv in s.split())


def load_corpus(corpus: Path = CORPUS, include_labs: bool = True) -> List[Root]:
    roots: List[Root] = []
    twins = corpus / "twins"
    for case in sorted(p for p in twins.iterdir() if p.is_dir()) if twins.is_dir() else []:
        for variant in ("vulnerable", "fixed"):
            vdir = case / variant
            if not vdir.is_dir():
                continue
            r = Root(f"twins/{case.name}/{variant}", vdir, fixed_twin=variant == "fixed")
            for p in sorted(x for x in vdir.rglob("*") if x.suffix in LABELLED):
                rel = p.relative_to(vdir).as_posix()
                lines = p.read_text(encoding="utf-8").splitlines()
                for i, line in enumerate(lines, 1):
                    m = MARKER.search(line)
                    if not m:
                        continue
                    if r.fixed_twin:
                        raise ValueError(f"{r.name}/{rel}:{i}: fixed twins carry no expectations")
                    if line.lstrip().startswith(("#", "//")):  # a marker on its own line labels the next code line
                        i = next((j for j in range(i + 1, len(lines) + 1) if lines[j - 1].strip() and
                                  not lines[j - 1].lstrip().startswith(("#", "//"))), i)
                    a = _attrs(m.group("attrs"))
                    r.labels.append(Label(f"{r.name}/{rel}:{i}", r.name, rel, i, tuple(m.group("vclass").split("|")),
                                          span=int(a.get("span", DEFAULT_SPAN)), reach=a.get("reach"), exploit=a.get("exploit")))
            roots.append(r)
    if include_labs and (corpus / "labs.yml").is_file():
        import yaml
        spec = yaml.safe_load((corpus / "labs.yml").read_text(encoding="utf-8"))
        root = Root("labs", (REPO / spec["root"]).resolve())
        texts: Dict[str, List[str]] = {}
        seen = Counter()
        for d in spec["labels"]:
            lines = texts.setdefault(d["file"], (root.path / d["file"]).read_text(encoding="utf-8").splitlines())
            line = next((i for i, t in enumerate(lines, 1) if d["match"] in t), None)
            if line is None:
                raise ValueError(f"labs.yml: {d['file']} has no line containing {d['match']!r}")
            vclass = tuple(str(d["vclass"]).split("|"))
            key = f"labs/{d['file']}:{line}:{vclass[0]}"
            seen[key] += 1
            expect = str(d.get("expect", True)).lower()
            root.labels.append(Label(key + (f"#{seen[key]}" if seen[key] > 1 else ""), "labs", d["file"], line, vclass,
                                     "true" if expect == "true" else expect, int(d.get("span", DEFAULT_SPAN)),
                                     d.get("reach"), d.get("exploit"), d.get("note", "")))
        roots.append(root)
    return roots


# ---------------------------------------------------------------------------------------------------------- engines
def _server_engines():
    backend = REPO / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    import app  # noqa: F401  (puts the engine package on the path)
    from app.codeintel.engine import CodeIntel
    from cataphract_engine import code_findings
    return CodeIntel, code_findings


def analyze(root: Path) -> List[Dict]:
    CodeIntel, code_findings = _server_engines()
    ci = CodeIntel(root, with_semgrep=False)
    return code_findings.build(ci, root)["findings"]


def reach_verdicts(root: Root) -> Tuple[Dict[str, Dict], Dict]:
    """Reachability (C1 program model + C3) at every labelled location, independent of whether a finding fired there:
    {label id: {verdict, witness}} and the program model's call-resolution statistics for the tree."""
    _server_engines()
    from cataphract_engine.ir import Program
    from cataphract_engine.reach import Reach
    rc = Reach(Program(_texts(root)))
    out = {}
    for l in root.labels:
        if l.expect != "true":
            continue
        res = rc.at(l.file, l.line)
        out[l.id] = {"verdict": res.verdict, "witness": len(res.reachability.witness)}
    return out, rc.pm.stats()


def _texts(root: Root) -> Dict[str, str]:
    return {p.relative_to(root.path).as_posix(): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted(root.path.rglob("*")) if p.is_file() and "__pycache__" not in p.parts and p.stat().st_size < 2_000_000}


EXPLOIT_ORDER = {"theoretical": 0, "possible": 1, "unknown": 1.5, "likely": 2, "proven": 3}


GAIN = {"theoretical": 0, "possible": 1, "unknown": 1, "likely": 2, "proven": 3}


def assess_root(root: Root, findings: List[Dict]) -> Tuple[Dict[str, str], List[Tuple[int, bool]], Dict[str, int], List[Tuple]]:
    """Assessments (C5/C6) for the findings of one tree: ({label id: exploitability of its best covering finding},
    [(detection confidence, counted as a true positive)] over every counted finding, evidence counts,
    [(v2 priority, v1 priority, relevance, fingerprint)] for the ranking metric)."""
    _server_engines()
    from app.intel.priority import prioritize
    from cataphract_engine.assessment import assess_findings
    docs = {a["fingerprint"]: a for a in assess_findings(findings, _texts(root))}
    expected = [l for l in root.labels if l.expect == "true"]
    verdicts: Dict[str, str] = {}
    samples: List[Tuple[int, bool]] = []
    ev = {"assessments": 0, "with_verified_evidence": 0, "errors": 0}
    ranked: List[Tuple] = []
    for f in findings:
        a = docs.get(f.get("fingerprint"))
        if not a or "error" in a:
            ev["errors"] += 1
            continue
        ev["assessments"] += 1
        ev["with_verified_evidence"] += any(e["verified"] for e in a["evidence"])
        doc = a["assessment"]
        tp = any(l.covers(f) for l in expected)
        if tp or not any(l.covers(f) for l in root.labels if l.expect == "ambiguous"):
            samples.append((doc["confidence"]["detection"], tp))
            # relevance: the label's expected exploitability (a weakness with no exploit label counts as possible)
            rel = max((GAIN[l.exploit] if l.exploit else 1 for l in expected if l.covers(f)), default=0)
            ranked.append((prioritize(f, {}, {}, None, doc)["score"], prioritize(f, {}, {})["score"], rel, f["fingerprint"]))
        for l in expected:
            if l.exploit and l.covers(f):
                v = doc["exploitability"]["verdict"]
                if l.id not in verdicts or EXPLOIT_ORDER[v] > EXPLOIT_ORDER[verdicts[l.id]]:
                    verdicts[l.id] = v
    return verdicts, samples, ev, ranked


def _ndcg(items: List[Tuple], key: int) -> float:
    import math
    order = sorted(items, key=lambda t: (-t[key], t[3]))
    dcg = sum((2 ** t[2] - 1) / math.log2(i + 2) for i, t in enumerate(order))
    ideal = sum((2 ** g - 1) / math.log2(i + 2) for i, g in enumerate(sorted((t[2] for t in items), reverse=True)))
    return dcg / ideal if ideal else 1.0


def score_ranking(per_root: List[List[Tuple]]) -> Dict:
    """Section 7 C9 without expert ranks (a documented deviation): NDCG of the v2 priority order against the corpus
    labels' expected exploitability (false positives have relevance 0), beside v1 on the same findings: once over the
    whole corpus as one backlog (the gated number), and as a mean over trees with findings of different relevance."""
    pool = [t for r in per_root for t in r]
    rs = [r for r in per_root if len(r) >= 2 and len({t[2] for t in r}) > 1]
    if len({t[2] for t in pool}) < 2:
        return {"findings": len(pool), "ndcg_v2": None, "ndcg_v1": None}
    v2, v1 = round(_ndcg(pool, 0), 4), round(_ndcg(pool, 1), 4)
    out = {"findings": len(pool), "ndcg_v2": v2, "ndcg_v1": v1, "uplift": round(v2 - v1, 4), "trees": len(rs)}
    if rs:
        out["per_tree_v2"] = round(sum(_ndcg(r, 0) for r in rs) / len(rs), 4)
        out["per_tree_v1"] = round(sum(_ndcg(r, 1) for r in rs) / len(rs), 4)
    return out


def score_assessment(roots: List[Root], verdicts: Dict[str, str], samples: List[Tuple[int, bool]], ev: Dict[str, int]) -> Dict:
    """Section 7 C5 (d) and C6 (a) on the corpus: exploitability agreement with the labels, over labels some finding
    covers; detection-confidence calibration by decile (observed true-positive rate against the decile midpoint)."""
    labels = {l.id: l for r in roots for l in r.labels}
    exact = within = 0
    mismatches = []
    for lid in sorted(verdicts):
        got, exp = verdicts[lid], labels[lid].exploit
        exact += got == exp
        within += abs(EXPLOIT_ORDER[got] - EXPLOIT_ORDER[exp]) <= 1
        if got != exp:
            mismatches.append({"label": lid, "expected": exp, "got": got})
    bins = []
    for d in range(10):
        lo, hi = d * 10, d * 10 + 10
        xs = [tp for s, tp in samples if lo <= s < hi or (d == 9 and s == 100)]
        if xs:
            rate = sum(xs) / len(xs)
            bins.append({"decile": f"{lo}-{hi}", "n": len(xs), "tp_rate": round(rate, 4), "gap": round(rate - (lo + 5) / 100, 4)})
    n = sum(b["n"] for b in bins)
    ece = round(sum(b["n"] * abs(b["gap"]) for b in bins) / n, 4) if n else None
    return {"exploit_labelled": len(verdicts), "exploit_exact": _ratio(exact, len(verdicts)),
            "exploit_within_one": _ratio(within, len(verdicts)), "exploit_mismatches": mismatches,
            "exploit_verdicts": {k: verdicts[k] for k in sorted(verdicts)},
            "exploit_counts": dict(sorted(Counter(verdicts.values()).items())),
            "calibration": bins, "ece": ece,
            "calibrated_bins": sum(1 for b in bins if b["n"] >= 5 and abs(b["gap"]) <= 0.10),
            "bins_with_5": sum(1 for b in bins if b["n"] >= 5),
            "evidence": {**ev, "coverage": _ratio(ev["with_verified_evidence"], ev["assessments"])}}


def expected_reach(label_reach: Optional[str]) -> Optional[str]:
    if not label_reach:
        return None
    return label_reach if label_reach in ("unknown", "unreachable", "test_only") else f"reachable_{label_reach}"


DEMOTING = ("unreachable", "test_only")


def score_reach(roots: List[Root], verdicts: Dict[str, Dict], stats: List[Dict]) -> Dict:
    """Section 7 C3 acceptance on the corpus:
      demotion_error    true weaknesses whose label is not itself a demotion but were judged unreachable / test_only
                        (the hard gate: must be 0)
      reachable_recall  labels expected reachable_* that got some reachable_* verdict (target >= 95 %)
      access_accuracy   of those, the public / authenticated / internal level is the expected one (target >= 90 %)
      agreement         verdict equals the label, over every reach-labelled location
      witness_coverage  non-unknown verdicts that carry a witness (must be 100 %)"""
    labels = {l.id: l for r in roots for l in r.labels if l.expect == "true"}
    demoted, reach_exp, reach_got, level_ok, agree, labelled, with_witness, non_unknown = [], 0, 0, 0, 0, 0, 0, 0
    mismatches = []
    for lid in sorted(verdicts):
        v = verdicts[lid]
        exp = expected_reach(labels[lid].reach)
        if v["verdict"] != "unknown":
            non_unknown += 1
            with_witness += v["witness"] > 0
        if v["verdict"] in DEMOTING and exp not in DEMOTING:
            demoted.append(lid)
        if exp is None:
            continue
        labelled += 1
        agree += v["verdict"] == exp
        if v["verdict"] != exp:
            mismatches.append({"label": lid, "expected": exp, "got": v["verdict"]})
        if exp.startswith("reachable_"):
            reach_exp += 1
            if v["verdict"].startswith("reachable_"):
                reach_got += 1
                level_ok += v["verdict"] == exp
    calls = sum(s["call_sites"] for s in stats)
    resolved = sum(s["resolved"] for s in stats)
    reasons: Counter = Counter()
    for s in stats:
        reasons.update(s["unresolved_reasons"])
    return {
        "demotion_error": len(demoted), "demoted_labels": demoted,
        "reachable_recall": _ratio(reach_got, reach_exp), "access_accuracy": _ratio(level_ok, reach_got),
        "agreement": _ratio(agree, labelled), "labelled": labelled, "mismatches": mismatches,
        "witness_coverage": _ratio(with_witness, non_unknown),
        "verdict_counts": dict(sorted(Counter(v["verdict"] for v in verdicts.values()).items())),
        "call_resolution": {"call_sites": calls, "resolved": resolved, "rate": _ratio(resolved, calls),
                            "unresolved_reasons": dict(sorted(reasons.items()))},
        "verdicts": {k: verdicts[k]["verdict"] for k in sorted(verdicts)},
    }


def _norm(root: str, f: Dict) -> Tuple:
    return (root, f.get("file"), int(f.get("line") or 0), f.get("rule"), f.get("fingerprint"), f.get("severity"),
            tuple(f.get("engines") or []), f.get("confidence"))


# ---------------------------------------------------------------------------------------------------------- scoring
def _ratio(a: int, b: int) -> Optional[float]:
    return round(a / b, 4) if b else None


def score(roots: List[Root], results: Dict[str, List[Dict]]) -> Dict:
    hits, misses = [], []
    fps: List[Dict] = []
    ignored = 0
    by_vclass: Dict[str, Counter] = defaultdict(Counter)
    by_engine: Dict[str, Counter] = defaultdict(Counter)
    traps_triggered: List[str] = []
    fixed = {"variants": 0, "with_fp": 0, "fp_findings": 0}
    for r in roots:
        findings = results[r.name]
        expected = [l for l in r.labels if l.expect == "true"]
        for l in expected:
            by_vclass[l.vclass[0]]["expected"] += 1
            if any(l.covers(f) for f in findings):
                hits.append(l.id)
                by_vclass[l.vclass[0]]["found"] += 1
            else:
                misses.append(l.id)
        r_fp = 0
        for f in findings:
            fam = family(f) or "unknown"
            engines = f.get("engines") or [f.get("engine")]
            if any(l.covers(f) for l in expected):
                by_vclass[fam]["tp_findings"] += 1
                for e in engines:
                    by_engine[e]["tp"] += 1
                continue
            if any(l.covers(f) for l in r.labels if l.expect == "ambiguous"):
                ignored += 1
                continue
            trap = next((l for l in r.labels if l.expect == "absent" and l.covers(f)), None)
            if trap:
                traps_triggered.append(trap.id)
            by_vclass[fam]["fp_findings"] += 1
            for e in engines:
                by_engine[e]["fp"] += 1
            r_fp += 1
            fps.append({"key": f"{r.name}:{f.get('file')}:{f.get('rule')}:{f.get('fingerprint')}", "root": r.name,
                        "file": f.get("file"), "line": f.get("line"), "rule": f.get("rule"), "family": fam, "engines": engines,
                        "trap": trap.id if trap else None})
        if r.fixed_twin:
            fixed["variants"] += 1
            fixed["fp_findings"] += r_fp
            fixed["with_fp"] += bool(r_fp)
    tp_f = sum(c["tp_findings"] for c in by_vclass.values())
    fp_f = len(fps)
    precision, recall = _ratio(tp_f, tp_f + fp_f), _ratio(len(hits), len(hits) + len(misses))
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else None
    labels = [l for r in roots for l in r.labels]
    return {
        "totals": {"expected": len(hits) + len(misses), "hits": len(hits), "misses": len(misses), "tp_findings": tp_f,
                   "fp_findings": fp_f, "ignored_findings": ignored, "precision": precision, "recall": recall, "f1": f1},
        "by_vclass": {k: {**v, "recall": _ratio(v["found"], v["expected"]),
                          "precision": _ratio(v["tp_findings"], v["tp_findings"] + v["fp_findings"])}
                      for k, v in sorted(by_vclass.items())},
        "by_engine": {k: {**v, "precision": _ratio(v["tp"], v["tp"] + v["fp"])} for k, v in sorted(by_engine.items())},
        "fixed_twins": {**fixed, "rate": _ratio(fixed["with_fp"], fixed["variants"])},
        "traps": {"absent_labels": sum(l.expect == "absent" for l in labels), "triggered": sorted(set(traps_triggered))},
        "label_verdicts": {"reach": dict(Counter(l.reach or "unlabelled" for l in labels if l.expect == "true")),
                           "exploit": dict(Counter(l.exploit or "unlabelled" for l in labels if l.expect == "true"))},
        # Set from the reachability scoring (run()); None only when it was not run.
        "demotion_error": None,
        "hit_labels": sorted(hits), "missed_labels": sorted(misses), "false_positives": sorted(fps, key=lambda x: x["key"]),
    }


def _loc(roots: List[Root]) -> int:
    n = 0
    for r in roots:
        for p in r.path.rglob("*.py"):
            if "__pycache__" not in p.parts:
                n += sum(1 for line in p.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
    return n


def run(include_labs: bool = True, runs: int = 2) -> Dict:
    roots = load_corpus(include_labs=include_labs)
    hashes, results, seconds, reach_seconds = [], {}, 0.0, 0.0
    verdicts: Dict[str, Dict] = {}
    stats: List[Dict] = []
    for _ in range(max(1, runs)):
        t0 = time.perf_counter()
        results = {r.name: analyze(r.path) for r in roots}
        seconds = time.perf_counter() - t0
        t0 = time.perf_counter()
        verdicts, stats = {}, []
        for r in roots:
            v, s = reach_verdicts(r)
            verdicts.update(v)
            stats.append(s)
        reach_seconds = time.perf_counter() - t0
        t0 = time.perf_counter()
        ex_verdicts, samples, ev, ranks = {}, [], Counter(), []
        for r in roots:
            v, s, e, rk = assess_root(r, results[r.name])
            ranks.append(rk)
            ex_verdicts.update(v)
            samples += s
            ev.update(e)
        assess_seconds = time.perf_counter() - t0
        norm = sorted(_norm(name, f) for name, fs in results.items() for f in fs)
        hashes.append(hashlib.sha256(json.dumps([norm, sorted(verdicts.items()), sorted(ex_verdicts.items()), samples],
                                                default=str).encode()).hexdigest())
    from cataphract_engine import ENGINE_VERSION
    from cataphract_engine.intel_schema import MODEL_VERSION
    loc = _loc(roots)
    out = {"model_version": MODEL_VERSION, "engine_version": ENGINE_VERSION, "semgrep": False,
           "corpus": {"roots": len(roots), "twin_cases": len({r.name.split('/')[1] for r in roots if r.name.startswith("twins/")}),
                      "labels": dict(Counter(l.expect for r in roots for l in r.labels)), "python_loc": loc},
           **score(roots, results),
           "determinism": {"runs": len(hashes), "identical": len(set(hashes)) == 1, "sha256": hashes[-1]},
           "timing": {"seconds_last_run": round(seconds, 2), "seconds_per_kloc": round(seconds / max(loc / 1000, 0.001), 2),
                      "reach_seconds": round(reach_seconds, 2), "assess_seconds": round(assess_seconds, 2)}}
    out["reach"] = score_reach(roots, verdicts, stats)
    out["assessment"] = score_assessment(roots, ex_verdicts, samples, dict(ev))
    out["ranking"] = score_ranking(ranks)
    js_roots = [r for r in roots if r.name.startswith("twins/") and any(p.suffix in JS for p in r.path.rglob("*"))]
    out["javascript"] = {"roots": len(js_roots), **score(js_roots, results)["totals"]}
    py_roots = [r for r in roots if r not in js_roots]
    out["python"] = {"roots": len(py_roots), **score(py_roots, results)["totals"]}
    out["demotion_error"] = out["reach"]["demotion_error"]
    return out


# ---------------------------------------------------------------------------------------------------------- gate
def compare(cur: Dict, base: Dict) -> Dict[str, List[str]]:
    """Problems that fail the gate, and improvements that mean the baseline must be updated."""
    problems, stale = [], []
    if not cur["determinism"]["identical"]:
        problems.append("results differ between two runs of the same corpus (non-deterministic engine output)")
    if cur["corpus"] != base["corpus"] and cur["corpus"]["labels"] != base["corpus"]["labels"]:
        problems.append(f"corpus labels changed ({base['corpus']['labels']} -> {cur['corpus']['labels']}): update the baseline")
    lost = sorted(set(base["hit_labels"]) - set(cur["hit_labels"]))
    problems += [f"lost hit: {x}" for x in lost]
    base_fp = {x["key"] for x in base["false_positives"]}
    cur_fp = {x["key"] for x in cur["false_positives"]}
    problems += [f"new false positive: {x}" for x in sorted(cur_fp - base_fp)]
    stale += [f"new hit: {x}" for x in sorted(set(cur["hit_labels"]) - set(base["hit_labels"]))]
    stale += [f"false positive gone: {x}" for x in sorted(base_fp - cur_fp)]
    if cur.get("demotion_error"):
        problems.append(f"demotion error {cur['demotion_error']}: a true vulnerability was judged unreachable or test-only "
                        f"({', '.join(cur.get('reach', {}).get('demoted_labels', []))})")
    cr, br = cur.get("reach"), base.get("reach")
    if cr and not br:
        stale.append("reachability scoring is new: record it in the baseline")
    elif cr and br:
        labels = {l["label"]: l["expected"] for l in cr["mismatches"]}
        for lid, v in sorted(cr["verdicts"].items()):
            was = br["verdicts"].get(lid)
            if v == was:
                continue
            exp = labels.get(lid)
            if exp is not None and v != exp:
                problems.append(f"reachability regression: {lid} is now {v} (was {was}, label {exp})")
            else:
                stale.append(f"reachability changed: {lid} {was} -> {v}")
        if (cr["witness_coverage"] or 0) < 1:
            problems.append(f"witness coverage {cr['witness_coverage']}: a reachability verdict has no witness")
        rate, brate = cr["call_resolution"]["rate"] or 0, br["call_resolution"]["rate"] or 0
        if rate < brate - 0.005:
            problems.append(f"call resolution dropped from {brate} to {rate}")
    ca, ba = cur.get("assessment"), base.get("assessment")
    if ca and not ba:
        stale.append("assessment scoring is new: record it in the baseline")
    elif ca and ba:
        if (ca["evidence"]["coverage"] or 0) < 1 or ca["evidence"]["errors"]:
            problems.append(f"assessments without verified evidence or failing: {ca['evidence']}")
        exp = {m["label"]: m["expected"] for m in ca["exploit_mismatches"]}
        for lid, v in sorted(ca["exploit_verdicts"].items()):
            was = ba["exploit_verdicts"].get(lid)
            if v == was:
                continue
            if lid in exp:
                problems.append(f"exploitability regression: {lid} is now {v} (was {was}, label {exp[lid]})")
            else:
                stale.append(f"exploitability changed: {lid} {was} -> {v}")
        if ca["calibration"] != ba["calibration"]:
            stale.append(f"confidence calibration changed (ECE {ba['ece']} -> {ca['ece']})")
    js, py = cur.get("javascript"), cur.get("python")
    if js and js.get("expected") and py and py.get("recall") is not None:
        # design section 6, SI-S6: the JS subset meets the Python thresholds with a 10-point recall allowance
        if (js["recall"] or 0) < py["recall"] - 0.10:
            problems.append(f"JavaScript recall {js['recall']} is more than 10 points below Python's {py['recall']}")
        if (js["precision"] or 0) < (py["precision"] or 0) - 0.10:
            problems.append(f"JavaScript precision {js['precision']} is more than 10 points below Python's {py['precision']}")
    if js and not base.get("javascript"):
        stale.append("JavaScript subset is new: record it in the baseline")
    cn, bn = cur.get("ranking"), base.get("ranking")
    if cn and not bn:
        stale.append("ranking scoring is new: record it in the baseline")
    elif cn and bn and cn.get("ndcg_v2") is not None:
        if cn["ndcg_v2"] < cn["ndcg_v1"]:
            problems.append(f"priority v2 ranks worse than v1 (NDCG {cn['ndcg_v2']} < {cn['ndcg_v1']})")
        if bn.get("ndcg_v2") is not None and cn["ndcg_v2"] < bn["ndcg_v2"] - 0.01:
            problems.append(f"ranking NDCG dropped from {bn['ndcg_v2']} to {cn['ndcg_v2']}")
        elif cn != bn:
            stale.append(f"ranking changed (NDCG {bn.get('ndcg_v2')} -> {cn['ndcg_v2']})")
    return {"problems": problems, "stale": stale}


def render_markdown(r: Dict) -> str:
    t = r["totals"]
    pct = lambda v: "n/a" if v is None else f"{v * 100:.1f}%"  # noqa: E731
    lines = [
        "# Security-intelligence benchmark baseline", "",
        f"Engine {r['engine_version']}, model {r['model_version']}, Semgrep off. Corpus: {r['corpus']['roots']} source trees "
        f"({r['corpus']['twin_cases']} twin cases plus the testlab apps), {r['corpus']['python_loc']} lines of Python, labels "
        f"{r['corpus']['labels']}.", "",
        "| Metric | Value |", "|---|---|",
        f"| Expected weaknesses | {t['expected']} |", f"| Found (recall) | {t['hits']} ({pct(t['recall'])}) |",
        f"| Findings: true / false positive / not counted | {t['tp_findings']} / {t['fp_findings']} / {t['ignored_findings']} |",
        f"| Precision | {pct(t['precision'])} |", f"| F1 | {t['f1']} |",
        f"| Fixed twins with a false positive | {r['fixed_twins']['with_fp']} of {r['fixed_twins']['variants']} "
        f"({pct(r['fixed_twins']['rate'])}), {r['fixed_twins']['fp_findings']} findings |",
        f"| False-positive traps triggered | {len(r['traps']['triggered'])} of {r['traps']['absent_labels']} |",
        f"| Demotion error | {'n/a (reachability not run)' if r['demotion_error'] is None else r['demotion_error']} |",
        f"| Deterministic over {r['determinism']['runs']} runs | {'yes' if r['determinism']['identical'] else 'NO'} |",
        f"| Time (last run) | {r['timing']['seconds_last_run']} s, {r['timing']['seconds_per_kloc']} s per kLOC |", "",
        "## By weakness class", "", "| Class | Expected | Found | Recall | TP findings | FP findings | Precision |",
        "|---|---|---|---|---|---|---|"]
    for k, v in r["by_vclass"].items():
        lines.append(f"| {k} | {v.get('expected', 0)} | {v.get('found', 0)} | {pct(v['recall'])} | {v.get('tp_findings', 0)} | "
                     f"{v.get('fp_findings', 0)} | {pct(v['precision'])} |")
    lines += ["", "## By engine", "", "| Engine | TP findings | FP findings | Precision |", "|---|---|---|---|"]
    for k, v in r["by_engine"].items():
        lines.append(f"| {k} | {v.get('tp', 0)} | {v.get('fp', 0)} | {pct(v['precision'])} |")
    rr = r.get("reach")
    if rr:
        cres = rr["call_resolution"]
        lines += ["", "## Reachability (program model + reach v1)", "",
                  "Computed at every expected-weakness label, whether or not a finding fired there.", "",
                  "| Metric | Value | Target |", "|---|---|---|",
                  f"| Demotion error | {rr['demotion_error']} | 0 |",
                  f"| Reachable labels judged reachable | {pct(rr['reachable_recall'])} | >= 95% |",
                  f"| Access level correct (public / authenticated / internal) | {pct(rr['access_accuracy'])} | >= 90% |",
                  f"| Verdict equals the label | {pct(rr['agreement'])} of {rr['labelled']} | |",
                  f"| Verdicts with a witness | {pct(rr['witness_coverage'])} | 100% |",
                  f"| Call sites resolved | {pct(cres['rate'])} of {cres['call_sites']} | >= 90% |",
                  f"| Time | {r['timing'].get('reach_seconds', 'n/a')} s | |", "",
                  f"Verdicts: {rr['verdict_counts']}. Unresolved call reasons: {cres['unresolved_reasons'] or 'none'}."]
        if rr["mismatches"]:
            lines += ["", "Mismatches:", ""] + [f"- `{m['label']}`: expected {m['expected']}, got {m['got']}" for m in rr["mismatches"]]
    ra = r.get("assessment")
    if ra:
        lines += ["", "## Assessments (exploitability and confidence)", "",
                  "Exploitability is scored at every labelled weakness some finding covers (the best verdict among them).", "",
                  "| Metric | Value | Target |", "|---|---|---|",
                  f"| Exploitability equals the label | {pct(ra['exploit_exact'])} of {ra['exploit_labelled']} | >= 80% |",
                  f"| Within one level | {pct(ra['exploit_within_one'])} | >= 95% |",
                  f"| Assessments with verified evidence | {pct(ra['evidence']['coverage'])} of {ra['evidence']['assessments']} | 100% |",
                  f"| Detection-confidence ECE | {ra['ece']} | |",
                  f"| Deciles within 10 points (of those with 5+ findings) | {ra['calibrated_bins']} of {ra['bins_with_5']} | all |",
                  f"| Time | {r['timing'].get('assess_seconds', 'n/a')} s | |", "",
                  f"Verdicts: {ra['exploit_counts']}.", "", "Confidence calibration:", "",
                  "| Detection confidence | Findings | True-positive rate |", "|---|---|---|"]
        lines += [f"| {b['decile']} | {b['n']} | {pct(b['tp_rate'])} |" for b in ra["calibration"]]
        if ra["exploit_mismatches"]:
            lines += ["", "Mismatches:", ""] + [f"- `{m['label']}`: expected {m['expected']}, got {m['got']}"
                                                for m in ra["exploit_mismatches"]]
    for lang in ("python", "javascript"):
        t = r.get(lang)
        if t and t.get("expected"):
            lines += ["", f"## {lang.capitalize()} subset", "",
                      f"{t['roots']} trees, {t['expected']} expected labels: recall {pct(t['recall'])}, precision {pct(t['precision'])}."]
    rk = r.get("ranking")
    if rk and rk.get("ndcg_v2") is not None:
        lines += ["", "## Ranking (priority v2)", "",
                  f"NDCG against the labels' expected exploitability, all {rk['findings']} counted findings as one backlog: "
                  f"**{rk['ndcg_v2']}** with priority v2, {rk['ndcg_v1']} with v1 (uplift {rk['uplift']:+})."]
    lines += ["", "## Missed", ""] + [f"- `{x}`" for x in r["missed_labels"]]
    lines += ["", "## False positives", ""] + [f"- `{x['root']}` {x['file']}:{x['line']} `{x['rule']}` ({'+'.join(x['engines'])})"
                                               + (f" (trap `{x['trap']}`)" if x["trap"] else "") for x in r["false_positives"]]
    lines += ["", "## Expected verdicts in the labels (for SI-S1 and SI-S3)", "",
              f"- reachability: {r['label_verdicts']['reach']}", f"- exploitability: {r['label_verdicts']['exploit']}", ""]
    return "\n".join(lines)


def load_baseline(path: Path = BASELINE) -> Dict:
    return json.loads(path.read_text(encoding="utf-8"))


def stable_view(r: Dict) -> Dict:
    """The baseline without timings, which vary between machines."""
    return {k: v for k, v in r.items() if k != "timing"}


__all__ = ["Label", "Root", "load_corpus", "analyze", "score", "run", "compare", "render_markdown", "load_baseline",
           "stable_view", "family", "asdict"]
