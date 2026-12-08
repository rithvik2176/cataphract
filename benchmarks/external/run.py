"""Analyse the fetched external corpora and write a report (no gate: these trees carry no labels yet).

    python benchmarks/external/run.py [--cache DIR] [--out report.json]

Per corpus: the code findings (the same CodeIntel + code_findings path as the labelled benchmark, Semgrep off), the
program model's call resolution and entry points, the reachability verdict at every finding, and timings. The point
is to watch the engines on code nobody tuned them for: resolution rates, how many verdicts stay `unknown` and why,
and any demotion, which a reviewer then checks by hand before it becomes a label.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Dict

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import fetch as fetcher  # noqa: E402
import si_benchmark as bench  # noqa: E402


def analyse(root: Path) -> Dict:
    t0 = time.perf_counter()
    findings = bench.analyze(root)
    t_find = time.perf_counter() - t0
    from cataphract_engine.ir import Program
    from cataphract_engine.reach import Reach
    texts = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8", errors="replace")
             for p in sorted(root.rglob("*")) if p.is_file() and ".git" not in p.parts and p.stat().st_size < 2_000_000}
    t0 = time.perf_counter()
    rc = Reach(Program(texts))
    t_model = time.perf_counter() - t0
    verdicts: Counter = Counter()
    demoted = []
    for f in findings:
        res = rc.for_finding(f)
        verdicts[res.verdict] += 1
        if res.verdict in ("unreachable", "test_only"):
            demoted.append({"file": f.get("file"), "line": f.get("line"), "rule": f.get("rule"), "verdict": res.verdict,
                            "evidence": [e.claim for e in res.evidence]})
    loc = sum(1 for p in root.rglob("*.py") if ".git" not in p.parts
              for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
    stats = rc.pm.stats()
    return {"python_loc": loc, "findings": len(findings),
            "findings_by_family": dict(sorted(Counter(bench.family(f) or "unknown" for f in findings).items())),
            "reach_verdicts": dict(sorted(verdicts.items())), "demoted_for_review": demoted,
            "program": {k: stats[k] for k in ("files", "functions", "call_sites", "resolution_rate", "unresolved_reasons",
                                              "entry_points", "parse_errors")},
            "seconds": {"findings": round(t_find, 2), "program_and_reach": round(t_model, 2)}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cache", help="cache directory (as for fetch.py)")
    ap.add_argument("--out", help="write the JSON report here")
    a = ap.parse_args(argv)
    cache = fetcher.cache_dir(a.cache)
    report = {"corpora": {}}
    for c in fetcher.load_manifest():
        if not c.get("include"):
            report["corpora"][c["name"]] = {"skipped": c.get("excluded_because", "excluded")}
            continue
        root = fetcher.target(c, cache)
        if fetcher.head(root) != c["commit"]:
            report["corpora"][c["name"]] = {"skipped": "not fetched at the pinned commit (run fetch.py)"}
            continue
        report["corpora"][c["name"]] = {"commit": c["commit"], **analyse(root)}
    text = json.dumps(report, indent=2, sort_keys=True)
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
    for name, r in report["corpora"].items():
        if "skipped" in r:
            print(f"{name}: skipped ({r['skipped']})")
        else:
            print(f"{name}: {r['python_loc']} LOC, {r['findings']} findings, reach {r['reach_verdicts']}, "
                  f"calls resolved {r['program']['resolution_rate']}, {len(r['demoted_for_review'])} demoted for review")
    return 0


if __name__ == "__main__":
    sys.exit(main())
