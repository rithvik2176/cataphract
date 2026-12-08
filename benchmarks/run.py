"""Run the security-intelligence benchmark.

  python benchmarks/run.py                     score the corpus and compare with baseline.json (exit 1 on a regression
                                               or a stale baseline)
  python benchmarks/run.py --write-baseline    record the current results as baseline.json and BASELINE.md
  python benchmarks/run.py --json out.json     also write the full result
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import si_benchmark as sb  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--no-labs", action="store_true", help="twins only")
    args = ap.parse_args(argv)
    result = sb.run(include_labs=not args.no_labs)
    if args.json:
        args.json.write_text(json.dumps(result, indent=1), encoding="utf-8")
    md = sb.render_markdown(result)
    if args.write_baseline:
        sb.BASELINE.write_text(json.dumps(sb.stable_view(result), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        (sb.HERE / "BASELINE.md").write_text(md, encoding="utf-8", newline="\n")
        print(md)
        return 0
    print(md)
    if not sb.BASELINE.is_file():
        print("No baseline.json yet: run with --write-baseline.")
        return 1
    verdict = sb.compare(result, sb.load_baseline())
    for p in verdict["problems"]:
        print("REGRESSION:", p)
    for s in verdict["stale"]:
        print("BASELINE STALE:", s)
    return 1 if verdict["problems"] or verdict["stale"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
