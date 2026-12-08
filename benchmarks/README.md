# Security-intelligence benchmark

Measures Cataphract's code engines against a labelled corpus, so changes to detection, reachability, exploitability and
prioritization (M2_SECURITY_INTELLIGENCE_DESIGN.md, section 8) are measured instead of asserted.

```powershell
python benchmarks/run.py                    # score and compare with baseline.json; exit 1 on any difference
python benchmarks/run.py --write-baseline   # record the current results (baseline.json, BASELINE.md)
```

The gate also runs as `backend/tests/test_si_foundations.py` and as a CI step.

## Corpus

- `corpus/twins/`: 25 purpose-built cases, each with a `vulnerable/` and a `fixed/` variant (see its README). Expected
  findings are `# SI-EXPECT <vclass> reach=... exploit=...` comment lines directly above the labelled line. Fixed
  variants have no labels, so any finding there is a false positive.
- `corpus/labs.yml`: labels for the source of the runtime labs in `testlab/`, located by substring rather than line
  number. Each label is `expect: true` (a real weakness), `ambiguous` (not counted) or `absent` (a known
  false-positive trap). Behaviour the labs only simulate (there is no real sink in the code) is not labelled.

Every label also records the expected reachability and exploitability verdicts. Those components arrive in SI-S1 and
SI-S3. Until then the labels document the target, and the report counts them.

## Metrics

| Metric | What it measures |
|---|---|
| Recall | Recall of expected labels |
| Precision | Precision of findings, overall and per weakness class and engine |
| Fixed-twin false positives | How often the safe variant still gets a finding |
| Traps | Which false-positive traps fire |
| Determinism | The corpus is analysed twice and the normalised results hashed |
| Time per kLOC | Analysis time |
| Demotion error | True weaknesses a component wrongly labels unreachable or theoretical. Hard gate of 0, active from SI-S1 |

## The gate

The gate is a golden file:

- A lost hit, a new false positive, a non-deterministic run, or a changed corpus fails.
- An improvement also fails until the baseline is rewritten.

This way `baseline.json` always describes the engines in the tree, and every change in results is visible in review.

## Not yet included

External corpora (PyGoat, DVPWA, NodeGoat, Juice Shop, a CVEfixes subset) at pinned commits were approved for analysis
only. They will be fetched by a script and run nightly, never vendored or executed. JS/TS twins arrive with the JS
frontend in SI-S6.
