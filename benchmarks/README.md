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

Every label also records the expected reachability and exploitability verdicts. Reachability (SI-S1) and
exploitability (SI-S3) are scored against them.

## Metrics

| Metric | What it measures |
|---|---|
| Recall | Recall of expected labels |
| Precision | Precision of findings, overall and per weakness class and engine |
| Fixed-twin false positives | How often the safe variant still gets a finding |
| Traps | Which false-positive traps fire |
| Determinism | The corpus is analysed twice and the normalised results hashed |
| Time per kLOC | Analysis time |
| Demotion error | True weaknesses a component wrongly labels unreachable or test-only. Hard gate of 0 |
| Reachability | At every expected-weakness label, whether or not a finding fired there: reachable labels judged reachable, the access level (public / authenticated / internal), agreement with the label, witness coverage, and the program model's call-resolution rate |
| Exploitability | At every labelled weakness some finding covers: the verdict of the best covering finding against the label's `exploit`, exact and within one level (theoretical < possible < likely < proven) |
| Confidence calibration | For every counted finding: the observed true-positive rate in each detection-confidence decile against the decile's midpoint, and the expected calibration error (ECE) |
| Evidence coverage | Assessments that carry at least one evidence item re-verified against the tree. Must be 100 % |
| Ranking | NDCG of the priority-v2 order against the labels' expected exploitability (false positives count 0), over all counted findings as one backlog, beside v1 on the same findings |
| Language subsets | Recall and precision of the JavaScript/TypeScript twins (`js_*`, `ts_*`; labels as `// SI-EXPECT …`) and of the Python trees, separately |

## The gate

The gate is a golden file:

- A lost hit, a new false positive, a non-deterministic run, or a changed corpus fails.
- A reachability verdict that changes away from its label, any demotion of a true weakness, a verdict without a
  witness, or a call-resolution drop of more than half a point fails.
- An exploitability verdict that changes away from its label, or an assessment without verified evidence, fails.
- Priority v2 ranking worse than v1, or its NDCG dropping by more than 0.01, fails.
- JavaScript recall or precision more than 10 points below Python's fails (design section 6, SI-S6).
- An improvement also fails until the baseline is rewritten.

This way `baseline.json` always describes the engines in the tree, and every change in results is visible in review.

## External corpora

Third-party vulnerable apps, pinned in `external/manifest.json` to full commit SHAs, analysed but never vendored,
installed or executed:

```powershell
python benchmarks/external/fetch.py                        # into benchmarks/.cache/external (gitignored)
python benchmarks/external/run.py --out si-external.json   # findings, call resolution, reach verdicts, demotions
```

- Included: OWASP PyGoat and DVPWA (both MIT). Vulnerable-Flask-App is listed but excluded: it declares no license.
- `fetch.py` fetches exactly the pinned commit into its own directory and checks HEAD against the pin. Hooks,
  submodules and LFS filters are disabled.
- The `SI external corpora (nightly)` workflow runs both and uploads the report. It does not gate: these trees have
  no labels yet. Every demotion in the report is listed for a person to check before it becomes a label.

Not yet included: NodeGoat, Juice Shop and DVNA come with the JS frontend in SI-S6; the CVEfixes subset needs its
vulnerable/fixed commit pairs chosen and labelled.
