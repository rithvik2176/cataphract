# Security-intelligence benchmark baseline

Engine 0.1.6, model si-0.1, Semgrep off. Corpus: 97 source trees (48 twin cases plus the testlab apps), 1745 lines of Python, labels {'true': 80, 'ambiguous': 4, 'absent': 4}.

| Metric | Value |
|---|---|
| Expected weaknesses | 80 |
| Found (recall) | 75 (93.8%) |
| Findings: true / false positive / not counted | 76 / 1 / 4 |
| Precision | 98.7% |
| F1 | 0.9616 |
| Fixed twins with a false positive | 0 of 48 (0.0%), 0 findings |
| False-positive traps triggered | 1 of 4 |
| Demotion error | 0 |
| Deterministic over 2 runs | yes |
| Time (last run) | 1.92 s, 1.1 s per kLOC |

## By weakness class

| Class | Expected | Found | Recall | TP findings | FP findings | Precision |
|---|---|---|---|---|---|---|
| authz | 10 | 8 | 80.0% | 8 | 1 | 88.9% |
| bola | 4 | 3 | 75.0% | 3 | 0 | 100.0% |
| cmdi | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| code | 0 | 0 | n/a | 1 | 0 | 100.0% |
| cors | 4 | 4 | 100.0% | 4 | 0 | 100.0% |
| crypto | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| debug | 4 | 4 | 100.0% | 4 | 0 | 100.0% |
| deserialization | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| jwt | 4 | 4 | 100.0% | 3 | 0 | 100.0% |
| llm | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| mass_assignment | 3 | 3 | 100.0% | 3 | 0 | 100.0% |
| path | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| redirect | 4 | 4 | 100.0% | 4 | 0 | 100.0% |
| secrets | 4 | 3 | 75.0% | 3 | 0 | 100.0% |
| session | 6 | 6 | 100.0% | 7 | 0 | 100.0% |
| sqli | 17 | 17 | 100.0% | 17 | 0 | 100.0% |
| ssrf | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| ssti | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| upload | 1 | 0 | 0.0% | 0 | 0 | n/a |
| xss | 7 | 7 | 100.0% | 7 | 0 | 100.0% |

## By engine

| Engine | TP findings | FP findings | Precision |
|---|---|---|---|
| rules | 56 | 1 | 98.2% |
| secrets | 3 | 0 | 100.0% |
| taint | 31 | 0 | 100.0% |

## Reachability (program model + reach v1)

Computed at every expected-weakness label, whether or not a finding fired there.

| Metric | Value | Target |
|---|---|---|
| Demotion error | 0 | 0 |
| Reachable labels judged reachable | 98.4% | >= 95% |
| Access level correct (public / authenticated / internal) | 100.0% | >= 90% |
| Verdict equals the label | 98.5% of 65 | |
| Verdicts with a witness | 100.0% | 100% |
| Call sites resolved | 99.8% of 1022 | >= 90% |
| Time | 0.64 s | |

Verdicts: {'reachable_authenticated': 10, 'reachable_public': 50, 'test_only': 1, 'unknown': 18, 'unreachable': 1}. Unresolved call reasons: {'higher-order call (a parameter or local variable)': 2}.

Mismatches:

- `twins/admin_no_role_express/vulnerable/app.js:8`: expected reachable_authenticated, got unknown

## Assessments (exploitability and confidence)

Exploitability is scored at every labelled weakness some finding covers (the best verdict among them).

| Metric | Value | Target |
|---|---|---|
| Exploitability equals the label | 94.4% of 71 | >= 80% |
| Within one level | 100.0% | >= 95% |
| Assessments with verified evidence | 100.0% of 81 | 100% |
| Detection-confidence ECE | 0.1175 | |
| Deciles within 10 points (of those with 5+ findings) | 1 of 3 | all |
| Time | 0.68 s | |

Verdicts: {'likely': 56, 'possible': 13, 'theoretical': 2}.

Confidence calibration:

| Detection confidence | Findings | True-positive rate |
|---|---|---|
| 60-70 | 1 | 100.0% |
| 70-80 | 12 | 91.7% |
| 80-90 | 35 | 100.0% |
| 90-100 | 29 | 100.0% |

Mismatches:

- `twins/deserialization_pickle/vulnerable/app.py:11`: expected likely, got possible
- `twins/llm_output_eval/vulnerable/app.py:15`: expected likely, got possible
- `twins/sqli_method_view/vulnerable/app.py:14`: expected likely, got possible
- `twins/yaml_load/vulnerable/app.py:11`: expected likely, got possible

## Python subset

65 trees, 64 expected labels: recall 92.2%, precision 98.4%.

## Javascript subset

32 trees, 16 expected labels: recall 100.0%, precision 100.0%.

## Ranking (priority v2)

NDCG against the labels' expected exploitability, all 77 counted findings as one backlog: **0.9949** with priority v2, 0.9703 with v1 (uplift +0.0246).

## Missed

- `labs/sim_lab.py:77:bola`
- `labs/sim_lab.py:91:authz`
- `labs/vuln_lab.py:147:secrets`
- `labs/vuln_lab.py:173:upload`
- `labs/vuln_lab.py:198:authz`

## False positives

- `labs` api_lab.py:157 `route-missing-auth` (rules) (trap `labs/api_lab.py:157:authz`)

## Expected verdicts in the labels (for SI-S1 and SI-S3)

- reachability: {'authenticated': 11, 'public': 50, 'unknown': 2, 'unlabelled': 15, 'unreachable': 1, 'test_only': 1}
- exploitability: {'likely': 65, 'possible': 9, 'unlabelled': 4, 'theoretical': 2}
