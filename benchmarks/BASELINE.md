# Security-intelligence benchmark baseline

Engine 0.1.5, model si-0.1, Semgrep off. Corpus: 73 source trees (36 twin cases plus the testlab apps), 1441 lines of Python, labels {'true': 68, 'ambiguous': 3, 'absent': 4}.

| Metric | Value |
|---|---|
| Expected weaknesses | 68 |
| Found (recall) | 51 (75.0%) |
| Findings: true / false positive / not counted | 52 / 2 / 3 |
| Precision | 96.3% |
| F1 | 0.8433 |
| Fixed twins with a false positive | 1 of 36 (2.8%), 1 findings |
| False-positive traps triggered | 1 of 4 |
| Demotion error | 0 |
| Deterministic over 2 runs | yes |
| Time (last run) | 1.49 s, 1.03 s per kLOC |

## By weakness class

| Class | Expected | Found | Recall | TP findings | FP findings | Precision |
|---|---|---|---|---|---|---|
| authz | 7 | 3 | 42.9% | 3 | 1 | 75.0% |
| bola | 4 | 2 | 50.0% | 2 | 0 | 100.0% |
| cmdi | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| code | 0 | 0 | n/a | 1 | 0 | 100.0% |
| cors | 2 | 1 | 50.0% | 1 | 0 | 100.0% |
| crypto | 2 | 1 | 50.0% | 1 | 0 | 100.0% |
| debug | 2 | 0 | 0.0% | 0 | 0 | n/a |
| deserialization | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| jwt | 3 | 1 | 33.3% | 1 | 0 | 100.0% |
| llm | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| mass_assignment | 1 | 0 | 0.0% | 0 | 0 | n/a |
| path | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| redirect | 4 | 4 | 100.0% | 4 | 0 | 100.0% |
| secrets | 4 | 3 | 75.0% | 3 | 0 | 100.0% |
| session | 4 | 2 | 50.0% | 2 | 0 | 100.0% |
| sqli | 17 | 17 | 100.0% | 17 | 1 | 94.4% |
| ssrf | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| ssti | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| upload | 1 | 0 | 0.0% | 0 | 0 | n/a |
| xss | 7 | 7 | 100.0% | 7 | 0 | 100.0% |

## By engine

| Engine | TP findings | FP findings | Precision |
|---|---|---|---|
| rules | 32 | 2 | 94.1% |
| secrets | 3 | 0 | 100.0% |
| taint | 31 | 0 | 100.0% |

## Reachability (program model + reach v1)

Computed at every expected-weakness label, whether or not a finding fired there.

| Metric | Value | Target |
|---|---|---|
| Demotion error | 0 | 0 |
| Reachable labels judged reachable | 100.0% | >= 95% |
| Access level correct (public / authenticated / internal) | 100.0% | >= 90% |
| Verdict equals the label | 100.0% of 57 | |
| Verdicts with a witness | 100.0% | 100% |
| Call sites resolved | 99.8% of 849 | >= 90% |
| Time | 0.73 s | |

Verdicts: {'reachable_authenticated': 8, 'reachable_public': 45, 'test_only': 1, 'unknown': 13, 'unreachable': 1}. Unresolved call reasons: {'higher-order call (a parameter or local variable)': 2}.

## Assessments (exploitability and confidence)

Exploitability is scored at every labelled weakness some finding covers (the best verdict among them).

| Metric | Value | Target |
|---|---|---|
| Exploitability equals the label | 92.2% of 51 | >= 80% |
| Within one level | 100.0% | >= 95% |
| Assessments with verified evidence | 100.0% of 57 | 100% |
| Detection-confidence ECE | 0.0741 | |
| Deciles within 10 points (of those with 5+ findings) | 3 of 3 | all |
| Time | 0.74 s | |

Verdicts: {'likely': 39, 'possible': 10, 'theoretical': 2}.

Confidence calibration:

| Detection confidence | Findings | True-positive rate |
|---|---|---|
| 60-70 | 1 | 100.0% |
| 70-80 | 6 | 83.3% |
| 80-90 | 18 | 94.4% |
| 90-100 | 29 | 100.0% |

Mismatches:

- `twins/deserialization_pickle/vulnerable/app.py:11`: expected likely, got possible
- `twins/llm_output_eval/vulnerable/app.py:15`: expected likely, got possible
- `twins/sqli_method_view/vulnerable/app.py:14`: expected likely, got possible
- `twins/yaml_load/vulnerable/app.py:11`: expected likely, got possible

## Python subset

51 trees, 57 expected labels: recall 70.2%, precision 95.3%.

## Javascript subset

22 trees, 11 expected labels: recall 100.0%, precision 100.0%.

## Ranking (priority v2)

NDCG against the labels' expected exploitability, all 54 counted findings as one backlog: **0.9943** with priority v2, 0.9655 with v1 (uplift +0.0288).

## Missed

- `labs/api_lab.py:106:bola`
- `labs/api_lab.py:140:authz`
- `labs/api_lab.py:181:mass_assignment`
- `labs/api_lab.py:25:session`
- `labs/api_lab.py:62:jwt`
- `labs/api_lab.py:81:debug`
- `labs/api_lab.py:91:crypto`
- `labs/sim_lab.py:103:authz`
- `labs/sim_lab.py:77:bola`
- `labs/sim_lab.py:91:authz`
- `labs/vuln_lab.py:147:secrets`
- `labs/vuln_lab.py:173:upload`
- `labs/vuln_lab.py:198:authz`
- `labs/vuln_lab.py:204:jwt`
- `labs/vuln_lab.py:45:debug`
- `labs/vuln_lab.py:51:session`
- `labs/vuln_lab.py:68:cors`

## False positives

- `labs` api_lab.py:157 `route-missing-auth` (rules) (trap `labs/api_lab.py:157:authz`)
- `twins/sqli_int_cast/fixed` app.py:11 `sql-python-format` (rules)

## Expected verdicts in the labels (for SI-S1 and SI-S3)

- reachability: {'authenticated': 8, 'public': 45, 'unknown': 2, 'unlabelled': 11, 'unreachable': 1, 'test_only': 1}
- exploitability: {'likely': 58, 'possible': 8, 'theoretical': 2}
