# Security-intelligence benchmark baseline

Engine 0.1.0, model si-0.1, Semgrep off. Corpus: 51 source trees (25 twin cases plus the testlab apps), 1441 lines of Python, labels {'true': 57, 'ambiguous': 3, 'absent': 4}.

| Metric | Value |
|---|---|
| Expected weaknesses | 57 |
| Found (recall) | 37 (64.9%) |
| Findings: true / false positive / not counted | 38 / 6 / 3 |
| Precision | 86.4% |
| F1 | 0.7411 |
| Fixed twins with a false positive | 2 of 25 (8.0%), 2 findings |
| False-positive traps triggered | 4 of 4 |
| Demotion error | 0 |
| Deterministic over 2 runs | yes |
| Time (last run) | 0.27 s, 0.19 s per kLOC |

## By weakness class

| Class | Expected | Found | Recall | TP findings | FP findings | Precision |
|---|---|---|---|---|---|---|
| authz | 7 | 3 | 42.9% | 3 | 1 | 75.0% |
| bola | 4 | 2 | 50.0% | 2 | 0 | 100.0% |
| cmdi | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| code | 0 | 0 | n/a | 1 | 0 | 100.0% |
| cors | 2 | 1 | 50.0% | 1 | 0 | 100.0% |
| crypto | 2 | 1 | 50.0% | 1 | 0 | 100.0% |
| debug | 2 | 0 | 0.0% | 0 | 0 | n/a |
| deserialization | 2 | 2 | 100.0% | 2 | 0 | 100.0% |
| jwt | 3 | 1 | 33.3% | 1 | 0 | 100.0% |
| llm | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| mass_assignment | 1 | 0 | 0.0% | 0 | 0 | n/a |
| path | 1 | 1 | 100.0% | 1 | 1 | 50.0% |
| redirect | 3 | 2 | 66.7% | 2 | 1 | 66.7% |
| secrets | 4 | 3 | 75.0% | 3 | 0 | 100.0% |
| session | 4 | 2 | 50.0% | 2 | 0 | 100.0% |
| sqli | 12 | 12 | 100.0% | 12 | 2 | 85.7% |
| ssrf | 1 | 0 | 0.0% | 0 | 0 | n/a |
| ssti | 1 | 1 | 100.0% | 1 | 0 | 100.0% |
| upload | 1 | 0 | 0.0% | 0 | 0 | n/a |
| xss | 5 | 4 | 80.0% | 4 | 1 | 80.0% |

## By engine

| Engine | TP findings | FP findings | Precision |
|---|---|---|---|
| rules | 28 | 2 | 93.3% |
| secrets | 3 | 0 | 100.0% |
| taint | 17 | 4 | 81.0% |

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
| Time | 0.16 s | |

Verdicts: {'reachable_authenticated': 8, 'reachable_public': 45, 'test_only': 1, 'unknown': 2, 'unreachable': 1}. Unresolved call reasons: {'higher-order call (a parameter or local variable)': 2}.

## Missed

- `labs/api_lab.py:106:bola`
- `labs/api_lab.py:140:authz`
- `labs/api_lab.py:181:mass_assignment`
- `labs/api_lab.py:25:session`
- `labs/api_lab.py:62:jwt`
- `labs/api_lab.py:81:debug`
- `labs/api_lab.py:91:crypto`
- `labs/llm_lab.py:110:xss`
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
- `twins/redirect_partial_guard/vulnerable/app.py:14`
- `twins/ssrf_indirect/vulnerable/app.py:12`

## False positives

- `labs` api_lab.py:157 `route-missing-auth` (rules) (trap `labs/api_lab.py:157:authz`)
- `labs` chain_lab.py:55 `taint-xss` (taint) (trap `labs/chain_lab.py:55:xss`)
- `labs` graphql_lab.py:85 `taint-sqli` (taint) (trap `labs/graphql_lab.py:85:sqli`)
- `labs` oidc_idp.py:56 `taint-redirect` (taint) (trap `labs/oidc_idp.py:56:redirect`)
- `twins/path_traversal/fixed` app.py:15 `taint-path` (taint)
- `twins/sqli_int_cast/fixed` app.py:11 `sql-python-format` (rules)

## Expected verdicts in the labels (for SI-S1 and SI-S3)

- reachability: {'authenticated': 8, 'public': 45, 'unknown': 2, 'unreachable': 1, 'test_only': 1}
- exploitability: {'likely': 49, 'possible': 6, 'theoretical': 2}
