# Security intelligence

Cataphract does not stop at "this line looks dangerous". For every code finding it works out four things:
- whether anything can reach that line;
- how exploitable it is;
- how sure Cataphract is of that;
- how it combines with other findings.

Each conclusion comes with its evidence. The checks are deterministic: the same code always gives the same answer, and
each verdict names the rule that produced it.

## Assessments

A code finding is assessed when its code is analysed: on the server, or on your machine with
`cataphract scan --local`. Assessments are available on Essential plans and up.

| Part | What it says |
|---|---|
| Reachability | `reachable_public`, `reachable_authenticated`, `reachable_internal`, `test_only`, `unreachable` or `unknown`. A reachable verdict has a witness: the route that runs the code, with any login or role checks on the way. Python call graphs are followed across files. JavaScript and TypeScript findings are reachable through the Express, Koa or Next.js route whose handler reaches them, including through controllers, classes and services in other files (up to two calls deep), with the path prefix and auth middleware of any `app.use` mount |
| Exploitability | `proven`, `likely`, `possible`, `theoretical` or `unknown`, from a versioned decision table. `theoretical` needs positive evidence, for example a proof that nothing calls the code |
| Confidence | Detection: is the weakness really there? Assessment: how complete was the evidence? |
| Explanation | Template sentences, each citing evidence |
| Missing | What would settle an `unknown`, and how to provide it |

Assessments never hide, close or reopen a finding. A changed tree gives a new version, and the history is kept.

```
cataphract finding fnd_3f2a9c --evidence
cataphract findings --exploitability likely,proven
```

## Priority

Every open finding has a tier from P1 (fix now) to P4, and a score. The score combines these factors:
- the finding's severity;
- its exploitability;
- its exposure (public, behind a login, or internal);
- detection confidence;
- threat intelligence: the CISA KEV list and EPSS;
- the best attack path the finding is on.

Every factor's contribution is listed with the score. Two rules always hold:
- a finding on the KEV list is P1;
- a finding proven by a runtime test is never below P2.

```
cataphract findings --sort priority
```

## Attack paths

Attack paths are on Professional plans and up. Each project gets an attack graph after every analysis:
- **entry points:** the routes an attacker can call;
- **weaknesses:** the findings;
- **capabilities:** what each weakness gives an attacker, such as reading files, running code, reading the database
  or forging a session;
- **assets:** what those capabilities reach, such as the database, secrets, admin functions or the host.

A path from an entry point to an asset is only `proven` when every step was proven at runtime. Until then it is a
`hypothesis`, and a hypothesis is never rated critical. Each step either cites evidence or states why it is inferred.

```
cataphract paths
cataphract paths ap-3f2a9c41d0
```

To bring web findings into a project's graph, an owner or admin links the web asset to the repositories that serve it
(`PUT /api/v1/assets/{id}/repositories`). After that:
- A confirmed web finding is matched to its code by route and parameter, and the code finding counts as proven.
- Attack-path validation, the opt-in exploitation run, can prove a path's steps. Example: harvesting `JWT_SECRET`
  through a path traversal proves the step that reads the committed signing key.

Nothing is linked by name similarity: without the association, there is no correlation.

## AI reasoning (optional)

AI reasoning is available on Professional plans and up, and only when you ask for it:

```
POST /api/v1/findings/{id}/reasoning   {"tasks": ["explain", "adjudicate", "missing", "hypotheses"]}
GET  /api/v1/findings/{id}/reasoning
```

It produces:
- an explanation in which every sentence cites verified evidence of the finding (a sentence without a valid citation
  is dropped);
- *proposed* sanitizer adjudications ("is `clean_input()` a sanitizer for SQL injection?");
- questions that would settle missing information;
- attack-path hypotheses between known capabilities.

The reasoning never changes a status, verdict, confidence or priority, and an adjudication stays a proposal until an
owner or admin accepts it: **Accept as sanitizer** in the console, or
`POST /api/v1/findings/{id}/reasoning/{run}/accept {"function": "clean_input"}`. An accepted sanitizer applies from the
next analysis of your code, for that language and class only. Every acceptance is audited, and you can list or revoke
them with `GET` and `DELETE /api/v1/model/sanitizers`. Local scans (`cataphract scan --local`) stay offline and use the shipped model, unless you add `--org-sanitizers`:
then the CLI fetches your organization's accepted sanitizer names (no code is sent) and applies them too.

In the console, open a repository and expand a code finding to see its assessment and ask for AI reasoning. Repository
text is passed to the model as untrusted data. Each organization has a monthly token budget. If no model is configured,
the request is recorded as failed and nothing else changes.

## Quality

The engine is measured on a labelled corpus on every change (`benchmarks/`):
- detection recall and precision, for Python and JavaScript separately;
- reachability agreement;
- exploitability agreement;
- confidence calibration;
- evidence coverage;
- ranking quality.

A regression fails the build. The corpus is small and mostly written for this project, so it shows that a change made
nothing worse, not how much of your code's risk is found.
