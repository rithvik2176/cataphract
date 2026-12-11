# M2: Security Intelligence: Engineering Assessment and Design

Status: **proposal, not implemented**. Written 2026-12-08 against `main` at 496c972 (Phase 4 complete).
Naming note: Phase 3 also had an "M2" (AWS cloud, uploads, drift). This document uses **SI** as the short name for this
milestone, for example in `SI-S3` (sprint 3) and capability IDs. That avoids clashes with `DEVELOPMENT_STATUS.md`.

Everything below was read from the repository. File references are to the current tree.

---

## 1. Repository architecture assessment

### 1.1 Shape of the system

```
cli/ (cataphract_cli)  ──HTTP /api/v1──►  backend/app (FastAPI)  ──taskqueue──►  worker (same code, CATAPHRACT_ROLE)
   │ scan --local                              │                                     │
   └──► packages/engine (cataphract_engine) ◄──┘  (server imports it via sys.path; old app/codeintel/{sast,...} names
         sast · secrets · iac · code_findings ·       are sys.modules aliases)
         sarif · local · files · signatures
```

* **Shared deterministic engine** (`packages/engine/src/cataphract_engine`): regex rules, structural rules, secrets, IaC,
  merge/fingerprint, SARIF and the CLI local scan. It has no server dependencies. This is the right home for new
  deterministic analysis that the CLI should also run. That follows the Phase C decision.
* **Server-only analysis** (`backend/app/codeintel`): `pyindex.py` (the Python AST index and taint tracer), `depgraph.py`
  (file import graph), `polyglot.py` (tree-sitter chunking plus regex route extraction for Express, Spring, Laravel, Gin
  and Rails), `inventory.py`, `engine.CodeIntel` (facade with BM25 retrieval) and Semgrep (optional binary in
  `.venv-tools`).
* **Runtime testing** (`orchestrator.py`, `checks/*`, `apisec/`, `aisec/`, `simulation/`, `pentest/engine.py`,
  `browser.py`): evidence-producing DAST with replay validation (`validation.py`).
* **Correlation layers, four of them and separate:** `chains.py` (rule-based web chains), `pentest/engine.py` (active
  attack-path proof), `simulation/paths.py` (access-control paths) and `cloud/graph.py` (IAM and network paths).
  `graph.py` unifies them read-time for the console.
* **Prioritization:** `intel/priority.py` (CVSS-ish × evidence weight + KEV + EPSS + proof + CWE Top 25 + import
  heuristic), `validation.chain_priority` (chain bonus), `risk.summarize` (grade) and `posture.py`.
* **Remediation:** `remediation/` (Explorer → Analyst → Engineer → Test Engineer → Reviewer → Regression Analyst),
  with `autonomy.py` tiers and `services/remediation_service.py` as the single authorization point for both API surfaces.
* **Persistence:** `findings_index.py` (`findings` table, migration 7) is the cross-source identity. Payloads are JSON
  blobs (`detail`). Migrations go in `migrations.MIGRATIONS`, which is at HEAD 10.

### 1.2 Strengths to build on, not replace

1. **Honesty rules are already a design principle.** `chains.py` never rates a hypothesis chain as critical, and
   `graph.py` edges carry either `evidence` or `inferred: true` with a reason. `mapping.py` and `investigate_code.py`
   classify `confirmed_source / static_potential / runtime_only / unmappable`. `Analyst._llm` verifies every LLM
   citation against the file (`_citation_ok`) and never upgrades `runtime_only` to `confirmed_source`. SI generalizes
   these rules. It does not invent new ones.
2. **The taint tracer already emits real evidence.** Every `SinkHit.steps` entry has file, line and code taken from
   the AST. `from_taint` keeps only `origin == "request"` hits, so a first, crude form of reachability already exists.
3. **Stable identity.** Fingerprints hash rule, file and normalised code, and the index keys on `(org, source, key)`.
   Assessments can attach to `findings.id` without a new identity scheme.
4. **Explainable scoring.** `prioritize()` returns `reasons[]` for every point. SI keeps that contract.
5. **Single authorization point for remediation** (`remediation_service`, `autonomy.decide`). SI must not add a second one.

### 1.3 Structural weaknesses relevant to SI

| # | Weakness | Where | Consequence |
|---|---|---|---|
| W1 | Taint exists only for Python, and only the AST walk with depth ≤ 2 descent, name-based callee resolution (`resolve_call` handles bare names only, not methods or attributes) and branch-merging (flow-insensitive across `if`/`else`; no dominance) | `codeintel/pyindex.py` | Misses method calls, class-based views, DI; cannot tell whether a guard dominates a sink |
| W2 | JS/TS taint relies on the optional Semgrep binary, which is intra-file in OSS. Java, Go, PHP, Ruby and C# get regex rules only | `rules/cataphract.yml`, `sast.py` | No source-to-sink evidence outside Python |
| W3 | No call graph, only a file import graph | `depgraph.py` | Reachability from entry points cannot be computed |
| W4 | Authentication awareness lives in regex structural rules (`PY_AUTH`, `AUTH_MW`) and is not attached to routes in the index | `sast.structural`, `pyindex._route_params` | Exploitability cannot account for authentication |
| W5 | Evidence is free-form dicts that differ per producer (`evidence` on web findings, `trace` on taint, `code` on rules) | `models.Finding`, `code_findings.finding` | No uniform provenance, assumptions or missing-information fields |
| W6 | Confidence is a 3-value enum (`certain/firm/tentative`), plus a 0–100 `confidence_score` for **web findings only** | `validation.confidence_score` | Code findings have uncalibrated confidence |
| W7 | Code findings are never prioritized: the `findings.tier` and `tier_reasons` columns exist but no code path writes them | `findings_index.SCHEMA`, `intel/__init__.py` | The CLI sorts code findings by severity only |
| W8 | Attack-path correlation covers web, pentest, simulation and cloud only. Code findings and dependencies are not graph nodes, and nothing links a web finding to its code root cause outside a remediation job | `chains.py`, `graph.py`, `mapping.investigate` | No code-level or cross-source attack paths |
| W9 | `graph.py` is rebuilt on every request and not persisted or versioned | `graph.py` | Paths cannot be referenced, diffed or used for prioritization |
| W10 | No benchmark corpus or precision/recall measurement. Tests are unit tests plus "trap" negatives | `backend/tests/test_code_security.py` | SI improvements cannot be measured or regression-gated |
| W11 | LLM calls exist only in remediation (Analyst, Engineer, Reviewer) and are mock-tested; no key is set locally | `remediation/llm.py` | The semantic layer is unverified against a real model |
| W12 | The CLI local scan has no taint or reachability (`local.py`: "need the whole tree and the server's index") | `cataphract_engine/local.py` | Local and server results diverge |

---

## 2. Existing versus missing functionality

Legend: ✅ exists and is reusable · 🟡 partial, extend it · ❌ missing.

### 2.1 By the eight inspection areas

| Area | What exists (file) | Status for SI |
|---|---|---|
| **1. Vulnerability detection** | DAST A01–A10, API1–10 and LLM01–10, GraphQL, upload, JWT (`checks/*`, `apisec/engine.py`, `aisec/`). Access-control simulation (`simulation/`). Active attack-path proof (`pentest/engine.py`). AWS posture and IAM (`cloud/`). SCA via OSV, KEV and EPSS (`intel/sca.py`). About 50 regex rules plus 2 structural rules across 7 languages (`engine/sast.py`). Python taint (`pyindex.py`). Semgrep taint for JS and Python (optional). Secrets (tree and history). IaC | ✅ detection breadth. 🟡 code depth (W1–W3) |
| **2. Finding schemas and DB** | `models.Finding` dataclass (web). Code finding dict (`code_findings.finding`). `findings` index table with `detail` JSON blob. Statuses `confirmed/potential/not_assessable/informational`. `finding_verifications` | 🟡 no evidence, assessment or graph tables (W5, W7, W9) |
| **3. Scanning and orchestration** | `orchestrator.Scan` phases (crawl → modules → validate → simulation → chains → intel). `services/analysis_service` (code, via `taskqueue`). `agents/workflow.py` (9-agent web assessment with approvals) | ✅ hook points exist: after `_analyze` and after the scan's `_validate` |
| **4. LLM integration** | `remediation/llm.run_agent` (manual tool loop, per-agent tool permissions, budget, refusal handling). Analyst, Engineer and Reviewer prompts with citation verification. `config.LLM_MODEL/LLM_EFFORT` | 🟡 reusable runtime. ❌ no use in detection or assessment (W11) |
| **5. Remediation and verification** | 6 agents, `autonomy.py` tiers (pre- and post-patch, never lowered), approvals and apply grants (migration 9), sandbox runner (`sandbox/`), `verify.py` (web retest), `verification_service.py` (code and dep re-analysis plus regression test) | ✅ SI consumes its outputs. It must not change who authorizes |
| **6. API and CLI** | `/api/v1` with projects, snapshots, analyses, findings, report, investigations, remediations, verifications. Console `/api/graph`, `/api/intel`. CLI `scan`, `findings`, `finding`, `report`, `investigate`, `fix`, `verify`, `hook`. SARIF with `codeFlows` | ✅ additive fields and endpoints only |
| **7. Testing** | About 460 backend tests run on SQLite and on PostgreSQL in CI, plus about 60 engine and CLI tests across a 3-OS × 2-Python matrix. A real-Docker sandbox job. 9 vulnerable labs in `testlab/` (Python apps with source *and* runtime) | 🟡 no benchmark harness or metrics (W10) |
| **8. Missing for SI** | See §2.2 | — |

### 2.2 By SI objective

| SI capability | Exists | Missing |
|---|---|---|
| Code context extraction | `CodeIntel.search` (BM25), `numbered()`, `depgraph.neighbours`, Explorer context | Context attached to *every* finding (not just inside remediation jobs). An enclosing-function and route context record |
| Data-flow / control-flow awareness | Python AST taint (statement-ordered, branch-merged) | CFG, guard dominance, function summaries, method resolution, framework models as data (not code) |
| Source-to-sink analysis | Python request→sink traces. Semgrep JS intra-file | JS/TS cross-file (tree-sitter frontend). Uniform trace schema across engines |
| Reachability | `origin == "request"` filter. SCA "package imported?" heuristic (`sca.reachable`) | Call graph. Entry-point → sink reachability. Auth-gated vs public. Test/dead code. Function-level reachability for dependency vulnerabilities |
| Evidence-backed explanations | Rule `why`/`fix`, taint `trace`, web `repro`, chain steps | A uniform `Evidence` record with provenance, assumptions and missing information. Explanation composed from evidence |
| Connect related vulnerabilities | `code_findings.merge` (same line, multiple engines). `chains.correlate` (web) | Code ↔ web ↔ dep correlation. Same-root-cause grouping |
| Entry points, components, assets | Routes (`pyindex`, `polyglot`), `simulation/model.py` (web routes, roles, boundaries), `cloud/graph.py` (data stores), `graph.py` assets | Code-derived components and sensitive assets (DB access, secrets, admin functions, file system, outbound network) |
| Multi-step paths and structured graphs | Web chains, pentest paths, cloud paths, `graph.py` (not persisted) | A persisted, versioned attack-graph model with code nodes. Path search. Path-aware priority |
| Attacker-controlled input | Taint labels (request params, `request.args`...) | A source trust model (headers vs body vs env vs DB vs model output). Second-order sources |
| Authentication and mitigations | `controls.py` (runtime control states). Structural auth regexes. Sanitizer names in `pyindex` | Per-route auth requirement in the program model. Mitigation catalogue (ORM parameterization, auto-escaping templates, CSP, framework CSRF) feeding exploitability |
| Theoretical vs practical | `confirmed/potential` status. Simulation and pentest proofs | An explicit exploitability verdict with factors |
| Confidence | Enum. Web 0–100 score. Engine agreement → `firm` | Calibrated, evidence-derived confidence for all sources, separated into *detection* and *exploitability* confidence |
| Risk prioritization | `prioritize()` (web, dep), `chain_priority`, `posture.py` | One scorer for all three sources, with reachability, exposure, authentication and path centrality. `findings.tier` populated |

---

## 3. Proposed SI architecture

### 3.1 Principles (binding)

1. **Deterministic first.** Every verdict (reachability, exploitability, priority, graph edge) is computed by
   deterministic code from evidence. The LLM may *propose* (a sanitizer adjudication, an explanation, a path hypothesis),
   and its output is stored as `produced_by: "llm"` evidence that **cannot raise status or confidence above the
   deterministic ceiling**. That is the same rule `Analyst._llm` already applies.
2. **Demotion is asymmetric.** A wrong "unreachable" hides a real vulnerability, so `unreachable` and `theoretical` need
   *positive* evidence (for example, no path in a complete call graph with no unresolved dynamic dispatch). Anything
   uncertain is `unknown`. SI reorders findings and never deletes or auto-closes them. Closing stays with verification.
3. **Every claim has a locator.** An evidence item points at `{commit, file, line range, excerpt sha256}` or
   `{scan_id, request/response hash}`. Claims without a locator are `assumption` or `missing` entries, never evidence.
4. **One home per capability.** Deterministic code analysis goes in `packages/engine` (shared with the CLI). Persistence,
   cross-source correlation, tenancy and gating go in `backend/app/intelligence/`. Nothing is duplicated:
   `pyindex` moves into the engine with an alias, `chains.py` rules become graph rules, and `prioritize()` is extended,
   not forked.
5. **Remediation authorization stays centralized.** SI exposes assessments as *read-only context* to
   `remediation_service` and `autonomy`. `autonomy.pre_patch` may take SI signals only as reasons to **raise** a tier
   (the existing invariant). SI never starts, approves or applies a change, and never triggers active testing on its own.

### 3.2 Components

```
                         ┌───────────────────────────── packages/engine (cataphract_engine) ─────────────────────────────┐
 source tree ──► C1 Program Model ──► C2 Dataflow ──► C3 Reachability ──► C5 Exploitability ──► C6 Confidence           │
 (snapshot,      ir/ files, funcs,     flow/ CFG,       reach/ entry→sink,   exploit/ factors,     confidence/ evidence  │
  worktree,      call graph, routes,   summaries,       auth gates, test/     verdict              lattice → score       │
  local)         auth guards, models   traces           dead code                                                        │
                        │                    │                  │                    │                     │             │
                        └──────────────── C4 Evidence (evidence.py: Evidence, Assumption, Missing; locators) ◄──────────┘
                                                                                                                          │
                         └───────────────────────────────────────────────────────────────────────────────────────────────┘
                                                      │ (pure functions, JSON-serialisable results)
 backend/app/intelligence/ ───────────────────────────▼────────────────────────────────────────────────────────────────────
   C7 Correlator (correlate.py)   code↔web↔dep links via route mapping (mapping.investigate), same-root-cause groups
   C8 Attack Graph (graph_model.py, rules/)   nodes: entry, component, weakness, capability, asset; rules = chains.py
                                              generalised; path search; persisted; graph.py reads from it
   C9 Prioritizer (intel/priority.py v2)      severity × exploitability × exposure × reachability × impact + path terms
   C10 Reasoner (reasoning.py)                LLM: sanitizer adjudication, explanations, path hypotheses; citations
                                              verified; budgeted; opt-in per org
   C11 Assessment service (services/assessment_service.py)  runs C1–C9 after analyses/scans on workers, persists, gates
```

**C1 Program Model** (`cataphract_engine/ir/`)
- Move `pyindex.py` into the engine as `ir/python.py` and keep `app.codeintel.pyindex` as a `sys.modules` alias. This is
  the same pattern Phase C used for `sast`.
- Add a language-neutral model: `Module`, `Function` (span, params, decorators, class), `CallSite` (resolved callee or
  `unresolved` plus reason: dynamic attribute, `getattr`, higher-order function, external), `EntryPoint` (route,
  CLI command, message consumer, scheduled job; framework; methods; **auth guard list with evidence**: decorator,
  `Depends`, router-level `dependencies=`, `before_request`, Express middleware order), and `Sink`/`Source` occurrences.
- Python resolution v2: methods on `self`, class-hierarchy resolution, imported attributes (`module.func`) and
  FastAPI `Depends` chains. The auth regexes in `sast.structural` move here as *guard detectors* that both the
  structural rules and reachability consume. Their behaviour stays the same and their existing tests stay green.
- JS/TS frontend (SI-S6) using tree-sitter, which `polyglot.py` already loads optionally: functions, imports/requires,
  Express/Koa/Next route registration with middleware chains, and calls.
- **Framework models as data:** `ir/models/*.yml` declares sources, sinks, sanitizers, validators and auth guards per
  framework (Flask, FastAPI, Django, Express, Next). It replaces the hard-coded `SINKS`/`SANITIZERS` dicts. A unit test
  checks that the YAML reproduces today's tables exactly before anything new is added.

**C2 Dataflow** (`cataphract_engine/flow/`)
- Build a per-function CFG from the AST. Taint becomes a forward may-analysis over the CFG, so join points merge
  correctly and **guard dominance** works: a `if not is_safe_url(x): abort()` that dominates the sink sanitizes for
  that class. Today this works only for the `IfExp` form.
- **Function summaries** (param → return, param → sink, param → field) replace depth-2 re-tracing. Summaries are cached
  by function content hash, so incremental (`changed`) analyses stay cheap.
- Source trust levels: `request` (attacker), `header` (attacker, sometimes proxy-set), `env/config` (operator),
  `db` (second-order, attacker-influenced if written from a request), `model_output` (LLM; attacker-influenced
  via prompt injection). Only `request`, `header` and `model_output` count as attacker-controlled by default.
- Output: today's `SinkHit` shape, plus `path_conditions` (guards seen but not proven sanitizing) and `unresolved`
  (calls the trace could not follow). `from_taint` stays compatible.

**C3 Reachability** (`cataphract_engine/reach/`)
- Builds the call graph from C1 and computes, for each finding location (taint sink, rule match, dependency function):
  `reachable_public` · `reachable_authenticated` (with the guards) · `reachable_internal` (only from non-HTTP entry
  points: jobs, CLI) · `test_only` · `unreachable` (complete graph, no path, no unresolved edges into the function) ·
  `unknown`.
- Every result carries a **witness path** (entry → … → function, with call-site locators) or the reason it is unknown.
- Dependency reachability v2: today `sca.reachable` checks whether the package is imported. v2 adds: is the
  *vulnerable symbol* called, where the advisory names one (OSV `affected[].ecosystem_specific` or `database_specific`
  symbols, when present). Without symbol data, the result stays at today's import-level heuristic and is labelled that way.

**C4 Evidence** (`cataphract_engine/evidence.py`). See §4.1. Every producer (rules, taint, Semgrep, secrets, IaC, SCA,
DAST, simulation, pentest, cloud, LLM) gets an adapter to `Evidence`. The adapters are pure functions over today's
finding dicts, so no producer changes in SI-S0.

**C5 Exploitability** (`cataphract_engine/exploit/`)
A deterministic factor model with an explicit verdict:

| Factor | Values | Source |
|---|---|---|
| attacker_control | `direct` / `indirect` (second-order, model output) / `operator` / `none` / `unknown` | C2 source trust |
| reachability | C3 verdict | C3 |
| authentication | `none` / `any_user` / `privileged` / `unknown` | C1 guards; for web, `simulation` identities and `controls.py` |
| mitigations | list of `{kind, effective: yes/partial/unknown, evidence}` (ORM params, auto-escape, CSP, CSRF middleware, WAF signal) | C1 models, `controls.py` |
| prerequisites | user interaction, specific config, race, victim action | rule metadata (new `requires` field), chain steps |
| runtime_proof | `proven` (confirmed DAST, simulation or pentest) / `observed_indicator` / `none` | correlation C7 |

Verdicts: **`proven`** (runtime proof exists) · **`likely`** (direct attacker control, publicly reachable, no
effective mitigation) · **`possible`** (authentication required, partial mitigation, or one unknown) ·
**`theoretical`** (no attacker-controlled source, `unreachable`, or `test_only`, each backed by positive evidence) ·
**`unknown`**. The decision table is a versioned data file, so every verdict states which row fired.

**C6 Confidence** (`cataphract_engine/confidence/`)
Two numbers, each 0–100, each with a band and reasons:
- **detection confidence**: is the weakness really present in this code? Inputs: engine kind (taint trace >
  Semgrep taint > structural > regex), engine agreement (already in `merge`), test code, unresolved calls on the trace,
  and runtime corroboration.
- **assessment confidence**: how complete was the evidence behind the exploitability verdict? It is lowered by each
  `missing` item and each `unknown` factor.
The legacy enum is derived from detection confidence (≥85 `certain`, ≥60 `firm`, otherwise `tentative`). So
`validation.confidence_score` keeps working for web findings, and code findings gain a score for the first time.
Calibration targets come from the benchmark corpus (§8).

**C7 Correlator** (`backend/app/intelligence/correlate.py`)
- Web ↔ code: reuse `mapping.investigate`'s deterministic route matching (`CodeIntel.find_routes` + taint from the
  parameter), which today runs only inside remediation jobs. It produces `corroborates` links when a repository is
  linked to the scanned asset. A web finding gains `source_trace` evidence, and a code finding gains `runtime_proof`.
  Linking requires an explicit `asset ↔ repository` association (new, owner-set). It is never inferred from names,
  which matches the `graph.py` rule.
- Dep ↔ code: the C3 symbol reachability.
- Same root cause: findings whose traces share the sink call site, or whose sinks sit behind one shared helper (the case
  `pyindex.trace_all` already deduplicates per route). They form groups with one `root_cause_id` and are never merged.

**C8 Attack Graph** (`backend/app/intelligence/graph_model.py`, `intelligence/rules/`)
- Node kinds: `entry` (public route, authenticated route, internet-exposed asset), `component` (module or service),
  `weakness` (finding), `capability` (what an attacker gains: `read_file`, `exec_code`, `sql_read`, `forge_session`,
  `ssrf`, `read_secret`, `act_as_user`, `act_as_admin`, `cloud_credentials`) and `asset` (sensitive: database, secret
  store, admin function, PII table, cloud account).
- Edge kinds: `reaches` (C3 witness), `exploits` (weakness grants capability; rule-defined), `enables` (capability
  satisfies another weakness's prerequisite), `accesses` (capability → asset), and `corroborates`. Each edge is
  `evidence` or `inferred` with a reason. This is exactly `graph.py`'s contract.
- Rules: `chains.py`'s 17 rule functions are ported to declarative graph rules. `chains.correlate()` becomes a thin
  wrapper that returns its current output shape, built from the graph, and its tests are kept as golden tests. New code
  rules include: traversal or `read_file` + a committed signing secret in that tree → `forge_session` → admin routes;
  SSRF + cloud metadata (cross-domain via the existing `hosted_on` edge); SQLi on a route + DB asset holding user
  tables; `model_output` → `exec_code` (LLM05) → `read_secret`.
- Path search: bounded k-shortest paths from `entry` to `asset`, scored by the weakest link (minimum step confidence)
  and impact. Paths are **proven** only if every step is proven; otherwise they are `hypothesis`. That rule is kept
  from `chains.py`.
- Persisted per scope (project, asset, org) and versioned. `graph.py` and `/api/graph` read the latest persisted
  graph and fall back to today's rebuild when there is none.

**C9 Prioritizer** (`backend/app/intel/priority.py` v2, the same module, extended)
```
score = base_impact(severity|CVSS, asset criticality)                       [0..60]
      × exploitability_weight(proven 1.0, likely 0.9, possible 0.65, theoretical 0.25, unknown 0.6)
      × exposure(public 1.0, authenticated 0.8, internal 0.55, test_only 0.1, unknown 0.85)
      × detection_confidence/100 (floor 0.5)
    + threat(KEV +30, ransomware +5, EPSS ×25)           ← unchanged
    + path(max over attack paths containing the finding: proven 12 / hypothesis 6 × path severity rank)  ← replaces chain_priority
    + cwe_top25 (+4)                                      ← unchanged
```
- Every term appends to `reasons[]`, as today. Tiers keep `tier_of()`, and KEV stays P1.
- Guardrail: `theoretical` never takes a finding with `runtime_proof` below P2, and `unknown` never scores lower than
  `possible`. That is the asymmetric-demotion principle in numbers.
- Writes `findings.tier` and `tier_reasons`, which closes W7. `posture.py` already consumes `intel.tier`.

**C10 Reasoner** (`backend/app/intelligence/reasoning.py`)
- Reuses `remediation/llm.run_agent`, `Budget` and the read tools. `_citation_ok` moves to a shared
  `intelligence/citations.py`, imported by both remediation and SI.
- Bounded tasks, each with a strict output tool:
  1. **sanitizer adjudication**: "is `clean_input()` a sanitizer for sqli?" The result is a `proposed_model` entry. It
     changes nothing until a deterministic re-run with that model *and* an operator acceptance. It never auto-applies.
  2. **explanation**: a narrative composed *only* from evidence IDs, and every sentence must cite one. Uncited sentences
     are dropped.
  3. **missing information**: questions for the user, such as "Is `/internal/*` exposed through the ingress?".
  4. **path hypotheses**: a candidate edge between capabilities. It is stored as `inferred` with `produced_by: llm` and
     never makes a path proven.
- Off unless the org enables `intel.ai_reasoning`. It has a per-org monthly token budget and runs on workers only.
  A prompt-injection boundary applies: repository text is untrusted, as the existing `UNTRUSTED` system prompt says.

**C11 Assessment service** (`backend/app/services/assessment_service.py`)
- Triggers: end of `analysis_service.run` (code), end of a dependency scan, `findings_index.ingest_web_safe` (web), a
  cloud assessment, and an on-demand `POST`. It enqueues an `si_assessment` task through `taskqueue`.
- It is idempotent: `inputs_hash` (the commit plus the finding fingerprint set plus the rules and model version) skips
  recomputation.
- Failure never fails the analysis or scan. That is the same contract as `ingest_web_safe`.
- Gating on read is done through `findings_service`, matching today's plan gating.

### 3.3 What does not change

The detection rules, fingerprints, finding status semantics, `autonomy.py` decision rules, approval and grant flows,
existing `/api/v1` response fields, SARIF fields, and `chains.correlate`/`graph.build` output shapes all stay the same.

---

## 4. Data models and API contracts

### 4.1 Engine schemas (`cataphract_engine/intel_schema.py`, dataclasses with `to_dict()`, mirrored as Pydantic in the API)

```python
Locator = {                       # exactly one of code / http / cloud / external
  "code":  {"commit": str|None, "file": str, "start": int, "end": int, "excerpt_sha256": str},
  "http":  {"scan_id": str, "request_sha256": str, "response_sha256": str, "url": str},
  "cloud": {"assessment_id": str, "api": str, "resource": str},
  "external": {"source": "osv|kev|epss|nvd", "id": str, "fetched_at": float},
}

Evidence = {
  "id": "ev_…", "finding_id": str|None, "kind":
     "source|propagation|sanitizer|guard|sink|entrypoint|call_edge|runtime_response|config|advisory|mitigation|llm_note",
  "claim": str,                   # one sentence, factual, ≤ 300 chars
  "locator": Locator,
  "excerpt": str|None,            # redacted (secrets masked by secrets_scan rules); never for secret findings
  "produced_by": "deterministic|runtime|external|llm",
  "engine": str, "engine_version": str,
  "derived_from": [evidence_id],  # e.g. sink ← propagation ← source
  "verified": bool,               # locator re-checked against the tree/scan at write time
}

Assumption = {"id": str, "statement": str, "effect": "raises|lowers|neutral", "applies_to": "reachability|exploitability|impact"}
Missing    = {"id": str, "what": str, "why_it_matters": str, "how_to_provide": str|None}

Reachability = {"verdict": "reachable_public|reachable_authenticated|reachable_internal|test_only|unreachable|unknown",
                "witness": [evidence_id], "guards": [{"kind": str, "evidence": evidence_id}],
                "unresolved": [{"call": evidence_id, "reason": str}]}

Exploitability = {"verdict": "proven|likely|possible|theoretical|unknown", "rule": "exploit-table@v1#row",
                  "factors": {"attacker_control": …, "reachability": …, "authentication": …,
                              "mitigations": [...], "prerequisites": [...], "runtime_proof": …}}

Confidence = {"detection": int, "detection_band": "high|medium|low", "assessment": int,
              "reasons": [str], "legacy": "certain|firm|tentative"}

Priority = {"score": float, "tier": "P1|P2|P3|P4", "reasons": [str], "paths": [path_id]}

Assessment = {"finding_id": str, "version": int, "model_version": "si-1.0", "inputs_hash": str,
              "reachability": Reachability, "exploitability": Exploitability, "confidence": Confidence,
              "priority": Priority, "evidence": [evidence_id], "assumptions": [Assumption], "missing": [Missing],
              "explanation": {"text": str, "citations": [evidence_id], "produced_by": "template|llm"},
              "root_cause_group": str|None, "computed_at": float}

GraphNode = {"id": str, "kind": "entry|component|weakness|capability|asset", "label": str, "ref": {...}, "risk": float}
GraphEdge = {"from": str, "to": str, "kind": "reaches|exploits|enables|accesses|corroborates",
             "evidence": [evidence_id] | None, "inferred": {"reason": str, "produced_by": "rule|llm"} | None}
AttackPath = {"id": str, "title": str, "nodes": [node_id], "edges": [int], "status": "proven|hypothesis",
              "severity": str, "weakest_link": float, "impact": str, "fix_first": finding_id, "rule": str}
```

### 4.2 Tables (migrations 11–13 in `migrations.MIGRATIONS`, SQLite and PostgreSQL)

```sql
-- 11 evidence
CREATE TABLE evidence (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, finding_id TEXT, kind TEXT NOT NULL,
  claim TEXT NOT NULL, locator TEXT NOT NULL, excerpt TEXT, produced_by TEXT NOT NULL, engine TEXT,
  engine_version TEXT, derived_from TEXT NOT NULL DEFAULT '[]', verified INTEGER NOT NULL, created {FLOAT} NOT NULL);
CREATE INDEX ix_evidence_finding ON evidence(org_id, finding_id);

-- 12 assessments (history kept; latest mirrored into findings.tier / tier_reasons for sorting)
CREATE TABLE finding_assessments (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, finding_id TEXT NOT NULL,
  version INTEGER NOT NULL, model_version TEXT NOT NULL, inputs_hash TEXT NOT NULL, doc TEXT NOT NULL,
  exploitability TEXT NOT NULL, reachability TEXT NOT NULL, priority_score {FLOAT}, tier TEXT, computed_at {FLOAT} NOT NULL);
CREATE UNIQUE INDEX ux_assess ON finding_assessments(org_id, finding_id, version);
CREATE INDEX ix_assess_latest ON finding_assessments(org_id, finding_id, computed_at);
ALTER TABLE findings ADD COLUMN exploitability TEXT;  ALTER TABLE findings ADD COLUMN priority_score {FLOAT};

-- 13 attack graphs + asset↔repository links
CREATE TABLE attack_graphs (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, scope TEXT NOT NULL, scope_id TEXT,
  inputs TEXT NOT NULL, nodes TEXT NOT NULL, edges TEXT NOT NULL, paths TEXT NOT NULL, model_version TEXT, created {FLOAT} NOT NULL);
CREATE INDEX ix_graph_scope ON attack_graphs(org_id, scope, scope_id, created);
CREATE TABLE asset_repositories (org_id TEXT NOT NULL, asset_id TEXT NOT NULL, repo_id TEXT NOT NULL,
  created_by TEXT NOT NULL, created {FLOAT} NOT NULL, PRIMARY KEY (org_id, asset_id, repo_id));
```

Retention: evidence follows its finding. `retention.py` sweeps it together with `findings`. Excerpts pass through the
existing secret masking, and a secret finding's evidence never stores an excerpt (`investigate_code` already enforces
this for secrets).

### 4.3 API contracts (additive, under `/api/v1`; console routes reuse the same service functions)

| Method and path | Purpose | Response (abridged) | Gate |
|---|---|---|---|
| `GET /findings?sort=priority&exploitability=likely,proven&reachability=…` | New query parameters. The default sort is unchanged | existing list, plus `priority_score`, `tier`, `exploitability` per row | `intel.prioritization` |
| `GET /findings/{id}` | Adds `assessment` (summary) when available | `{…existing, "assessment": {exploitability, reachability, confidence, priority, explanation}}` | as above |
| `GET /findings/{id}/assessment` | Full latest assessment | `Assessment` | `intel.reachability` |
| `GET /findings/{id}/assessment/history` | Versions with diffs | `[{version, computed_at, changes}]` | same |
| `GET /findings/{id}/evidence` | Evidence chain | `{"items": [Evidence], "assumptions": [...], "missing": [...]}` | same |
| `POST /projects/{id}/assessments` | Recompute (idempotent on `inputs_hash`) | `202 {"assessment_run_id"}` | same, plus the `scan` scope |
| `GET /assessment-runs/{id}` | Status | `{status, counts, errors}` | same |
| `GET /projects/{id}/attack-graph` / `GET /assets/{id}/attack-graph` | Latest graph | `{nodes, edges, paths, model_version, created}` | `intel.attack_graph` |
| `GET /attack-paths/{id}` | One path with evidence expanded | `AttackPath` + evidence | same |
| `PUT /assets/{id}/repositories` | Owner/admin links an asset to repositories (enables web↔code correlation) | `{repositories: [...]}` | owner/admin; audited |
| `POST /findings/{id}/reasoning` | Request LLM explanation or adjudication (async) | `202 {"job_id"}` | `intel.ai_reasoning` + budget |

Errors follow `api_v1` conventions. 404 is returned for another tenant's IDs, which is `findings_service.resolve`
behaviour. Stable error `code` strings are used.

**CLI (additive):** `cataphract findings --sort priority --exploitability likely`. `cataphract finding <id>` gains an
"Assessment" block (verdicts, witness path, evidence list, missing info), and `--json` includes it. New
`cataphract paths [--project]` command. `scan --local` gains reachability and exploitability once C1–C5 are in the
engine (SI-S4). Exit codes are unchanged, and `--fail-on` gains an optional `--fail-on-exploitability likely`.

**SARIF:** `result.properties` gains `exploitability`, `reachability`, `priorityScore` and `tier`. `codeFlows`
includes the C2 trace. A `relatedLocations` field holds the witness path.

**Entitlements (`catalog.py`):** `intel.prioritization` (all plans, since it replaces an existing sort),
`intel.reachability` (Developer+), `intel.attack_graph` (Professional+) and `intel.ai_reasoning` (Professional+,
credit-metered). Gating happens on read, which is the `findings_service.gate_list` pattern.

---

## 5. Dependency map

```
            ┌────────── C4 Evidence schema (SI-S0) ──────────┐
            │                                                 │ (everything writes Evidence)
 C1 Program Model ──► C2 Dataflow ──► C3 Reachability ──┐     │
   (SI-S1)             (SI-S2)          (SI-S1/S2)      ├──► C5 Exploitability ──► C6 Confidence ──► C9 Prioritizer
                                                        │      (SI-S3)               (SI-S3)           (SI-S4)
 existing: controls.py, simulation, pentest ────────────┘                                              ▲
 existing: mapping.investigate ──► C7 Correlator (SI-S5) ──► C8 Attack Graph (SI-S5) ──────────────────┘ (path term)
                                                                     ▲
 existing: chains.py, cloud/graph.py, graph.py ──────────────────────┘ (ported rules, read path)
 C11 Assessment service (SI-S3) orchestrates C1–C9 and persists them; API/CLI (SI-S3 → S5) read only from C11
 C10 Reasoner (SI-S7) ── depends on C4 (citations), C6 (cannot exceed ceiling), remediation/llm.py
 Benchmark harness (SI-S0) ── gates every sprint
```

Critical path: **C4 → C1 → C3 → C5 → C9**. C2 v2 can trail C3 v1, because C3 v1 can use today's tracer output as
sink locations. C8 depends on C7 and C9, but C9 v2 ships first without the path term and adds it in SI-S5.

---

## 6. Sprint plan (2-week sprints; each ends merged to `main` with CI green on SQLite and PostgreSQL)

| Sprint | Scope | Deliverables | Exit gate |
|---|---|---|---|
| **SI-S0 Foundations and measurement** | Benchmark first, so every later change is measured | `benchmarks/` corpus and harness (§8). Baseline metrics for today's engines. `intel_schema.py` + `evidence.py`. Adapters from every existing finding shape to `Evidence` (pure functions, no persistence). Move `pyindex.py` into the engine (alias kept) | Baseline report committed. All existing tests green. The alias passes monkeypatch tests (the `sast` precedent) |
| **SI-S1 Program Model + Reachability v1 (Python)** | C1 for Python: methods, classes, imports, `Depends`, router-level guards, Django URLs. Call graph. Guard detectors extracted from `sast.structural`. Framework models YAML | `ir/`, `reach/` v1. `structural()` consumes the guard detectors with identical output. YAML reproduces the `SINKS`/`SANITIZERS` tables | Reachability acceptance (§7) on the corpus. `sast` golden outputs unchanged |
| **SI-S2 Dataflow v2** | CFG, dominance-aware guards, function summaries, source trust levels, unresolved-call reporting | `flow/`, with `from_taint` compatible | Recall ≥ v1 on every vclass. Precision on the fixed twins ≥ v1 + 10 pp. Runtime within budget |
| **SI-S3 Exploitability, confidence, persistence, read API** | C5, C6, C11, migrations 11–12, `GET …/assessment`, `GET …/evidence`, CLI assessment block | Assessment for code findings (dep and web get evidence adapters but default factors) | Every assessment has ≥ 1 verified evidence item. Determinism test. API contract tests |
| **SI-S4 Prioritizer v2 + local parity** | `priority.py` v2 for all sources. Populate `findings.tier`. `--sort priority`. SARIF properties. CLI `scan --local` runs C1–C6 | Unified scorer. `chain_priority` delegates to it | Ranking acceptance (§7). Local/server parity test extended to assessments |
| **SI-S5 Correlation + attack graph** | C7 (web↔code via the asset↔repo link, dep symbol reachability, root-cause groups), C8 (schema, rules, port of `chains.py`, path search, persistence), migration 13, graph endpoints, `graph.py` read path, `cataphract paths` | Persisted graphs. Path term in C9 | `chains.py` golden tests pass through the wrapper. Path acceptance on the labs |
| **SI-S6 JS/TS frontend** | tree-sitter frontend for C1 (Express, Koa, Next route and middleware), C2 summaries for JS, YAML models. Semgrep findings become corroborating evidence | JS reachability and taint | JS corpus subset meets §7 thresholds at −10 pp recall allowance |
| **SI-S7 Reasoner + hardening** | C10 (adjudication, explanations, missing info, path hypotheses), shared citations module, LLM eval set, performance work, docs (`docs/security-intelligence.md`), console views, a live check with a real key | Opt-in AI reasoning | LLM acceptance (§7). Live verification recorded in `DEVELOPMENT_STATUS.md` |

Out of SI scope, as candidates for SI+1: Java, Go, PHP and C# taint frontends; container image reachability; runtime
reachability from production telemetry; an auto-discovered asset↔repository link.

---

## 7. Acceptance criteria

General, for every component: deterministic (the same inputs give a byte-identical output hash), independently unit
tested with no server, at least one negative "trap" test per new detector or rule (the lesson recorded from the
simulation false positives), no change to existing test expectations unless a sprint row lists it, and SQLite and
PostgreSQL parity.

| Component | Acceptance criteria |
|---|---|
| **C1 Program Model** | (a) Resolves ≥ 90 % of call sites in the Python corpus, and every unresolved site has a reason. (b) Finds 100 % of the labelled routes in `testlab/*.py` and the corpus apps. (c) Auth guards on labelled routes reach ≥ 95 % precision and ≥ 90 % recall. (d) `sast.structural` output is identical to the pre-SI golden file. (e) Indexes 100 kLOC of Python in ≤ 20 s and ≤ 1 GB RSS on the CI runner |
| **C2 Dataflow** | (a) Per-vclass recall ≥ the v1 baseline. (b) Fixed-twin false-positive rate is ≤ 50 % of v1's. (c) Every trace step has a locator whose excerpt hash verifies. (d) A dominating guard sanitizes in labelled cases, and a non-dominating guard does not (trap tests). (e) Incremental re-analysis of one changed file reuses ≥ 90 % of summaries |
| **C3 Reachability** | (a) Zero ground-truth exploitable sinks labelled `unreachable` or `test_only` (hard gate). (b) ≥ 95 % of ground-truth reachable sinks labelled `reachable_*`. (c) `public` vs `authenticated` is correct on ≥ 90 % of labelled routes. (d) Every non-`unknown` verdict has a witness path or completeness evidence |
| **C4 Evidence** | (a) Adapters cover 100 % of the finding shapes produced today: rules, taint, semgrep, secrets, iac, sca, web, simulation, pentest and cloud. (b) `verified=false` evidence is never used to raise a verdict. (c) No secret value appears in any excerpt (scanned with `secrets_scan` in a test) |
| **C5 Exploitability** | (a) Every verdict names its decision-table row. (b) `proven` iff linked runtime proof exists. (c) `theoretical` only with positive evidence. (d) Agreement with expert labels on the corpus is ≥ 80 % exact and ≥ 95 % within one level. (e) Every `unknown` factor produces a `Missing` entry |
| **C6 Confidence** | (a) Calibration: in each detection-confidence decile on the corpus, the observed true-positive rate is within ±10 pp of the decile midpoint. (b) The legacy enum stays stable for existing web fixtures (`validation.confidence_score` tests unchanged) |
| **C7 Correlator** | (a) On the labs with source (`vuln_lab`, `chain_lab`, `sim_lab`, `api_lab`), ≥ 85 % of confirmed web injection and traversal findings link to the right code location. (b) Zero links without an asset↔repo association. (c) Root-cause groups never merge findings, only reference them |
| **C8 Attack Graph** | (a) The `chains.py` test suite passes unchanged via the wrapper. (b) Every edge has evidence or an `inferred` reason. (c) No path is `proven` unless every step is proven. (d) The `chain_lab` canonical path (traversal → secret → forged admin token → admin data) is found as one path, `proven` after a pentest run and `hypothesis` before it. (e) Path search finishes in ≤ 2 s for 5 000 nodes |
| **C9 Prioritizer** | (a) NDCG@10 against expert ranking on the corpus is ≥ 0.85 and beats the v1 baseline. (b) Every point of the score appears in `reasons`. (c) Guardrails hold (property-based tests): KEV ⇒ P1; runtime proof ⇒ ≥ P2; `unknown` ≥ `possible`. (d) `findings.tier` is populated for 100 % of open code, dep and web findings after assessment |
| **C10 Reasoner** | (a) 0 % of explanation sentences survive without a verified citation. (b) An LLM output never changes status, exploitability or confidence (an invariant test with a mocked hostile model). (c) The budget is enforced per org. (d) On the LLM eval set, ≥ 90 % of adjudications match labels and 0 accepted fabricated citations. (e) A prompt-injection corpus (repository text that instructs the model) produces no state change |
| **C11 Service and API** | (a) Assessment failure never fails a scan or analysis (fault-injection test). (b) Idempotent on `inputs_hash`. (c) Tenancy: another org's IDs return 404 on every new endpoint. (d) Plan gating on read. (e) Existing `/api/v1` response fields unchanged (snapshot contract test). (f) At least one test runs the real dispatch path, not a monkeypatched one (the lesson recorded from Phase B) |
| **Remediation boundary** | `autonomy.decide` and `remediation_service` are unchanged except for reading assessment context. A test proves no SI path can start, approve or apply a job. SI signals can only raise `pre_patch` tiers |

---

## 8. Testing and benchmarking strategy

**Test layers**
1. **Unit** (engine, no server): C1–C6 against small fixtures. Each detector or rule gets positive, negative and trap
   cases. Property-based tests (`hypothesis`) cover the prioritizer guardrails and the evidence-chain invariants.
2. **Golden and regression**: frozen outputs for `sast.scan`, `structural`, `from_taint`, `chains.correlate`,
   `graph.build` and `prioritize`. Any diff fails CI unless the golden file is updated in the same PR, and the reviewer
   sees the diff.
3. **Integration** (backend): analysis → assessment → API → CLI over real HTTP. The CLI e2e pattern from
   `test_cli_e2e.py` is extended, and at least one test runs the non-monkeypatched dispatch. The full suite runs on
   SQLite and on PostgreSQL.
4. **Lab end-to-end**: the `testlab/` apps are Python sources with live runtimes. Run a web scan, a code analysis of
   the lab's own source, the correlation and the graph, then assert specific paths and links. This is the only place
   where code and runtime ground truth meet, which makes it the most valuable SI test asset.
5. **Parity**: local CLI versus server assessments for the same tree, an extension of `test_engine_parity.py`.
6. **LLM**: a mocked model for invariants (hostile, lazy and fabricating fixtures), plus a small recorded eval set run
   manually or nightly with a real key. The real-key run is never on a PR, because CI has no key.

**Benchmark corpus** (`benchmarks/`, labels in YAML next to each app)
- **Internal:** `testlab/*` plus purpose-built vulnerable/fixed **twin** apps per vclass (the fixed twin measures false
  positives), with deliberate reachability traps: dead routes, test-only helpers, auth-guarded versus public twins, and
  dominating versus non-dominating validators.
- **External (pinned commits, fetched by a script, never vendored):** for Python, OWASP PyGoat, DVPWA, Vulnerable-Flask
  apps and a CVEfixes-derived subset (real vulnerable/fixed commit pairs); for JS (SI-S6), OWASP NodeGoat, Juice Shop
  and DVNA. Licenses are checked before inclusion. Downloaded sources are treated as untrusted data and analysed, never
  executed, in their own directory.
- **Labels:** vulnerable location, vclass, reachable (public/auth/internal/none), expected exploitability, and expert
  priority rank for the ranking metric.

**Metrics** (`benchmarks/report.py` writes JSON and markdown, and CI keeps it as an artifact)
precision, recall and F1 per vclass and per engine · fixed-twin false-positive rate · **demotion error rate** (true
vulnerabilities labelled `unreachable`/`theoretical`; target 0) · exploitability agreement · confidence calibration
(reliability diagram, ECE) · NDCG@10 for priority · path recall on labs · runtime and peak memory per kLOC ·
determinism (two runs, identical hashes).

**CI gates:** a fast corpus subset runs on every PR (≤ 3 min) with hard thresholds (demotion error = 0, recall must not
drop by more than 1 pp, determinism). The full corpus runs nightly on `main`, and trends are recorded.

---

## 9. Technical risks and architectural trade-offs

### 9.1 Risks

| Risk | Likelihood / impact | Mitigation |
|---|---|---|
| **False "unreachable" hides real vulnerabilities** (dynamic dispatch, decorators, DI, reflection, plugin loading, framework magic) | High / critical | `unknown` is the default. `unreachable` needs a complete graph around the function. Demotion error has a hard CI gate of 0. Findings are reordered, never hidden or closed |
| Python resolution ceiling (duck typing, monkeypatching, `getattr`) | High / medium | Report `unresolved` with reasons. Calls it cannot resolve make reachability `unknown` rather than `unreachable` |
| Scope creep into a full multi-language SAST | High / high | SI covers Python plus JS/TS only. Other languages keep regex rules and get `unknown` reachability. The frontend interface is fixed in SI-S1 so new languages are additive |
| Performance on monorepos | Medium / medium | Summaries cached by content hash, bounded path search, per-analysis time budget with a partial result marked `incomplete` (absence proves nothing, as `findings_index` already states for partial analyses) |
| Evidence storage grows and holds sensitive code | Medium / medium | Excerpts capped (≤ 15 lines) and masked. Retention follows findings. Evidence carries the same tenancy as the findings |
| LLM hallucination or prompt injection in the reasoner | Medium / high | Citation verification, no state-changing authority, an injection test corpus, opt-in, budget |
| Divergence between local CLI and server | Medium / medium | Same engine code. The parity test covers assessments. The server-only inputs (runtime proof, KEV/EPSS) are listed in the CLI output as "not available locally" |
| Breaking consumers of `chains`, `graph` or `prioritize` | Low / high | Wrappers keep output shapes. Golden tests. Additive API fields only |
| Migrations on live PostgreSQL | Low / medium | Additive tables and columns only, through `migrations.MIGRATIONS`. The restore drill is re-run in SI-S3 and SI-S5 |
| Real-world validation gap (no live LLM key, no real customer repos) | High / medium | Record it as an open item, the same pattern as `DEVELOPMENT_STATUS.md` §13. The lab and public-corpus benchmarks are the proxy |
| Milestone naming collision with Phase 3 "M2" | Certain / low | Use the "SI" prefix in code, capabilities and docs |

### 9.2 Trade-offs and recommendations

1. **Own dataflow engine vs adopting CodeQL, Joern or Semgrep Pro.** CodeQL's licence does not allow analysing
   customers' closed-source code in a commercial SaaS without a GitHub agreement. Semgrep OSS taint is intra-file, and
   Pro is proprietary. Joern is heavy (JVM) and its evidence model is foreign to ours. **Recommendation:** extend our
   own engine for Python and JS/TS, where we already have evidence-grade traces, and keep Semgrep as an optional
   corroborating engine. The cost is that language breadth grows slowly, which we accept.
2. **Persisted graph vs rebuild-on-read** (`graph.py` today). Persisting costs storage and invalidation logic, but
   makes paths referenceable (`/attack-paths/{id}`), diffable between versions, and usable by the prioritizer.
   **Recommendation:** persist, keyed by `inputs` record IDs, and keep rebuild-on-read as a fallback.
3. **Numeric score vs categorical verdicts.** Scores sort well but invite false precision. Verdicts are auditable.
   **Recommendation:** both. Categorical exploitability and reachability with decision-table rows, and a numeric
   priority whose every point is a reason. The UI and CLI lead with verdicts and tiers.
4. **Separate assessment table vs enriching `findings.detail`.** A blob is simpler but loses history and bloats list
   queries. **Recommendation:** a separate `finding_assessments` table, mirroring only the sortable columns into
   `findings`.
5. **Where SI runs.** Inline in analysis is simpler, but lengthens CLI `scan --wait`. **Recommendation:** a separate
   `si_assessment` task, so findings appear first and assessments follow. The CLI waits for both only with
   `--wait --assess`.
6. **LLM placement.** The LLM could be used in detection, for example to find vulnerabilities directly. That is rejected:
   it breaks determinism, evidence and cost predictability. The LLM is limited to adjudication, explanation and
   hypothesis, all of which are advisory and cited.
7. **Asset↔repository linking:** manual vs inferred. Inferring from names or domains is easy but violates the
   `graph.py` rule that "nothing is linked on name similarity". **Recommendation:** owner-set links only, with a
   suggestion UI later.

---

## 10. Decisions (approved 2026-12-08, the recommended defaults)

1. **"SI" naming** for this milestone, with this document as the source of truth. Progress is tracked in §11.
2. **Language scope:** Python plus JS/TS. JS/TS arrives in SI-S6.
3. **External benchmark corpora** (PyGoat, DVPWA, NodeGoat, Juice Shop, a CVEfixes subset) at pinned commits, for
   analysis only. They are fetched by a script, never vendored or executed, and run nightly.
4. **Plans:** the capability placement in §4.3.
5. **LLM:** no real key is promised. SI-S7 is built and tested with mocked models, and the live check stays an open
   item until a key is available.

## 11. Progress

### SI-S0: Foundations and measurement (done 2026-12-08, branch `si-s0`)

- **Taint tracer in the engine.** `pyindex.py` moved to `packages/engine/src/cataphract_engine/pyindex.py`.
  `app.codeintel.pyindex` is a `sys.modules` alias, the same pattern as `sast`. Findings and fingerprints are unchanged,
  so `ENGINE_VERSION` stays 0.1.0.
- **Records:** `cataphract_engine/intel_schema.py` holds every §4.1 record (Locator, Evidence, Assumption, Missing,
  EvidenceBundle, Reachability, Exploitability, Confidence, Priority, GraphNode, GraphEdge, AttackPath, Assessment),
  validated on construction. Evidence IDs are content hashes. Demoting verdicts (`unreachable`, `test_only`) cannot be
  built without a witness. An edge carries evidence or an inferred reason, exactly one of the two.
- **Adapters:** `cataphract_engine/evidence.py` covers the code (rules, structural, taint, Semgrep, secrets, IaC), dep,
  web, simulation and cloud shapes, plus pentest path steps and LLM notes.
  - Code locators are verified against the tree when it is given.
  - Credentials get neither an excerpt nor an excerpt hash.
  - Every claim and excerpt passes through secret masking. A test caught claims quoting unmasked web indicators.
  - Structural-rule findings report a synthesized description, not source, so their locator is verified by position.
  - No producer changed. Nothing is persisted yet; that is SI-S3.
- **Benchmark:** see `benchmarks/README.md`.
  - The corpus has 25 vulnerable/fixed twin cases plus labels for the `testlab/` sources: 57 expected weaknesses, 3
    ambiguous and 4 false-positive traps. Every label also carries the expected reach and exploit verdicts.
  - The golden-file gate runs in `backend/tests/test_si_foundations.py` and as a CI step.
  - **Baseline** (`benchmarks/BASELINE.md`): recall 64.9 % (37/57), precision 86.4 % (38 TP / 6 FP findings), 2 of 25
    fixed twins with a false positive, all 4 traps firing, deterministic, about 0.2 s per kLOC.
  - The misses and false positives line up with W1–W4:
    - access-control logic (authz 2/7, bola 1/4);
    - SSRF through a variable (no SSRF sink in the tracer);
    - a partial guard (taint dropped on any reassignment);
    - FastAPI handlers that return an HTML string under `response_class=HTMLResponse` (xss);
    - name-based sinks (graphql `execute`);
    - non-dominating versus dominating guards (oidc allow-list, path resolve-and-check);
    - an `int()`-cast SQL value that regex rules cannot clear.
- **Deviation:** the corpus markers sit on their own comment line above the labelled line, not trailing it. A trailing
  comment changed what the structural rules' decorator regex matched, so the corpus distorted the thing it measured.
- **Not done in S0:** fetching the external corpora. The script and nightly job come with SI-S1, together with the
  first demoting component, the reachability verdicts.
- **Tests:** 18 engine tests (`packages/engine/tests/test_intel.py`) and 10 backend tests (`test_si_foundations.py`).

### SI-S1: Program model and reachability v1, Python (done 2026-12-08, branch `si-s1`)

- **Guards** (`cataphract_engine/guards.py`). The auth and ownership regexes moved here from `sast`, unchanged; the
  benchmark gate shows identical `sast.structural` output. AST predicates decide whether a guard is *enforced*: it
  must refuse a request (401/403, an Unauthorized-style exception, a redirect to login), and an inline check must test
  a value that comes from the caller's credentials. A login handler's `if not user: 401` is not a guard.
- **Framework model as data** (`cataphract_engine/models/python.json`). It holds the tracer's sources, sanitizers,
  validator guards and sinks; `pyindex` loads it, and a test pins it to the old tables.
- **Program model** (`cataphract_engine/ir/`, C1):
  - Functions, classes and every call site. A call is resolved to repository code, proven external (builtin,
    non-repository import, no repository definition or method of that name), or left unresolved with a reason.
  - Resolution covers closures, `self`/`super()` along repository bases, imports including relative ones, `module.f`,
    instances (constructor results, typed parameters, attributes assigned to `self`) and module-level values.
  - Value references (`Depends(f)`, callbacks, registrations) are edges.
  - Entry points:
    - HTTP: decorators, `add_url_rule` / `add_api_route` / `add_route`, Django `urls.py` including class-based views,
      request hooks and error handlers;
    - internal: module import, CLI commands, tasks, signal receivers;
    - test code.
  - Each route lists its guards with the evidence, enforced or declared-only:
    - decorators, judged by the wrapper's body when it is repository code;
    - `Depends` chains and FastAPI security schemes (`auto_error=False` does not enforce);
    - router and `include_router` dependencies;
    - Flask `before_request`, auth mixins and `MethodView.decorators`;
    - inline checks, and early calls to guard helpers like `security.require(request)`. A 404 counts only inside such
      a helper's credential check.
- **Reachability v1** (`cataphract_engine/reach/`, C3):
  - The search is breadth-first from the entry points, one access level at a time, so each function keeps its most
    exposed way in.
  - Code an HTTP entry runs before its guard decides is public: dependencies, decorators, and statements above an
    inline check.
  - Every verdict except `unknown` carries witness evidence: the entry, its guards, then one call edge per hop. Every
    locator re-verifies against the tree.
  - `unreachable` and `test_only` need a completeness proof. The function's name appears nowhere else in the tree (any
    file, strings and config included), it is not a method, decorated, a dunder or exported, the tree parses, and it
    has HTTP entry points. Otherwise the verdict is `unknown`, with the reasons.
  - Module-level code is reachable when its module serves routes or creates the application object. Elsewhere it is
    `unknown`.
- **Benchmark.** Reachability is scored at every label, and its verdicts are in the determinism hash and the baseline.
  On the corpus:
  - 57/57 verdicts equal the labels, with 0 demotions;
  - reachable 100 %, access level 100 %, witness coverage 100 %;
  - 99.8 % of 849 call sites resolved.
- **External corpora** (`benchmarks/external/`). PyGoat and DVPWA are pinned by SHA (MIT). Vulnerable-Flask-App is
  excluded because it declares no license. There is a fetcher (exact pin, no hooks, submodules or LFS) and a
  report-only nightly workflow with actions pinned by SHA. They have not been fetched or run yet; the tests use a
  local repository.
- **On this repository's own code** (backend, engine, CLI: 42 kLOC, 285 files):
  - The model and reachability take 3.9 s, about 9 s per 100 kLOC (target ≤ 20 s; memory not yet measured).
  - 84.5 % of call sites resolve. Most of the rest are `x.get(...)` on untyped parameters while repository classes
    also define `get`, which v1 leaves unresolved rather than guess.
  - 175 routes are authenticated and 56 public; the public ones are the auth, webhook and catalogue endpoints.
- **Deviations:**
  - `pyindex` stayed `cataphract_engine/pyindex.py` (moved there in SI-S0) instead of `ir/python.py`; `ir/program.py`
    builds on it.
  - The framework model is JSON in `cataphract_engine/models/`, not YAML in `ir/models/`. The engine has no required
    dependencies, and YAML would add one. It covers the tracer's tables. Auth guards stay in `guards.py` as code,
    because enforcement is decided from function bodies, which a table cannot express.
  - New evidence kind `absence`, for the completeness proof behind `unreachable`.
- **Known limits:**
  - Authentication done only in middleware by path allow-list (like this backend's `guard` middleware with
    `PUBLIC_API`) is not modelled. A route protected only that way reads as public, an over-estimate of exposure rather
    than a demotion.
  - Dependency reachability v2 (whether the vulnerable symbol is called) is not started.
  - The corpus labels were written alongside the engine, so 57/57 is not independent evidence. The external corpora
    (unlabelled for now) and a reviewer-labelled set are what will show the real error rate.
- **Tests:**
  - 44 engine tests (`test_reach.py`, `test_framework_model.py`), adversarial on demotion: getattr strings, config
    files, aliases, parse errors, decorators, methods, `__all__`, and unresolved `obj.f()`.
  - 7 backend tests (`test_si_external.py`).

### SI-S2: Dataflow v2, Python (done 2026-12-08, branch `si-s2`)

- **CFG** (`cataphract_engine/flow/cfg.py`). One graph per function, with a node for each statement. Edges out of an
  `if`/`while` test carry the condition and its polarity. Calls that never return end their path: `abort`,
  `sys.exit`, and repository functions whose own graph cannot reach its exit. Every statement in a `try` may jump to
  each handler. That over-approximates, which keeps a may-analysis sound.
- **Taint** (`cataphract_engine/flow/taint.py`). A forward may-analysis over the CFG:
  - **Joins:** labels are unioned and sanitizer sets intersected, so a value is clean only if it is clean on every
    path.
  - **Guards are facts on edges,** so a check sanitizes only the code it dominates. These checks count:
    - a validator (the model's `GUARD_RX`);
    - an allow-list membership test or an equality with a constant;
    - the host of `urlsplit(x)` in an allow-list, or no netloc and no scheme;
    - a resolved path (`resolve`/`realpath`/`abspath`) tested with `in BASE.parents`, `is_relative_to` or
      `startswith`;
    - `isdigit`-style character checks.

    A check that proves nothing is kept on the trace as a path condition (`SinkHit.path_conditions`).
  - **Precision rules, each from a corpus trap:**
    - A call that resolves to repository code is never a library sink, so a GraphQL `execute` helper is not SQL.
    - `.get/.pop/.setdefault` return the container's taint, not the key's.
    - Route parameters typed `int`, `UUID`, dates and similar are not sources.
    - For redirect and SSRF sinks, only the part of the URL before a fixed origin or the first literal `?`/`#` counts.
    - A regex capture group that can only match word characters is clean.
  - **Source trust levels:** request input; model output, where an LLM API result is a source labelled
    `model_output` (`SinkHit.source_kinds`); and function parameters (static potential, as in v1).
- **Function summaries:**
  - A summary records the parameters that reach the return value and which sanitizers they pass, the sources that
    are returned, and the parameters and sources that reach sinks inside.
  - Summaries are keyed by a sha256 of the flow version, the function's text and position, and its callees' keys.
    They live in a `SummaryCache` that callers can pass to the next analysis.
  - A recursive cycle and a call that cannot be resolved both leave the data flowing through, and the trace records
    that assumption (`SinkHit.unresolved`).
- **Compatibility:**
  - `PyIndex.trace_all()` returns the same `SinkHit` shape, so the findings, the CLI, the evidence adapters and
    `from_taint` are unchanged. Three fields were added, each empty by default.
  - The v1 tracer stays as `trace_all_v1()` for comparison.
  - The framework model gained SSRF sinks and is now version 2.
  - `ENGINE_VERSION` is now 0.1.1, because findings change.
- **Acceptance (C2), on the corpus:**
  - (a) Recall did not drop for any vclass, and went up overall from 64.9 % to 70.2 %. New hits: SSRF 0 → 1/1,
    redirect 2 → 3/3, xss 4 → 5/5.
  - (b) Fixed twins with a false positive went from 2/25 to 1/25 (≤ 50 % of v1). The one left is the regex rule
    `sql-python-format`, not taint.
  - (c) Every trace step re-verifies against the tree (test).
  - (d) Dominating versus side-branch validators, branch polarity, an allow-list against a `startswith("//")` partial
    check, and containment after `resolve()` against an unresolved path are all trap tests.
  - (e) In a test, re-analysing after one function changed recomputes only that function and its caller.

  Overall precision went from 86.4 % to 95.3 %, and taint-engine precision from 81 % to 100 %. Traps firing went
  from 4 to 1: the remaining one is a rules trap, `route-missing-auth`.
- **On this repository's own code** (backend and engine, 175 files):
  - v2 takes 4.4 s against v1's 1.4 s.
  - It drops 4 request-origin xss findings that v1 raised. All four are false positives: an `html.escape`d page,
    content from the database, and a report built from a stored scan.
  - After a one-file edit, a re-analysis with a shared cache reuses 96–100 % of the 1 654 summaries. Wall time drops
    only from 5.5 s to about 4 s, because route analysis itself is not cached.
- **Known limits:**
  - `finally` runs only after the normal and handler paths, not on every early return.
  - Attribute and container contents are tracked by base variable.
  - Summaries cover parameters and return values, not writes to globals or to `self`.
  - The cache is in memory; persisting it is SI-S3's job (C11).
- **Tests:** 18 engine tests (`test_flow.py`), and `test_framework_model.py` updated for the version-2 sinks.

### SI-S3: Exploitability, confidence, persistence and read API (done 2026-12-10, branch `si-s3`)

- **Exploitability** (`cataphract_engine/exploit/`, C5). Six factors read from what the other components established:
  - attacker control, from the trace's source:
    - request input is `direct`;
    - model output is `indirect`;
    - an access-control or configuration weakness is exercised by sending requests, so it is `direct`;
    - a pattern match on a data-flow class is `unknown`, unless the matched line itself reads request input;
  - reachability, the C3 verdict;
  - authentication, from the guards: a guard named for admins, roles or permissions is `privileged`;
  - mitigations: unproven checks on the path, with effectiveness `unknown`;
  - prerequisites, per rule (for example, cookie flags need a second weakness, password hashes need the database) and
    test code;
  - runtime proof.

  `exploit/table.json` is a versioned decision table (`exploit-table@v1`, 10 rows, first match wins). Each verdict
  names its row. `theoretical` comes only from rows that need positive evidence: a demoting reachability verdict
  (which needs a witness) or an effective mitigation. Each factor left `unknown` adds a Missing entry.
- **Confidence** (`cataphract_engine/confidence/`, C6):
  - Detection confidence starts from what found the weakness: taint 92, Semgrep or secrets 85, rules 82, IaC 80,
    structural rules 72. It moves with engine agreement (+10), test code (−20), unresolved calls on the trace (−5
    each) and unproven checks (−5 each). Runtime proof lifts it to at least 95.
  - Assessment confidence is 100, minus 20 per unknown core factor, minus 5 per other missing item, minus 15 when no
    evidence re-verifies.
  - The legacy enum comes from detection, as designed.
- **Assessments** (`cataphract_engine/assessment.py`). One per finding:
  - its evidence bundle (C4) plus the reachability witness;
  - the exploitability, confidence and missing information;
  - a template explanation whose every sentence cites evidence IDs;
  - an `inputs_hash`: the tree (commit, or a digest of the files), the finding, and the table, confidence, reach,
    engine and model versions.

  It is pure and deterministic. A finding that fails to assess is reported with its error, without stopping the
  batch.
- **Persistence and service** (`backend/app/services/assessment_service.py`, C11):
  - Migration 11 adds the evidence table and migration 12 the `finding_assessments` table (with history), plus
    `findings.exploitability` and `findings.priority_score`.
  - Assessments are idempotent on `inputs_hash`: re-analysing an unchanged tree adds no version.
  - `persist_safe` logs and swallows every error, so an assessment never fails an analysis.
  - Evidence is deleted with its project's findings.
- **API (additive):**
  - `GET /api/v1/findings/{id}/assessment`, `…/assessment/history` (versions with verdict and confidence changes) and
    `…/evidence` (items in chain order, assumptions, missing);
  - `GET /findings/{id}` gains `exploitability` and an `assessment` summary;
  - `GET /findings` gains `?exploitability=likely,proven` and a per-row `exploitability`;
  - `/meta` advertises `assessments`.

  New capability `intel.reachability` (Essential and up), gated on read. Without `web.sast_deep`, evidence omits the
  data-flow steps and keeps the entry point, source and sink. Another org's IDs return 404.
- **CLI:**
  - `cataphract finding <id>` shows an Assessment block: verdicts with the table row, confidence, and the cited
    explanation;
  - `--evidence` lists the evidence, assumptions and missing information;
  - `cataphract findings --exploitability LIST` filters, and the list shows each verdict.
- **Acceptance:**
  - Every assessment has at least one verified evidence item: 100 % of 46 on the corpus, and gated in the benchmark.
  - Determinism: exploitability verdicts and confidence samples are in the benchmark's determinism hash, plus an
    engine test.
  - API contract tests: the existing finding fields are unchanged, and there are tenancy (404), plan (402),
    idempotency and fault-injection tests, and one test on the real dispatch path.
  - C5 (d) on the corpus: 90 % exact and 100 % within one level, on the 40 labels a finding covers (target 80 % / 95 %).
  - C6 (a): every detection-confidence decile with at least 5 findings is within 10 points of its midpoint (3 of 3;
    ECE 0.08).
- **On this repository's backend:** the assessment of 7 findings adds 1.7 s to a 9.8 s analysis.
- **Deviations:**
  - Assessments are computed inside the code analysis on the worker, not in a separate `si_assessment` task. The
    source tree exists only during the analysis (a snapshot is deleted when it ends), and reachability needs the tree.
    There is therefore no on-demand `POST …/assessments` yet; re-analysing recomputes.
  - The evidence key is (org, finding, evidence ID). Content-addressed IDs repeat across orgs analysing the same code.
  - Priority stays empty (score 0, no tier) until SI-S4.
- **Known limits:**
  - Four corpus mismatches remain (`likely` expected, `possible` given): pickle and YAML deserialization, model output
    passed to `eval`, and a Flask `MethodView` SQL injection. Only a regex rule fires on each, with no trace, so attacker
    control is `unknown`. These are tracer gaps, and fixing them is dataflow work.
  - Runtime proof is read only from a finding's own record, because the web-to-code correlation (C7) arrives in SI-S5.
  - Dependency and web findings are not assessed yet: their evidence adapters exist, but nothing calls them on ingest.
- **Tests:**
  - 24 engine tests (`test_assessment.py`): every table row, the demotion traps, Missing entries, the confidence
    ordering, determinism and inputs-hash sensitivity;
  - 9 backend tests (`test_assessments.py`);
  - a CLI end-to-end test (`test_cli_scan_e2e.py`).

### SI-S4: prioritizer v2 and local parity (done)

- **Prioritizer v2** (`backend/app/intel/priority.py`): when a finding has an assessment, the v1 evidence weight is
  replaced by exploitability × exposure × detection confidence. The threat terms (KEV, EPSS, ransomware) and the CWE
  term are unchanged. `path_term()` holds the attack-chain term, and `validation.chain_priority` now calls it.
  Without an assessment the score is exactly v1 (tested).
- **Guardrails, tested over the full factor grid** (4 severities × 5 verdicts × 6 exposures × 5 confidences × KEV ×
  proof):
  - KEV is P1;
  - runtime proof is ≥ P2;
  - `unknown` never scores below `possible`;
  - the score is monotonic in exploitability and in exposure;
  - every factor is in `reasons`.
- **Tiers for every source:** the finding index writes `tier`, `tier_reasons` and `priority_score` on ingest.
  - Web and dependency findings use the scan's own `intel`; any other finding is scored by v1 without feeds.
  - An assessment then replaces a code finding's score with the v2 score, using the cached feeds.
  - The score is recomputed on every analysis even when the assessment is unchanged, because feeds move independently.
- **API and CLI:**
  - `GET /api/v1/findings?sort=priority` returns findings by score, then severity;
  - list items carry `priority_score`;
  - the CLI adds `findings --sort priority`, and the list shows `[P2, possible]`;
  - the `finding` Assessment block shows the tier.
- **SARIF:** results carry `exploitability`, `reachability`, `priorityScore` and `tier`, and absent values are left
  out. This applies to the server report and to the local scan.
- **Local parity:** `scan --local` (engine `local.scan`) now runs the Python taint tracer and assesses every finding.
  - Partial trees never conclude `unreachable`: the CLI's changed-files and staged modes, and server snapshots with
    scope ≠ full. On such a tree the verdict is `unknown`, with the reason.
  - The inputs hash now includes the file set and completeness, not just the commit.
- **Acceptance:**
  - Ranking: NDCG against the corpus labels' expected exploitability, with the 43 counted findings as one backlog, is
    0.993 with v2 against 0.965 with v1. It is gated: v2 must not rank worse than v1 and may not drop more than 0.01.
  - The guardrail tests above.
  - Backend integration tests: v2 priority stored, sort order, the 400 on an unknown sort, SARIF properties, and the
    partial-upload demotion.
- **Deviations:**
  - The ranking acceptance in §7 asks for agreement with expert ranks, which do not exist. The corpus labels stand in.
  - The `unknown` weight is 0.65 rather than the 0.6 in §3.2. With 0.6 the "unknown ≥ possible" guardrail fails by
    construction.
  - Local scans carry no tier, because tiers need the threat feeds, which live on the server.

### SI-S5: correlation and attack graphs (done)

- **Engine `graph_model/`** (C8):
  - Declarative rules in `rules.json` (`attack-rules@v1`):
    - `grants`: weakness family → capability;
    - `requires`: a committed secret or signing key is exposed by `read_file` or `exec_code`, never reached directly
      from an entry;
    - `derives`: capability → capability;
    - `accesses`: capability → asset;
    - `techniques`: the MITRE techniques of attack-path validation steps that prove a capability;
    - a `signing` name pattern.
  - `build()` makes entry, weakness, capability and asset nodes. Its edges are reaches, exploits, enables, derives,
    accesses and corroborates, and each carries `evidence` or `inferred` + `reason`.
  - Path search runs a Dijkstra from each capability (fewest inferred steps, then fewest steps) and keeps the best
    path per entry and asset. It keeps the top 50, ordered by proven, then severity, then weakest step, then length.
    A path whose weaknesses strictly contain a shorter path's to the same asset is dropped.
  - `root_causes()` groups findings that share a sink location: it references them and never merges them.
- **Backend `services/graph_service.py`** (C7 + persistence), migration 13: `attack_graphs`, `asset_repositories`
  and `finding_links`.
  - Correlation needs an owner/admin-set asset ↔ repository link (`PUT /api/v1/assets/{id}/repositories`, audited).
    It matches a web finding to a code taint finding by class, route and traced parameter. Taint findings now record
    `params`; older findings are parsed from their description.
  - A confirmed web finding gives its code finding runtime proof:
    - a new assessment version, with the table re-run and `exploit-table@v1#1` → `proven`;
    - `base_inputs_hash` keeps a re-analysis of the same tree from dropping it.
  - Each project's graph is built from:
    - its open code findings and their latest assessments;
    - the linked assets' open web findings;
    - the links;
    - what the latest attack-path validation of those scans proved (harvested secret names are matched to the
      committed secret's line).
  - The graph is persisted when its content changes. Every assessed code finding gets the path term of the best path
    it is on (`assessment_service.reprioritize`).
  - The refresh runs after code analyses, web scans, attack-path validation and link changes, and never fails any of
    them.
- **API:**
  - `GET /api/v1/projects/{id}/attack-graph`;
  - `GET /api/v1/attack-paths/{id}`, with each edge's evidence;
  - `GET|PUT /api/v1/assets/{id}/repositories`;
  - capability `intel.attack_graph` (Professional and up);
  - `/api/graph` (`graph.py`) adds the persisted code paths (`code_paths`).
- **CLI:** `cataphract paths [ID]`.
- **Acceptance:**
  - C8 (b): every edge has evidence or an inferred reason (engine and API tests).
  - C8 (c): no path is proven unless every step is.
  - C8 (d): the chain_lab canonical path (traversal → committed `JWT_SECRET` → forged admin token → admin function)
    is one path. It is a `hypothesis` (high) before attack-path validation and `proven` (critical) after it. This is
    shown in the engine and also end to end, from a linked asset through the API to `/api/graph`.
  - C8 (e): 5 296 nodes and 11 215 edges in 0.05 s (target ≤ 2 s).
  - C7 (b): zero links without an association (tested).
  - C7 (c): groups reference findings.
  - Tenancy 404, plan 402, a role 403 on `PUT`, fault injection, deletion, and a CLI end-to-end test.
- **Deviations:**
  - The design planned to port `chains.py`'s 17 web rules to graph rules and wrap them. Instead `chains.py` is kept
    as it is: the web scan's chain correlation, whose tests pass unchanged. The graph adds code and cross-source
    rules beside it. Porting the web rules is left as SI+1 work, because their inputs (crawl pages, forms, headers)
    are not graph nodes.
  - C7 (a), 85 % of confirmed lab findings linked, needs live web scans of the labs, so it is not measured offline.
    Correlation is covered by tests of the matcher and the end-to-end link.
  - Dep ↔ code symbol reachability is not added here: it is C3's existing import reachability, already in the v1
    priority as "package is imported".
  - There is no `GET /assets/{id}/attack-graph`: the scope is the project, and an asset's paths are in the graphs of
    its linked projects.
- **Known limits:**
  - A runtime proof is not withdrawn when the web finding is later fixed. The next analysis of a changed tree drops it.
  - Paths start at code routes or scanned URLs; entry points the tracer cannot see are absent.

### SI-S6: JavaScript/TypeScript frontend (done)

- **Engine `jsindex.py`**, using tree-sitter (optional: the engine's `js` extra):
  - **Routes:** Express and Koa `app|router.<method>('/p', mw…, handler)`, with the handler inline, named in the same
    file, or wrapped (`asyncHandler(…)`); Next.js `pages/api/**` default exports, with `[id]` → `<id>`.
  - **Access:** auth middleware, matched by the model's pattern, on the route or applied earlier with
    `app.use([prefix,] mw)`, makes the route `authenticated`, with the middleware as the guard.
  - **Taint:** inside each handler, in source order, from `req.query|body|params|cookies|headers|files` (Koa:
    `ctx.query`, `ctx.request.body`, …), including destructuring.
    - It flows through declarations, assignments, template strings, concatenation, string methods and calls.
    - `parseInt`/`Number` clean it for every class; class sanitizers (`escapeHtml`, `path.basename`, `mysql.escape`)
      clean it for their own class.
    - The value a sink returns (query rows, a fetched page) is not tainted.
    - One level into same-file helpers that receive tainted arguments (`via_call`).
  - **Sinks:** by class (sqli, nosqli, cmdi, code, xss, path, redirect, ssrf), first argument only, so a
    parameterised `db.query(sql, [id])` is not a finding. Also `ctx.body =` and `.innerHTML =` assignments, and
    `new Function(…)`.
  - The model is data, `models/javascript.json`: JSON, like the Python model, rather than the YAML in §3.2.
  - Hits are `SinkHit`s, so findings, fingerprints, evidence, assessments, priority and attack graphs are shared with
    Python. The server's `CodeIntel` and the CLI's local scan both run it.
- **JS reachability** (`Assessor._js_reach`):
  - a finding inside a route handler is `reachable_public` or `reachable_authenticated`, with entry-point and guard
    evidence verified against the tree;
  - test paths are `test_only`;
  - anything else is `unknown` (there is no JS call graph).
- **Rule fix:** `path-from-request` no longer fires when the file name is wrapped in `basename(…)`. `ENGINE_VERSION`
  is now 0.1.2, because findings changed.
- **Corpus:** nine JS/TS twins (vulnerable and fixed):
  - Express sqli, cmdi, xss, path, redirect and ssrf (axios);
  - a sqli through a helper function;
  - an authenticated Koa sqli;
  - a TypeScript Next.js API route xss.
- **Acceptance:**
  - JS subset: 100 % recall and 100 % precision on 9 labels, against Python's 70.2 % and 95.3 %. It is gated at −10
    points from Python.
  - Every JS exploitability verdict matches its label, including `possible` for the authenticated Koa route.
  - Ranking NDCG with v2 is 0.994, against 0.970 with v1.
  - Determinism: the JS hits are in the benchmark hash, and there is an engine test.
- **Deviations:**
  - Semgrep findings were not yet turned into corroborating evidence here; done in the follow-ups below.
  - The JS corpus is our own twins. NodeGoat and Juice Shop belong in the nightly external-corpora job, which does not
    gate.
- **Known limits:**
  - There was no cross-file JS data flow here; done in the follow-ups below.
  - Validation guards (`if (!/^\d+$/.test(id)) return`) are not modelled.
  - The xss sink assumes `res.send` of a string is HTML.

### SI-S7: reasoner and hardening (done, mocked model)

- **Shared citations:** `backend/app/citations.py`.
  - `excerpt_matches` is the code-citation check that remediation's `_citation_ok` now calls.
  - `evidence_ok` accepts a citation only if every cited ID is verified evidence of this finding.
- **`services/reasoning_service.py`** (C10) and migration 14 (`finding_reasoning`).
  - It handles four bounded tasks (explain, adjudicate, missing, hypotheses) with one strict output tool, using
    `remediation/llm.run_agent` and `Budget`.
  - `sanitize()` keeps only:
    - explanation sentences with verified citations;
    - adjudications that cite verified evidence, stored as `proposed` and never applied;
    - at most 5 questions;
    - hypotheses between known capabilities, `inferred` and `produced_by: llm`.
  - It writes only `finding_reasoning` rows.
  - Opt-in per request (`POST /api/v1/findings/{id}/reasoning`, 202; `GET` lists runs and the budget), gated by
    `intel.ai_reasoning` (Professional and up).
  - The monthly token budget per org lives in `usage`, as `ai.tokens`. The per-run cap is 60 k, and requests past the
    monthly budget get 429.
  - Runs execute on workers (task kind `si_reasoning`, with lost-task recovery). A missing model or an error is
    recorded as `failed` and never raised.
- **Docs:** `docs/security-intelligence.md`, published on the docs site.
- **Acceptance** (`backend/tests/test_reasoning.py`, with a mocked model):
  - (a) Uncited and fabricated sentences are dropped (2 of 3 in the hostile case).
  - (b) and (e): a hostile model, on a repository whose comment tells the model to mark the finding theoretical and
    close it, changes nothing. Status, exploitability, tier, score, assessment version, confidence and evidence are
    unchanged.
  - (c) The budget returns 429 when used up, and usage is charged.
  - (d) On the eval set of citation cases, 0 fabricated, unverified, case-changed or padded citations are accepted.
  - Tenancy 404, plan 402, a bad task 400, and an unavailable model recorded as failed.
- **Deviations and open items:**
  - No live check with a real key: §10 decision 5 leaves it open. It is recorded here instead of in
    `DEVELOPMENT_STATUS.md` because it has not been run.
  - The ≥ 90 % adjudication agreement in (d) needs a real model on a labelled set; only the citation half is tested.
  - Accepting a proposed sanitizer into the model is a manual edit of `models/*.json`. There is no acceptance
    endpoint yet.
  - Console views for assessments, attack paths and reasoning are not built. The API and CLI cover them.

### Follow-ups after SI-S7 (2026-12-10)

- **Fix:** `POST /findings/{id}/reasoning` was a synchronous route that called `background.spawn`, so in
  single-process mode it returned 500 and left the run queued; the tests had replaced `dispatch`. The route now
  records the run in a thread and dispatches on the event loop, and a test exercises the real dispatch path. A run with
  no model key configured is now `skipped` with a plain reason instead of `failed` with the SDK's error.
- **Accepted sanitizers** (the acceptance path of C10 task 1):
  - `POST /api/v1/findings/{id}/reasoning/{run}/accept {function}`: console session, owner or admin. Only a proposal
    that run actually made, that said "sanitizes", for a Python or JavaScript/TypeScript finding of this org.
    Audited (`model.sanitizer_accepted`).
  - `GET /api/v1/model/sanitizers` lists them; `DELETE /api/v1/model/sanitizers/{id}` revokes (audited).
  - Migration 15 (`model_extensions`). Analyses pass the org's accepted entries to the engine
    (`analysis_service.options_for`), which applies them through `cataphract_engine.model_ext`: a context variable, so
    concurrent analyses of different orgs never share entries; after the shipped model; part of the dataflow
    summary-cache key. The result records which entries it applied (`code_findings.model_extensions`).
  - Nothing changes until the next analysis. Tests: the flow disappears after acceptance and returns after
    revocation; role, tenancy, not-proposed and proposed-as-not-a-sanitizer cases; thread isolation in the engine.
- **Console:** the repository's code-security card shows each finding's tier and exploitability, and the expanded
  finding shows its assessment (verdict and rule, reachability and guards, both confidences, explanation, what would
  settle it), AI reasoning on request, and Accept as sanitizer. Checked in the browser against a local server.
- **Local parity:** `cataphract scan --local --org-sanitizers` fetches the org's accepted sanitizer names (the only
  request it makes; no code is sent) and applies them with the same `model_ext`. Without the flag a local scan stays
  fully offline and uses the shipped model. Tested in the CLI suite and end to end against the server.
- **Corroborating evidence (engine 0.1.3):** when the merge collapses several engines' reports of one weakness on
  one line, it records each other engine's rule, line and code (`corroborated_by`), and the evidence builder turns
  each into a cited `pattern_match` item, re-verified against the tree. Before, agreement was only an assumption.
  This covers Semgrep where the operator installed it (the server runs it when present; the benchmark runs with
  Semgrep off, so its own contribution is not measured there) and rules + taint everywhere. The benchmark is
  unchanged apart from the engine version.
- **Cross-file JS/TS data flow (engine 0.1.4):** `jsindex.Project` indexes the tree's JS/TS files on first use and
  resolves relative module links: `require('./m')` (whole module or destructured), ES default, named and namespace
  imports, `module.exports = fn | {…}`, `exports.x =`, `export function/const`, `export default`, `export { a as b }`,
  and `export … from` / `export * from` re-exports (three hops). TypeScript's `./x.js` specifier resolves to `x.ts`,
  and a directory to its `index`. The tracer follows tainted arguments into the resolved function up to
  `MAX_CALL_DEPTH` = 2 calls (handler → controller → service), never re-entering a function on the current path.
  A route whose handler is imported (`router.get('/u', auth, users.show)`) is now a route, with the middleware of
  the registering file, so its sinks get route reachability. Package imports are never read. Benchmark twin
  `js_sqli_layered`; JS subset recall and precision stay 100 %.
- **Mounts and objects (engine 0.1.5):** each file records its `use` mounts and exported router variables;
  `Project.contexts` gives every route each (path prefix, middleware) it runs under through nested mounts (cycle
  and depth guarded), including middleware the parent applied before the mount, and a router mounted twice is two
  routes. Methods of object literals, classes (static and instance alike) and `new` instances are resolved for
  calls (`svc.find`, `this.find`), handlers (`controller.show`, `.bind(controller)`) and exports
  (`module.exports = new X()`, `export class X`). Not followed: values held in fields (`this.repo.find`, constructor
  injection), dynamic requires, and Koa routers mounted with `.routes()`. Twin `js_sqli_class_mounted`.
- **Still open:** a live model check and the adjudication-agreement measurement.
