# Advanced Attack Simulation Engine — Architecture & Roadmap

Branch: `attack-simulation-engine` (cut from `post-merge-audit-fixes`, so the tenant/scope
hardening from that branch is included). Do not merge or deploy without approval.

This milestone adds an **attack simulation layer** on top of the existing scan pipeline. It does
not create a new product, dashboard, or agent swarm that "thinks out loud". Every agent in it
drives the *real* scanning primitives Cataphract already has (`SafeClient`, the crawler, the
modules, `apisec`, `pentest`) and returns structured, evidence-backed results. AI-generated
hypotheses are kept strictly separate from confirmed findings.

---

## 1. Inspection findings (what already exists)

### Scan pipeline — `orchestrator.py` `Scan._run`
1. Validate + SSRF-pin the target (`net.validate_url`), fingerprint.
2. Crawl (`crawler.SiteMap`): `pages` (url→Page), `forms`, `scripts`, `endpoints` (url→params),
   `param_urls`, `js_endpoints`, `robots_disallow`; `summary()` serialises all of it.
3. Modules A01..A10 run through a shared `ScanContext` (`ctx.get/send/add/probe`, `ctx.feature(cap)`,
   `ctx.shared`, soft-404 baseline).
4. Optional Nuclei, then headless browser (`browser.py`) — surface discovery + proven DOM XSS.
5. `_validate`: `validation.reproduce` replays indicator findings, then `controls.build` records
   control effectiveness into `extra["controls"]`.
6. In `finally`, **after the client is closed**: intel enrichment, then `chains.correlate`
   (static, request-free) gated on `web.attack_chains`.

### Reusable components
- **`net.SafeClient`** — budgeted (`max_requests`), throttled (`delay_ms`), concurrency-capped,
  SSRF-safe (DNS pinned to validated IPs, `host_allowed`/`ip_allowed`), cookie-jar-aware. A header
  value of `None` strips that header, which lets us send the *same* request with and without a
  session — exactly what multi-identity authorization testing needs.
- **`ScanContext`** — `add()` dedupes + fingerprints findings, feeds `scan.on_finding`; `feature()`
  gates depth by plan; `shared` carries cross-module state (jwt, controls, tls).
- **`crawler.SiteMap`** — already models endpoints, params, forms, and JS-discovered endpoints.
- **`apisec.ApiTester` + `models.ApiIdentity(name, role, headers)`** — multi-identity BOLA/BFLA and
  mass assignment, but today only for spec-based (OpenAPI) APIs.
- **`pentest.AttackPathEngine`** — turns *confirmed* findings into end-to-end paths with evidence;
  read-only GET, in-scope, opt-in gating, MITRE mapping.
- **`chains.py`** — 18 `@rule` correlation functions over findings; steps carry a status
  (`confirmed`/`potential`/`hypothesis`); hypothesis-only chains capped at `high`; `validate_with`.
- **`controls.py` `build`** — maps findings to defence states (absent/weak/present/correct/bypassed/
  not_testable).

### Limitations this milestone addresses
1. **No multi-identity testing for web endpoints.** `A01-IDOR` is *potential only* ("manual
   verification with two accounts required"); `A01-AUTHZ-MATRIX` is `NOT_ASSESSABLE`. The two-/
   multi-identity logic exists only in `apisec`, only for spec APIs.
2. **No application-level model.** Findings and the sitemap are flat lists. Nothing represents the
   relationships between endpoints, roles, resources, auth mechanisms and trust boundaries, so there
   is nothing to reason over when choosing *which* attack to try.
3. **Correlation is static.** `chains.correlate` runs after the client is closed and sends no
   requests, so a hypothesis it raises ("a role field may be mass-assignable") can never be probed
   and confirmed within the same scan.
4. **Pentest only re-exploits what a module already proved.** It cannot discover a new
   authorization gap; it validates existing confirmations.

---

## 2. Design

New package **`backend/app/simulation/`**, invoked inside `_run` **after `_validate` while the
client is still open**, gated on new capabilities. It never mocks: every confirmation comes from a
real HTTP exchange recorded as evidence.

```
simulation/
  model.py        ApplicationModel: surface, roles, resources, auth mechanisms, trust boundaries
  hypotheses.py   Hypothesis objects (precondition, rationale, priority, source)
  probes.py       deterministic, read-only probes -> Outcome(confirmed|refuted|inconclusive, evidence)
  planner.py      priority queue; runs probes within budget; results update the model
  paths.py        graph search entry->goal; scores impact x evidence x exposure
  agents.py       agent interface + recon/authz/api/code/validation agents
  regression.py   replay confirmed probe recipes for regression testing
  engine.py       Simulation: orchestrates the above; writes SIM-* findings + extra["simulation"]
```

### 2.1 ApplicationModel (`model.py`)
Built from the crawl, findings, controls, configured identities, and observed JWT claims.
- **Surface**: endpoints become *route templates* (`/orders/{id}`) with methods, params, whether a
  form is state-changing, and observed status per identity.
- **Roles**: derived from the configured `identities` (anon, user, admin, …) plus any role claim
  seen in a JWT/cookie.
- **Resources**: object-ish endpoints with an id param (candidate IDOR targets).
- **Auth mechanisms**: cookie / bearer / JWT, from `ctx.shared` and response headers.
- **Trust boundaries**: anon↔authenticated, user↔admin, origin↔third-party, app↔internal.

The model is **passive** — building it sends no new requests. It is the always-available
`web.attack_surface_map` capability.

### 2.2 Hypotheses (`hypotheses.py`)
A `Hypothesis` has: `kind`, `target` (route/param/boundary), `precondition`, `rationale`,
`priority`, and `source` — `deterministic` (derived from model facts) or `llm` (optional, and
**never** promotable to confirmed on its own). Hypotheses are what the engine reasons over; they are
not findings.

### 2.3 Probes (`probes.py`)
Deterministic, **read-only (GET/HEAD)** probes through `SafeClient`, each bounded by the scan budget,
rate and timeout and restricted to the scanned origin. Each returns an `Outcome`:
`confirmed` / `refuted` / `inconclusive`, with the request/response pair as evidence. Core probes:
- **unauth access**: fetch a route that required auth, with the session header stripped → confirmed
  if the anon response matches the authenticated one (upgrades `A01-ADMIN-EXPOSED`/`A01-API-UNAUTH`).
- **cross-identity object access (IDOR)**: with identity A, read an object id that belongs to
  identity B; confirmed only when A receives B's data (B's id/marker present). This is what turns
  `A01-IDOR` from *potential* into **confirmed**, and `A01-AUTHZ-MATRIX` from *not assessable* into a
  real result.
- **vertical escalation**: a user identity reaching an admin-only route.
Writes (role tampering, mass-assignment of a role field) remain **opt-in** and reuse the existing
`submit_forms`/apisec write gating; they are never run by default.

### 2.4 Planner (`planner.py`)
A priority queue of hypotheses. Highest-priority, precondition-met hypothesis is probed first; the
outcome updates the model (confirmed access can unlock a follow-up hypothesis, e.g. confirmed unauth
admin page → test its state-changing actions). Bounded by a dedicated request sub-budget so the
simulation can never starve or overrun the scan.

### 2.5 Attack paths (`paths.py`)
Graph search from entry points (internet / anonymous) to goals (admin function, bulk data, account
takeover), scoring `impact × evidence × exposure`. Confirmed and hypothesis steps are kept in
separate fields so a path is never presented as proven when a link is only hypothesised. This feeds
the existing chains/pentest UI rather than a new one.

### 2.6 Agents (`agents.py`)
Extensible interface — two methods, no free-text generation:
```python
class Agent:
    name: str
    def propose(self, model) -> list[Hypothesis]: ...
    async def execute(self, hypothesis, tools) -> Outcome: ...
```
Agents: **recon** (populates/extends the model), **authz** (unauth + cross-identity + vertical),
**api** (delegates to `apisec` for discovered API routes), **code** (matches repo SAST
`MISSING_AUTH`/`BOLA`-style findings to live routes to prioritise probes — correlation only),
**validation** (delegates to `pentest` to chain confirmed primitives), **remediation** (maps
confirmed SIM findings to the existing remediation guidance). Each uses real tools; the registry is
open for specialised agents later.

### 2.7 Findings
New `SIM-*` check ids, all with proper CVSS/CWE and evidence:
`SIM-UNAUTH-ACCESS`, `SIM-IDOR-CONFIRMED`, `SIM-PRIV-ESC-VERTICAL`, `SIM-ROLE-TAMPER` (opt-in).
They **upgrade** rather than duplicate: when a SIM probe confirms an `A01-IDOR` indicator, the
engine raises that finding to `confirmed` with the probe evidence instead of emitting a parallel
finding. Confirmed SIM ids are added to the relevant `chains.py` rules.

### 2.8 Safety (non-negotiable, reuses existing controls)
- **Scope**: origin-pinned `SafeClient`; probes refuse any off-origin URL.
- **Budget / rate / timeout**: a dedicated sub-budget carved from `client.max`, the scan's
  `delay_ms` throttle, per-probe timeout.
- **Read-only by default**: only GET/HEAD; any write is behind the existing opt-ins.
- **Audit**: every probe logged through `scan.log`; config redacted via `redacted()`.
- **Controlled targets**: developed and tested only against the local labs (new `sim_lab`).

### 2.9 Config & catalog
- `ScanConfig.identities: list[ApiIdentity]` (reuse the model, max 5) for web multi-identity testing;
  masked in `redacted()`.
- Catalog: **`web.attack_surface_map`** (Free — passive model) and **`web.attack_simulation`**
  (Professional — active probes + regression). `with_new_capabilities` back-fills saved catalogs.
- Gating via `ctx.feature(cap)` + `scan.meta["features"]`, exactly like `attack_chains`.

---

## 3. Roadmap (incremental, each phase tested before the next)

- **P1 — Model.** `model.py` + `web.attack_surface_map` capability + unit tests. Passive; no new
  requests. Surface/roles/resources/boundaries in `extra["simulation"]["model"]`.
- **P2 — Probes + planner.** `hypotheses.py`, `probes.py`, `planner.py`, `engine.py`; wire into
  `_run` after `_validate`; `web.attack_simulation` capability; `ScanConfig.identities`. SIM
  findings + finding upgrades. Tests against `sim_lab`.
- **P3 — Paths + agents.** `paths.py`, `agents.py` (recon/authz/api/code/validation), chains rules
  for SIM ids, pentest hand-off. Tests.
- **P4 — Regression.** `regression.py` replay of confirmed recipes; regression test harness.
- **P5 — Surface it.** Console "Attack simulation" tab (reuse assurance.js patterns), HTML report
  section, `docs/attack-simulation.md`, site page, catalog copy, CHANGELOG + DEVELOPMENT_STATUS.
- **P6 — Full verification.** `sim_lab` (vulnerable + hardened twins to rule out false positives),
  full pytest on SQLite + PostgreSQL, e2e. Commit to this branch. No merge/deploy.

### Quality gates
No mocked results, no fabricated confirmations, no hardcoded outcomes. A confirmation requires a
recorded real request/response. Hypothetical and confirmed are distinct in data and UI. Regression
tests make confirmations reproducible.
