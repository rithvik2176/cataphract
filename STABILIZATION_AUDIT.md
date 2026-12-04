# Cataphract: post-upgrade stabilization audit

**Audited:** `origin/main` at `7c6f19e` (PRs #1 security engine, #2 audit fixes, #3 attack simulation), 2026-12-03.
**Method:** code review of the areas listed in the brief, the full test suite on SQLite and PostgreSQL, the end-to-end
feature script against the local vulnerable lab, and targeted reproductions against local, controlled apps only.
Nothing was deployed, pushed or merged, and no code was changed. This report is the only new file.

Baseline: `PRODUCTION_READINESS_AUDIT.md` (same day). Its open items were re-checked against main and are carried
forward below where still open; everything else here is new.

## Fix status (branch `stabilization-fixes`, not pushed)

| Item | Status |
|---|---|
| P0-1 credentials forwarded across origins | **Fixed:** `SafeClient.credentialed()` applies on every hop. Test: real two-host redirect plus the origin rules. |
| P0-2 simulation false positives (a, b, c) | **Fixed:** every confirmation needs a contrast; ownership comes from per-identity recon. All three reproductions are now negative tests, and `sim_lab` has false-positive traps. |
| P1-1 duplicate on upgrade | **Fixed** (test asserts exactly one finding) |
| P1-2 false "fixed" on retest | **Fixed:** identities are never replayed; `SIM-*` retests are refused (400) |
| P2-2 silent skip on spent budget | **Fixed** along the way (`skipped` and `notes` in the result, shown in the console) |
| P2-10 probes lack an origin check | **Fixed** along the way (`request_as` refuses off-origin URLs) |
| Everything else | Open, as described below |

---

The remaining items (P1-3 to P1-6, P2-1, P2-3 to P2-5, P2-9, P3, L2 to L5) are fixed on `full-audit-fixes`; see
`FULL_AUDIT.md` for the fix status and what is still open.

## Verdict

**Not ready for general availability. Fit for a closed beta only after the two P0 items are fixed.**

- The standard scan path is solid and did not regress. 312/312 tests pass on SQLite and PostgreSQL. The end-to-end run
  is identical to the pre-merge baseline: 67 findings, 6/6 replayed findings reproduced, 14 controls, 8 chains, every
  export working, and cross-tenant access refused.
- **P0-1 affects every authenticated scan today.** The HTTP client forwards the customer's session headers to any host
  the target redirects to.
- **P0-2 is in the newest feature.** Attack simulation produces *confirmed* false positives in common, realistic cases.
  That breaks its central promise of "no fabricated confirmations". Exposure is limited today, because active probing
  needs identities and those can only be supplied through the REST API.
- **The test suite is green but blind to all of the issues found here.** Every P0/P1 below was reproduced with a
  20-line script, and none is covered by a test.

---

## P0 — Critical

### P0-1. Customer credentials are forwarded to third-party hosts on redirect
- **Where:** `backend/app/net.py`, `SafeClient.request`, about lines 330–342. `h.update(self.cfg.custom_headers)` runs
  on every redirect hop, whatever the hop's host. The cookie jar is checked against the host (`host ==
  self.target_host`), but custom headers are not.
- **Why it matters:**
  - On an authenticated scan, the customer's `Authorization` / `Cookie` test-session headers are sent to whatever
    host a redirect points to.
  - Triggers are common: "Sign in with Google" or `/logout` → SSO, outbound-link trackers, and **any open redirect
    on the target**, which the scanner itself looks for.
  - A third party, or an attacker who controls a redirect target, receives a live session for the customer's
    application.
  - Identity headers that callers pass through `headers=` (API-scan identities) follow the same path.
- **Reproduction (verified locally, two loopback hostnames):**
  1. Target `http://127.0.0.1:A/go` returns `302 → http://localhost:B/collect`.
  2. Make a `SafeClient` with `custom_headers={"Authorization": "Bearer T", "Cookie": "session=C"}` and request `/go`.
  3. Host B receives both `Authorization: Bearer T` and `Cookie: session=C`.
- **Fix:**
  - On every hop, apply `custom_headers` only when the hop's scheme, host and port equal the target's origin.
  - On a cross-origin hop, drop any caller-supplied `Authorization`, `Cookie` and `Proxy-Authorization` headers
    (and every custom-header key). This is what browsers and `requests` do.
  - Add a regression test using the two-host setup above.
- **Complexity:** S.

### P0-2. Attack simulation confirms access-control flaws that do not exist
All three cases below were reproduced against local apps. Each produces a `confirmed` finding, which then feeds the
critical "Broken access control confirmed by attack simulation" chain.

| Case | Result | Root cause |
|---|---|---|
| a. A deliberately public API route (`GET /api/products`), no auth flaw | `SIM-UNAUTH-ACCESS`, **high, confirmed** | `simulation/probes.py` `probe_unauth_access`: every `is_api`/`is_admin` route is assumed to be protected. "Anonymous gets the same content as alice" is exactly what a public route looks like. |
| b. A user's **own** `/dashboard` (login required, no admin identity configured) | `SIM-PRIV-ESC-VERTICAL`, **high, confirmed** | `simulation/model.py` `_ADMIN_RX` treats `dashboard`, `console`, `manage`, `internal`, `sys` and others as admin. Without an admin baseline, `probe_vertical_escalation` confirms whenever anonymous users are denied, which describes every logged-in page. |
| c. The **hardened** lab, identities `[alice, root]` (root is an admin who may read every order) | `SIM-IDOR-CONFIRMED`, **confirmed** | `simulation/agents.py` `ApiAgent` pairs `non_anon[0]` with `non_anon[1]` whatever their roles, so an admin legitimately reading a user's object is reported as IDOR. |

- **Why it matters:** confirmed false positives in a security product destroy trust in the "Exploit proven" seal.
  They violate the milestone's own rule ("no fabricated confirmations").
- **Fix:**
  - **Unauthenticated access:** confirm only with independent evidence that the route is meant to be protected. For
    example: the route was reached only through an authenticated crawl, an earlier anonymous request was denied, or
    an A01 indicator flagged it. Otherwise report a hypothesis.
  - **IDOR:** pair only identities of equal privilege, and never use an admin-role identity as the attacker. Also
    require evidence of ownership, such as the attacker's view of its *own* object differing from the owner's object.
  - **Vertical escalation:** require an admin identity baseline and a lower-privilege identity that is expected to
    be denied. Without an admin identity, emit a hypothesis only. Reduce `_ADMIN_RX` to unambiguous names (`admin`,
    `administrator`, `backoffice`, `staff`), and treat the others as a weak hint that raises priority but never
    confirms.
  - Add the three reproductions above as negative tests.
- **Interim mitigation (needs your approval, because it changes entitlements):** remove `web.attack_simulation` from
  the Professional tier until this is fixed. The passive model (`web.attack_surface_map`) is unaffected.
- **Complexity:** M.

---

## P1 — High

### P1-1. Upgrading an indicator duplicates the finding
- **Where:** `simulation/engine.py`, `_upgrade_existing` calls `self.ctx.scan.on_finding(f)` on an existing finding.
  `Scan.on_finding` (`orchestrator.py:76`) **appends** it again.
- **Effect:** the upgraded `A01-IDOR` (or `A01-ADMIN-EXPOSED` / `A01-API-UNAUTH`) appears twice in the findings, the
  report, SARIF and CSV, and is double-counted in module totals. Reproduced: 2 entries.
- The existing test misses this because it only reads `[0]`.
- **Fix:** don't call `on_finding` for an in-place upgrade; log the upgrade instead. Assert the count is 1 in the test.
- **Complexity:** S.

### P1-2. Retesting a simulation finding reports "fixed" and closes it
- **Where:**
  - `verify.py` `retest_config` strips `custom_headers` but **keeps `identities`**. These come from the *redacted*
    stored config, so the headers are literally `[redacted]`.
  - `judge` then returns `fixed` whenever the A01 module completed without the fingerprint.
- **Effect:** "Verify fix" on any `SIM-*` finding sends dummy cookies, confirms nothing and marks the finding
  **fixed**, closing it in every monitor (`finish` updates `finding_state`). This was verified with
  `retest_config(...)` on a redacted config, followed by `judge(...)`, which returned `fixed`.
- **Fix:**
  - Pop `identities` in `retest_config`.
  - For `SIM-*` findings, require identities from the caller (as headers are required today) or refuse the retest.
  - Make `judge` return `inconclusive` when the simulation did not actually probe.
- **Complexity:** S–M.

### P1-3. Active simulation cannot be used from the console, and fails silently on lower plans
- **Where:** `frontend/app.js`. The identities editor (`identRow`, `#idents`) exists only for API scans; web scans have
  no way to set `config.identities`.
- **Plans:** `scan_gate.plan_scan` accepts identities on any plan, and `_validate` quietly ignores them without
  `web.attack_simulation`. API scans, by contrast, answer 402 when identities exceed the plan.
- **Effect:** in the console, Professional customers only ever get the passive model. API users on Free or Essential
  get no feedback that their identities were ignored.
- **Fix:**
  - Reuse the identity editor in the web-scan form.
  - In `plan_scan`, require `web.attack_simulation` (402) when `cfg.identities` is non-empty.
- **Complexity:** M.

### P1-4. The Controls tab contradicts the simulation
- **Where:** `orchestrator.py` `_validate` builds `controls` **before** the simulation runs. `controls.py:131`
  (access control) doesn't list any `SIM-*` id.
- **Effect:** when the simulation proves a bypass, or upgrades `A01-IDOR` to confirmed, Access control still shows
  "weak (indicator; needs confirmation)".
- **Fix:** run the simulation before `controls.build`, and add the `SIM-*` ids to the bypass list.
- **Complexity:** S.

### P1-5. The docs describe simulation features that do not run
- **Where:**
  - `simulation/regression.py` (`recipes_from`, `replay`) and `CodeAgent` are reached only from tests.
    `engine.py:105` creates `Planner(ctx, model, budget)` with no code findings, and nothing stores or replays
    recipes.
  - `probes.py` and `docs/attack-simulation.md` say probes are "origin-pinned" and that "off-origin URLs are
    refused". In fact `SafeClient` accepts any public host, and the only scope control is the upstream `same_site`
    filter in the crawler.
- **Effect:** customers and reviewers are told about regression replay, code correlation and a scope check that do
  not exist in production.
- **Fix:** either wire them up (store recipes in `extra["simulation"]`, replay them on rescans of the same asset, and
  pass repository findings for the linked repository) or correct the docs. Add an explicit origin check in
  `request_as` either way.
- **Complexity:** S for the docs and origin check; M to wire them up.

### P1-6. No e-mail verification, password reset or MFA (carried over: H2, H4)
- **Where:** nothing in `backend/app` implements reset tokens, e-mail verification or TOTP. The previous audit's
  status is confirmed.
- **Effect:** a forgotten password is a lost account, and password accounts have no second factor.
- **Fix:** see the previous audit. Keep `CATAPHRACT_OPEN_SIGNUP=0` until they exist.
- **Complexity:** L.

### P1-7. The suite passes but does not cover these failure modes
- **Missing tests:**
  - cross-origin header stripping (P0-1);
  - public-route, own-dashboard and admin-pairing negatives (P0-2);
  - the upgrade count (P1-1);
  - retest of a `SIM-*` finding (P1-2);
  - plan rejection of identities (P1-3);
  - control/simulation consistency (P1-4).
- **Other gaps:**
  - The e2e script never sets identities, so active simulation has **no end-to-end test**: only unit-level tests
    against `sim_lab`, and `sim_lab` happens to avoid all three false-positive patterns.
  - The new Attack simulation tab was not checked in a browser in this audit.
- **Complexity:** S.

---

## P2 — Medium

| ID | Issue | Where | Fix | Size |
|---|---|---|---|---|
| P2-1 | **Feature gating fails open.** `ctx.feature()` returns true for every capability when `meta["features"]` is absent, and agent-run scans never set it. Nothing leaks today: every gated capability is Free or Professional, and agent runs require Professional. But a capability an admin removes from Professional in the catalog would still run in agent runs, and any future Enterprise feature gated this way would too. | `checks/base.py:114`; `agents/workflow.py:166,200` | Compute features through `plan_scan` for agent runs, and default to `[]` (fail closed) when the gate didn't run | S |
| P2-2 | **The simulation is skipped silently when the budget is spent.** With identities present but less than 6 requests left, nothing is logged, and the tab says "No authorization failure was confirmed by live probing". | `simulation/engine.py` `run` | Log the skip, record `skipped: "budget"` in the result and show it in the tab | S |
| P2-3 | **The simulation isn't connected to agent runs.** Agent runs collect identities for the API step but pass none to the web scan, so their simulation only builds the model. | `agents/workflow.py:163` | Pass the run's identities into `ScanConfig.identities` | S |
| P2-4 | **One global limit of 3 concurrent scans for all tenants (M4); repository analysis runs on the web node.** | `orchestrator.py:390`, `config.py:43` | Per-organization concurrency and fair queuing | L |
| P2-5 | **Unpinned dependencies; test tools ship in production (M5).** 17 of 18 lines in `requirements.txt` are `>=`, and `pytest` and `moto` are in the runtime requirements. | `requirements.txt` | Hashed lock file; separate `requirements-dev.txt` | S |
| P2-6 | **No versioned migrations (M6).** Startup runs `ALTER TABLE`, which can race across web nodes. | `db.py` / `store.py` | Migration table plus a one-shot migrate step | M |
| P2-7 | **No observability (M7), master key can't be rotated (M8), sandbox has network access (M9), no data deletion or retention (M10).** | see previous audit | as in the previous audit | M–L |
| P2-8 | **Not deployed, no backups scheduled, images not published (D1, D4, D6).** | deployment | Pick a host; schedule `pg_dump` off-host; publish tagged images from CI | M |
| P2-9 | **Website and onboarding lag the product.** The Vercel waitlist (`landing/`) doesn't mention attack chains, control testing or simulation (D3). The app site's **Web security** page doesn't mention simulation; only the docs do. | `landing/index.html`, `frontend/site/web-security.html` | Update the copy after P0-2 is fixed | S |
| P2-10 | **Probes don't check the origin themselves.** Scope relies on upstream `same_site` filtering, which compares only the host (not scheme or port). | `simulation/probes.py` `request_as` | Refuse any URL whose origin differs from `ctx.origin` | S |

---

## P3 — Low

| ID | Issue | Where |
|---|---|---|
| P3-1 | 35 unused imports and variables (ruff F401/F841), including the new `simulation/` modules (`POTENTIAL`, `Optional`, `urlsplit`). Constants that are never used: `ROLE_TAMPER`, `SOURCE_LLM`. `ReconAgent` is a no-op. | `ruff check --select F401,F841 backend/app` |
| P3-2 | `crawler._add_script` computes a `key` it never uses, and counts duplicates in O(n²). It works, but the loop is wasted. | `crawler.py:332` |
| P3-3 | The simulation engine's broad `except Exception` also swallows `ScanCancelled`. It's harmless, because `Scan.run()` re-checks `cancel_event`, but it's inconsistent with `_validate`. | `simulation/engine.py:108` |
| P3-4 | Carried over: L2 (Jira/registry clients don't pin the IP), L3 (no idle session timeout), L4 (guessable custom-named signing keys missed by the built-in rules), L5 (cancelling another org's scan answers 409 instead of 404). | previous audit |

---

## Functional verification matrix

A ✓ means verified in this audit, by a test plus the e2e run or by a direct reproduction.

| Feature | Backend | API | Console | Realistic input | Errors | Persisted | Tests | Server-side plan gate |
|---|---|---|---|---|---|---|---|---|
| Web scan pipeline (crawl, A01–A10, nuclei, browser) | ✓ | ✓ | ✓ | ✓ e2e (67 findings) | ✓ | ✓ | ✓ | ✓ (free authenticated → 400) |
| Finding validation / replay / confidence | ✓ | ✓ | ✓ | ✓ 6/6 reproduced | ✓ | ✓ | ✓ | ✓ |
| Control effectiveness | ✓ | ✓ | ✓ | ✓ 14 controls | ✓ | ✓ | ✓ | ✓ |
| Attack chains | ✓ | ✓ | ✓ | ✓ 8 chains | ✓ | ✓ | ✓ | ✓ |
| Attack surface model (passive) | ✓ | ✓ | ✓ (tab) | ✓ (report §4c rendered) | ✓ | ✓ | ✓ | ✓ |
| Attack simulation (active) | ⚠ false positives (P0-2) | ✓ (`config.identities`) | ✗ no identity input (P1-3) | ✗ fails on common patterns | ⚠ silent skip (P2-2) | ⚠ duplicates (P1-1) | ⚠ unit only | ⚠ ignored, not refused (P1-3) |
| Simulation regression replay / code agent | code only | ✗ | ✗ | ✗ | – | ✗ | unit only | – |
| Retest ("verify fix") | ✓ | ✓ | ✓ | ✓ for module findings | ✓ | ✓ | ✓ | ✓ |
| Retest of `SIM-*` findings | ✗ false "fixed" (P1-2) | | | | | | ✗ | |
| SAST, secrets, SCA, IaC, containers | ✓ | ✓ | ✓ | ✓ (prior runs on `testrepos/`) | ✓ | ✓ | ✓ | ✓ |
| Reports: HTML, SARIF, CSV, JSON | ✓ | ✓ | ✓ | ✓ e2e (200s, SARIF 2.1.0, sandbox CSP) | ✓ | ✓ | ✓ | ✓ |
| Auth, RBAC, tenant isolation | ✓ | ✓ | ✓ | ✓ e2e cross-tenant 404s | ✓ | ✓ | ✓ | n/a |
| Subscription gating (`scan_gate`, entitlements) | ✓ | ✓ | ✓ | ✓ e2e | ✓ | ✓ | ✓ | ✓ except P2-1 |
| Billing (Stripe/Razorpay) | ✓ | ✓ | ✓ | ✗ never run against sandbox keys (D2) | ? | ✓ | mocked | ✓ |
| External integrations (Jira, GitHub, Discord, NVD, LLM) | ✓ | ✓ | ✓ | ✗ never run against real accounts (D2) | ? | ✓ | mocked | ✓ |
| Password reset, e-mail verification, MFA | ✗ absent | | | | | | | |

---

## Security audit of Cataphract itself: summary

| Area | Result |
|---|---|
| Credential handling in outbound requests | **P0-1** (redirect forwarding). Request headers are never copied into stored evidence (checked: no persistence of `req_headers`). |
| Tenant isolation / IDOR in Cataphract's API | Sound. The e2e cross-tenant probes return 404 and the previous audit's C1 fix is on main. |
| AuthN / AuthZ | Sound apart from P1-6 (no reset or MFA). |
| SSRF | The scan client blocks private ranges, pins IPs and re-validates redirects. The browser is pinned. Simulation scope relies on the crawler's `same_site` filter (P2-10). |
| Command / SQL injection in Cataphract | No new sinks. Repository tests run only in the sandbox or with explicit opt-in (unchanged). |
| XSS | The console escapes server data; the new tab's interpolated numbers are server integers. Reports are served with a CSP sandbox. |
| File handling | No user uploads are stored (unchanged). |
| Secrets exposure | Identities are redacted in stored config, and the task-queue payload is Fernet-encrypted (`taskqueue.py:50`). |
| Rate limiting / abuse | Unchanged and sound per the previous audit. Per-tenant fairness is open (P2-4). |
| Payment manipulation | Unchanged; webhook signature checks are present. Still not verified against sandbox accounts (D2). |
| Sensitive data in logs | Logs carry URLs but no headers. URLs with tokens in query strings would be logged, but only to the same tenant. |

---

## Tests run

| Run | Result |
|---|---|
| Full suite, SQLite | **312 passed**, 58 s |
| Full suite, PostgreSQL 16 (pgserver) | **312 passed**, 58 s |
| E2E feature script vs `vuln_lab` | Identical to the pre-merge baseline. Gating: Free advanced → 201, Free authenticated → 400, unattested → 400, Professional advanced → 201. Cross-tenant: 404/404/409/404. Exports all 200. |
| CI lint (`ruff --select E9,F63,F7,F82`) | Clean |
| Targeted reproductions (local only) | P0-1, P0-2 a/b/c, P1-1 and P1-2 all reproduced |

---

## Feature status

**Genuinely complete (verified):**
- the web scan pipeline;
- validation and replay;
- control effectiveness;
- attack chains;
- the passive attack-surface model;
- code security (SAST, secrets, SCA, IaC, containers);
- reports and exports;
- RBAC and tenant isolation;
- plan gating at scan start;
- API multi-identity security testing;
- browser testing;
- attack-path validation (pentest);
- SQLite and PostgreSQL support.

**Partially implemented:**
- active attack simulation (P0-2, P1-1, P1-3, P1-4, P2-2);
- agent-run integration of the simulation (P2-3);
- billing and external integrations (code and mocks only, never run against real accounts);
- the website and landing copy (P2-9).

**Not working:**
- retest of simulation findings (false "fixed", P1-2);
- simulation regression replay and code-agent correlation (not reachable, P1-5);
- e-mail verification, password reset and MFA (absent, P1-6).

## The five most important things to fix next

1. **P0-1: stop forwarding credentials across origins on redirect** (S). It affects every authenticated scan.
2. **P0-2: make simulation confirmations sound** (M). Until then, consider taking `web.attack_simulation` out of
   Professional (your approval needed).
3. **P1-1 + P1-2: stop the duplicate findings and the false "fixed" on retest** (S). Both corrupt stored results.
4. **P1-7: add the missing regression tests** (S). They lock in fixes 1–3 and cover the gaps the green suite hides.
5. **P1-6, then the operations baseline:** e-mail verification and password reset, then MFA, then a lock file,
   migrations and backups before any deployment (L).

Steps 1, 3 and 4 together are about a day of work. None of the fixes above needs architectural change except P2-4
and P2-6.
