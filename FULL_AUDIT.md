# Cataphract: full audit and fixes

**Audited:** branch `stabilization-fixes` at `f9ea8c3`, 2026-12-04. **Fixed on:** `full-audit-fixes`.
**Scope:** the web console (every route, desktop and 375 px, light and dark), the public site and docs, and the backend:
gating, simulation, workers, authentication, integrations and code-security rules. Everything ran against local labs
(`testlab/vuln_lab.py`, `testlab/sim_lab.py`) and a throwaway data directory.

**Result:** 348 tests pass on SQLite (up from 322). That includes 26 new tests for this branch, in
`tests/test_full_audit.py` and `tests/test_auth_recovery.py`. The CI lint selection, `node --check`, the reference
check and the docs-freshness test are clean. PostgreSQL was not run locally because Docker was not running; the
`backend-postgres` CI job covers it on the PR.

Items from `STABILIZATION_AUDIT.md` are named by their IDs there. The audit's open items are now:
- **fixed:** everything in the first table;
- **reported, not changed:** P2-6, P2-7 and P2-8, in the second table.

## Fixed

| Item | What was wrong | Fix |
|---|---|---|
| P1-3 | The console couldn't supply test identities for a web scan, and a lower plan dropped them silently | **Console:** an identities section in *Scan configuration*, with unique-name validation. **Backend:** `plan_scan` answers 402 when identities need `web.attack_simulation` and the plan lacks it. |
| P1-4 | The Controls tab could show access control as *held* while the simulation confirmed a bypass | Controls are built after the simulation. `SIM-*` confirmations and confirmed indicators count as *bypassed*. |
| P1-5 | The docs described regression replay and the Code agent as working | Regression replay now runs: up to 10 earlier confirmations of the same asset are re-tested within budget and shown in a **Regression check** card. The docs mark the Code agent *not yet connected*. |
| P1-6 | No password reset, no MFA | **Password reset:** an e-mailed single-use link (one hour, same answer whether or not the account exists, sent after the response). Admins can issue a **Reset link** instead, only for accounts their organization created. **MFA:** authenticator-app two-step sign-in (RFC 6238), with each code accepted once, enrolment confirmed by a code, and disabling requiring both the password and a code. |
| P2-1 | Plan feature gating failed open | `ctx.feature()` and the chains gate fail closed for organization scans. `plan_scan` records `features` for every scan kind, and agent runs set them too. |
| P2-3 | Agent runs never passed identities to the simulation | Passed through when the plan allows it. |
| P2-4 | One global scan limit shared by all tenants | Per-organization cap (`CATAPHRACT_MAX_TASKS_PER_ORG`, default 2), applied in-process and in the worker queue. The queue claims from the organization with the fewest running tasks first. |
| P2-5 | pytest, moto and graphql-core shipped in the runtime image | Moved to `requirements-dev.txt`. CI and `run.ps1` install the dev file; the Dockerfile keeps the runtime file. |
| P2-9 | The site and waitlist didn't mention simulation | Added to the Web security page and to the waitlist's engineer section. |
| P3-1 | 32 unused imports and variables | Removed. `apisec.ApiTester` is kept as a deliberate re-export. |
| P3-2 | `crawler._add_script` had a dead variable and counted duplicates in O(n²) | Counts duplicates in O(1). |
| P3-3 | The simulation swallowed `ScanCancelled` | Re-raised. |
| L2 | Jira and registry clients checked the host but didn't pin the IP they connected to | `net.PinnedTransport` resolves the host, checks every address against the SSRF policy and connects to the checked address. TLS still verifies the real hostname. |
| L3 | No idle session timeout | Sessions end after `CATAPHRACT_SESSION_IDLE_MINUTES` (default 120) without use. |
| L4 | Long signing secrets in custom-named variables were missed | New `named-signing-key` rule. It finds the planted `SESSION_SECRET` in `testrepos/acme-shop` and has no hits in Cataphract itself. |
| L5 | Cancelling another organization's scan answered 409, which revealed that the scan exists | Now answers 404. |
| New | Fire-and-forget `create_task` in 8 services: the loop holds only weak references, so a scan or job could be garbage-collected mid-run | `background.spawn` keeps a reference and logs failures. The worker holds its running tasks. |
| New | `db.add_column` passed `{FLOAT}` through unrendered | Renders dialect types. |
| New | **Console router:** an error in any view left a blank page, a stale breadcrumb and the wrong nav item. Opening `#/scan/<id>` reused the last scan's tab. | The router catches errors, shows the error with a link back to the section, and always sets the breadcrumb and nav. Scan tabs live in the URL. |
| New | **Accessibility:** sign-in labels weren't tied to their inputs; several inputs (target URL, identities, members, password) had no accessible name | Labels are tied to inputs, and the unnamed controls have `aria-label`s. |
| New | **Console polish:** the tab strip showed a vertical scrollbar and a white scrollbar corner. Simulation evidence status and length weren't escaped. The "no identities" message appeared twice. | Fixed. |
| New | `report.py` and `a04_crypto.py` used naive or deprecated time calls | UTC-aware timestamps. |

## Reported, not changed

| Item | Why |
|---|---|
| P2-6 versioned migrations | Needs a migration table and a one-shot migrate step in deployment, a design change beyond a fix. Startup `ALTER TABLE` is still idempotent per node. |
| P2-7 observability, key rotation, sandbox network, retention | Each is a feature with operational decisions: a metrics backend, a key-rotation procedure, the sandbox network policy, retention periods. |
| P2-8 deployment, backups, published images | Not code: needs a host and credentials. |
| E-mail verification (part of P1-6) | Self-registration still doesn't prove address ownership. Platform-operator addresses are already refused at sign-up, and admin-created accounts are already bound to their organization. A verification step is the remaining part. |
| Hashed lock file (part of P2-5) | Needs `pip-compile --generate-hashes` on the deployment Python version. |
| `/api/admin/whoami` 404 in the console | Intentional: the endpoint hides itself from anyone who isn't a platform operator. |
