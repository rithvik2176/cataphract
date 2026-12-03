# Cataphract: post-merge production readiness audit

Date: 2026-12-03. Scope: `main` at `0321691` (the merged security-engine upgrade, PR #1), plus the fixes on branch
`post-merge-audit-fixes` described below. Method: full test suites on SQLite and PostgreSQL, an end-to-end scan through
the real API against the local vulnerable lab, direct runs of the code-security and dependency engines on the sample
repositories, and a manual review of authentication, authorization, tenancy, outbound requests, background jobs,
storage and deployment configuration.

## Verdict

**Not ready for external customers on `main` as merged.** Three critical issues allowed one customer to take over
another customer's account, to make themselves a platform administrator, or to aim attack traffic at any website on
the internet. All three are fixed and tested on `post-merge-audit-fixes`.

With those fixes merged, Cataphract is **ready for a closed beta with invited, known customers** on a deployment you
operate. It is **not yet ready for open self-service sign-up**:
- there is no e-mail verification and no password reset (H2);
- there is no MFA for password accounts (H4);
- the paid integrations have never run against real accounts (D2);
- the app has never been deployed anywhere (D1).

## 1. Verified functionality

| Area | How it was verified | Result |
|---|---|---|
| Merge integrity | `main` (0321691) is identical to the reviewed branch tip (23c210b): `git diff` is empty | ✅ |
| Full test suite, SQLite | `pytest backend/tests` on `main` | ✅ 293 passed |
| Full test suite, PostgreSQL 16 | Same suite against embedded PostgreSQL 16 | ✅ 293 passed |
| Lint, generated reference, console syntax, dependencies | `ruff --select E9,F63,F7,F82`, `generate_reference.py --check`, `node --check frontend/*.js`, `pip check` | ✅ all clean |
| Control effectiveness testing (JWT, rate-limit bypass, 401/403 bypass, CSRF enforcement, filter bypass, time-based SQLi) | Unit tests against vulnerable and hardened in-process apps through the real `ScanContext` | ✅ found on the vulnerable app; the hardened app produces no false positive and reports "tested" |
| Control matrix in a real scan | E2E Advanced scan of `vuln_lab` | ✅ 14 controls; bypassed: tokens, CORS, output encoding, query safety; absent: brute force, rate limit, CSRF, headers, transport; weak: session cookies, access control, error handling; not testable: MFA, input filter |
| End-to-end scan through the API | Advanced profile, form submission on, against `vuln_lab` (with the fixes and the verified-domain rule on) | ✅ completed in 58 s: 67 findings, 36 confirmed, 19 potential, 31 distinct confirmed checks (SQLi, XSS, command injection, XXE, path traversal, upload RCE, weak JWT secret…) |
| Attack-chain generation | E2E scan | ✅ 8 chains, for example "Session hijacking through XSS" and "Privilege escalation by forging session tokens" |
| Finding confidence and replay | E2E scan plus the unit tests | ✅ every confirmed or potential finding carries `verification` (6 reproduced on replay, 30 single observation, 19 indicator) and a `confidence_score` (30–100 seen) |
| HTML, JSON, CSV and SARIF reports | E2E scan | ✅ HTML contains the chains and controls sections; SARIF 2.1.0 with 55 results and 46 rules; JSON and CSV return 200 |
| Code security analysis | Full pipeline (`code_findings.build`) on `testrepos/acme-shop` | ✅ 16 findings: taint SQL injection, XSS and open redirect; IaC (Docker, Kubernetes, Terraform); the planted hard-coded secret (via Semgrep only, see L4) |
| Code-scanning SARIF | Same run | ✅ SARIF 2.1.0, 16 results, file and line regions, taint traces on 3 results |
| Dependency scanning | Parsers and advisory matching in the suite (`test_sca*`, `test_code_security.py`: pip, npm, Maven, NuGet) | ✅ advisory matching uses recorded/local feeds; live OSV was not called in this audit |
| Subscription restrictions | E2E: an unattested scan is refused (400) and Free starts an Advanced scan within its quota; plan gates covered by the suite (`test_plan_*`, `test_catalog*`, the feature gates in `test_control_effectiveness.py`, `test_code_security.py`) | ✅ |
| Tenant isolation | E2E: a second organization requested the first one's scan, report, cancel and delete, and listed scans | ✅ 404 / 404 / 409 / 404, empty list; every by-ID query reviewed filters by organization or follows an org-scoped load |

## 2. Failed tests

None. On `main` as merged, both suites pass (293 on each database).

On `post-merge-audit-fixes`, the suite grows by 11 tests (304 on each database): 10 in `test_audit_hardening.py` and
1 browser DNS-pinning test. All 10 hardening tests fail on the unfixed code and pass with the fixes.

## 3. Security vulnerabilities

Fixed means fixed on `post-merge-audit-fixes`, with a regression test.

### Critical

**C1. Cross-tenant account takeover through admin-created accounts. Fixed.**
- **How it worked:**
  1. An admin of any organization could create an account for any e-mail address with a password they chose (`POST /api/org/members`).
  2. If that person later joined another customer's organization, being added there by e-mail or provisioned through SSO, the first admin still knew the password.
  3. The first admin could sign in and switch into the victim organization.
- **Fix:**
  - Admin-created accounts are recorded with the organization that created them (`users.created_by_org`).
  - No other organization can add them or link them through SSO. Changing the password deliberately does not lift this, because the creating admin could change it too.

**C2. Anyone could become a platform administrator. Fixed.**
- **How it worked:**
  - Platform admins are recognised by e-mail (`CATAPHRACT_PLATFORM_ADMINS`), and e-mail addresses are never verified.
  - If an operator address had no account yet, a customer admin could create it (as in C1), or anyone could register it with open sign-up.
  - That account would get the admin API: every organization, plan changes and credit grants.
- **Fix:**
  - Self-registration of a listed address is refused once any user exists.
  - Only an existing platform admin can create a listed address.

**C3. Active attack scans against websites the customer doesn't control. Fixed.**
- **How it worked:**
  - Scope was an "I'm authorized" checkbox and nothing else.
  - With open sign-up or billing, anyone could aim SQL-injection, brute-force, rate-limit-bypass and autonomous-pentest traffic at any public site, from your IP addresses.
- **Fix:** with `CATAPHRACT_REQUIRE_VERIFIED_TARGETS`, every operation except the passive Basic profile needs a target inside a domain the organization has verified (DNS TXT or `/.well-known/` file, the existing ASM verification).
  - This covers manual scans, API and AI scans, autonomous runs, retests, attack-path pentests and scheduled monitors.
  - It's on by default whenever open sign-up or billing is on. Local lab targets are exempt only on development instances.
- **Consequence:** an existing monitor that runs an active profile against an unverified domain will now record a skipped run, with the reason.

### High

**H1. Users couldn't change their password. Fixed.**
- An account created by an admin kept the admin-chosen password forever, and a leaked password couldn't be rotated.
- New `POST /api/auth/password` and a "Your account" card in Settings. Both require the current password, are throttled and audited, and sign out every other session.

**H2. No e-mail verification and no password reset. Open (architectural).**
- A forgotten password means a permanently lost account.
- An address can be registered or pre-created by someone else ("squatting"). After C1 the squatter can't take anything over, but the real person is blocked until support intervenes.
- Needs: e-mail verification at sign-up, invitations instead of admin-set passwords, and a reset-token flow. SMTP is already supported for alerts.

**H3. Headless browser vulnerable to DNS rebinding. Fixed.**
- Chromium resolved the target itself, so a DNS answer that changed mid-scan could send same-origin requests to internal or cloud-metadata addresses from the worker. The HTTP client was already pinned; the browser wasn't.
- The browser is now pinned to the validated IP (`--host-resolver-rules`), and the target is re-validated at browser start.

**H4. No MFA for password accounts. Open.**
- SSO (OIDC) is available and can be enforced per organization, but plain password accounts have no second factor.
- For a product that stores customers' vulnerability data, add TOTP, or require SSO for paid tiers, before general availability.

### Medium

| ID | Issue | Status |
|---|---|---|
| M1 | No request-body size limit anywhere. Webhooks read the full body before checking its size, so large posts can exhaust memory | **Fixed:** 413 above 8 MB (1 MB for webhooks) before parsing; Caddy `request_body max_size 10MB` covers chunked bodies |
| M2 | `POST /api/repos/{id}/analyze` (clone, SAST and up to 200 commits of history) wasn't counted as an expensive start | **Fixed:** now counts against the per-organization starts-per-hour limit |
| M3 | No indexes on `scans(org_id)`, `audit(org_id)`, `sessions(expires)` or `memberships(user_id)`: full table scans on hot paths | **Fixed:** idempotent `CREATE INDEX IF NOT EXISTS` at startup |
| M4 | One global semaphore of 3 concurrent scans for all tenants: one customer can queue 60 scans an hour and starve everyone else. Repository analysis also runs on the web node, not a worker | Open (architectural): per-organization concurrency and fair queuing; move analysis to the task queue |
| M5 | Dependencies are unpinned (`>=`, no lock file); Semgrep, ruff and the base image float; test-only packages (pytest, moto) ship in the production image | Open: add a hashed lock file (`pip-compile --generate-hashes`), split dev requirements, pin the tools |
| M6 | Migrations are additive `ALTER TABLE … ADD COLUMN` at startup, with no version table. Several web nodes starting at once can race on the same ALTER in PostgreSQL | Open: a migration table and a one-shot migrate step before rollout |
| M7 | Observability is minimal: plain-text logs, no metrics endpoint, no error tracking, no alerting on queue backlog or failure rate | Open: structured JSON logs, a metrics endpoint, Sentry or similar, alerts |
| M8 | The master key can't be rotated (single Fernet key) | Open: MultiFernet with a key list and a re-encrypt job |
| M9 | Self-hosted Docker test sandbox: customer repository tests run with network access (host network and metadata reachable). Disabled in the shipped images | Open: install dependencies in one step, then run tests with `--network none` |
| M10 | No organization or account deletion, and no data-retention controls | Open: deletion endpoint, retention settings, an export for the customer |

### Low

| ID | Issue | Status |
|---|---|---|
| L1 | HTML report: same-origin page with inline script allowed; reference URLs from advisory feeds became links without checking the scheme | **Fixed:** report served with CSP `sandbox` (opaque origin, can't reach cookies or the API); only http(s) references are linked |
| L2 | The Jira and container-registry clients validate the URL before each use but don't pin the IP (short rebinding window) | Open: route them through the pinned client |
| L3 | Sessions: 12-hour absolute lifetime, no idle timeout | Open (acceptable for beta) |
| L4 | The built-in rules miss a long but guessable signing key in a custom-named variable (`SESSION_SECRET = "acme-shop-dev-signing-key-2024"`); only Semgrep finds it | Open: add a named-key assignment rule |
| L5 | Cancelling another organization's scan answers 409 (not 404); no data is exposed | Open (cosmetic) |

### Reviewed and found sound

- Password hashing (scrypt) and throttling, with timing equalised when the user doesn't exist.
- Session tokens stored as hashes; cookies HttpOnly, SameSite=Strict and Secure in production.
- CSRF: a custom header plus an Origin check.
- RBAC owner/admin/member/viewer, with the last-owner guard.
- API keys: hashed, plan-gated, path allow-list.
- SSO: domain must be verified; signature, issuer, audience, nonce and `email_verified` all checked.
- SSRF guard: private-range block, IP pinning, redirect re-validation.
- Git: hooks disabled, https only, host re-checked on every use.
- mypy never loads the repository's config.
- Customer test code runs only in a sandbox or with explicit opt-in.
- Stored scans redact customer headers; monitor configs and secrets are encrypted at rest.
- No user-uploaded files are stored.
- Production guard refuses unsafe flags at startup.

## 4. Deployment issues

| ID | Issue |
|---|---|
| D1 | **The product isn't deployed anywhere.** The only public site is the Vercel waitlist (`landing/`, Supabase-backed). The app has a working Docker Compose stack (Caddy, API, worker, PostgreSQL 16), verified locally on 2026-11-30, but no host, domain, TLS or DNS exists yet. |
| D2 | **Integrations never run against real accounts:** Stripe and Razorpay webhooks in test mode, a real AWS account, real GitHub/GitLab apps, real Jira/Linear/GitHub Issues, real Discord/Teams webhooks, a real Nuclei binary, live NVD, a live Anthropic API, real SMTP. See `DEVELOPMENT_STATUS.md` §13. |
| D3 | **The landing page doesn't reflect the merged features** (control testing, attack chains, code security). The app's own site and docs (`frontend/site`) are current. |
| D4 | **CI builds images but doesn't publish them.** There's no registry, no tag or version scheme and no deploy job. |
| D5 | **Production configuration still to supply:** `CATAPHRACT_DOMAIN`, `CATAPHRACT_MASTER_KEY` (in a secret manager, backed up), `POSTGRES_PASSWORD`, SMTP with TLS, `CATAPHRACT_PLATFORM_ADMINS`, billing keys and price/plan maps if billing is on, and `CATAPHRACT_AWS_PRINCIPAL_ARN` for the cloud division. |
| D6 | **No backups have been scheduled.** The runbook (`docs/OPERATIONS.md`) documents daily `pg_dump`, 30-day retention and quarterly restore drills (`deploy/restore_drill.py` passed locally). Nothing is automated or off-host yet. |
| D7 | **Health probes need an orchestrator.** `/healthz` and `/readyz` are blocked at Caddy by design, so something inside the network must probe them. |

## 5. Performance and scalability

- **The only measurement is a development baseline** (SQLite, one laptop): 360 req/s on `/healthz`, 183 req/s on static pages. No load test has been run on PostgreSQL or production hardware.
- **Scan capacity is 3 concurrent scans per worker process**, shared by all tenants (M4). Workers scale horizontally, and the task queue has heartbeats, a reaper and at most 2 attempts.
- **Scan documents are single JSON blobs.** A large scan with many events loads in full on every poll; `since=` trims only the events. That's fine at beta scale; split events and findings into tables later.
- **Repository analysis runs on the web node's thread pool.** A big repository holds a web worker for its whole run (M4).
- **Missing indexes (M3) are fixed.**

## 6. Critical production blockers

Before any external customer:
1. Merge `post-merge-audit-fixes` (C1, C2, C3, H1, H3, M1–M3, L1).
2. Deploy the stack to a real host with a domain, TLS, secrets in a secret manager, and automated off-host backups (D1, D5, D6).
3. Invitations only (`CATAPHRACT_OPEN_SIGNUP=0`) until e-mail verification and password reset exist (H2).
4. Run each integration you'll sell against a real sandbox account (D2). At minimum: billing webhooks, GitHub app, SMTP.

## 7. Recommended improvements

- **Account lifecycle:** e-mail verification, invitations with a one-time link instead of admin-chosen passwords, password reset, TOTP MFA.
- **Fairness and capacity:** per-organization concurrency caps and fair queuing; repository analysis on workers.
- **Supply chain:** a hashed lock file; dev requirements split out; pinned Semgrep/ruff/base images; `pip-audit` in CI.
- **Operations:** versioned migrations; structured logs; metrics; error tracking; alerts on queue depth and failure rate.
- **Data lifecycle:** organization deletion, retention, export, master-key rotation.
- **Defence in depth:**
  - pin the IP in the Jira and registry clients;
  - run sandboxed tests with no network;
  - add a named signing-key SAST rule.
- **Marketing:** update the landing page for the new features once they're deployed.

## 8. Prioritized remediation roadmap

| Priority | Item | Effort |
|---|---|---|
| P0 (now) | Review and merge `post-merge-audit-fixes` | done, needs review |
| P0 | Deploy: host, domain, TLS, secrets, backups, probes (D1, D5–D7) | 1–2 days |
| P0 | Real-account checks for billing, GitHub app, SMTP (D2) | 1–2 days |
| P1 (before open sign-up) | E-mail verification, invitations, password reset (H2) | 3–5 days |
| P1 | TOTP MFA, or SSO required for paid tiers (H4) | 2–3 days |
| P1 | Per-organization scan fairness; analysis on workers (M4) | 2–3 days |
| P1 | Lock file, dev/prod requirement split, pinned tools, pip-audit in CI (M5) | 1 day |
| P2 (before GA) | Versioned migrations (M6), observability (M7), key rotation (M8), data deletion and retention (M10) | 1–2 weeks |
| P2 | Sandbox without network (M9), pinned integration clients (L2), signing-key rule (L4) | 1–2 days |
| P3 | Idle session timeout (L3), consistent 404s (L5), landing-page refresh (D3), image publishing pipeline (D4) | as convenient |

## 9. Changes on `post-merge-audit-fixes`

| File | Change |
|---|---|
| `backend/app/api_auth.py` | Reserved platform-admin addresses; admin-created accounts tied to their organization; `POST /api/auth/password` |
| `backend/app/sso.py` | SSO can't link an account another organization's admin created |
| `backend/app/store.py` | `users.created_by_org` column; indexes on scans, audit, sessions, memberships |
| `backend/app/config.py` | `CATAPHRACT_REQUIRE_VERIFIED_TARGETS` (default on with open sign-up or billing) |
| `backend/app/assets.py` | `require_verified_target`, applied through `resolve_for_scan` |
| `backend/app/main.py`, `api_pentest.py`, `verify.py`, `monitoring/scheduler.py` | Pass the operation to the scope check; body-size limit; sandboxed report CSP |
| `backend/app/browser.py` | Chromium pinned to the validated IP |
| `backend/app/deploy.py` | Repository analysis counted as an expensive start |
| `backend/app/report.py` | Only http(s) references become links |
| `deploy/Caddyfile` | `request_body max_size 10MB` |
| `frontend/platform.js`, `frontend/index.html` | "Your account" password card; cache-bust `intaglio-50` |
| `.env.example`, `README.md`, `docs/web-and-api-security.md`, `docs/reference/api.md`, rebuilt site pages | Documentation for the new setting and endpoint |
| `backend/tests/test_audit_hardening.py`, `backend/tests/test_browser.py` | 10 regression tests, plus the browser pinning test |

Test results on the branch:
- 304 passed on SQLite and 304 on PostgreSQL 16.
- ruff, `node --check`, `pip check` and the reference check are clean.
- The E2E scan above was run with these fixes in place.
- The new "Your account" card is covered through its API. It was not clicked through in a browser.
