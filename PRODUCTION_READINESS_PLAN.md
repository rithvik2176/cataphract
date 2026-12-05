# Production readiness sprint: audit and plan

**Audited:** `main` at `4c2349e` (PR #5 merged), 2026-12-05. **Work branch:** `production-readiness`.
**Goal:** a real staging deployment, then paying customers. No new product features; no architecture changes beyond
what each item needs; SQLite and PostgreSQL both keep working.

Each outstanding item from the work summary was checked against the code, not the reports. "Status" below is what the
repository actually contains.

## 1. Audit of the outstanding items

| # | Item | Status in the repository | Verdict |
|---|---|---|---|
| P0-1 | Versioned migrations | No version table. Schema is `CREATE TABLE IF NOT EXISTS` plus `add_column` spread over ~25 `init()` functions, run by **every** node on every start. Two PostgreSQL nodes starting together can race on the same `ALTER TABLE` (one fails with "column already exists" and the node crashes). There is no record of what schema a database has. | **Unfinished. Real risk.** |
| P0-2 | Deployment configuration | `docker-compose.yml` (Caddy, API, worker, PostgreSQL), `Dockerfile` (api/worker targets), `.env.example`, `deploy/Caddyfile`. Missing: a migrate step before nodes start, a backup service, worker health, a staging profile, documented required variables. | **Partly done.** |
| P0-3 | Automated backups, verified restore | Backups are a manual `pg_dump` line in `docs/OPERATIONS.md`. `deploy/restore_drill.py` exists and passed on development PostgreSQL. Nothing schedules a backup, prunes old ones or checks a dump. | **Unfinished.** Restore drill done. |
| P0-4 | Logging, metrics, error monitoring | Loggers exist per module, but only the worker configures logging (plain text). The API has no request IDs, no access log of its own, no JSON output, no metrics endpoint, no error reporting. `/healthz` and `/readyz` exist. | **Unfinished.** |
| P0-5 | Key rotation | One Fernet key (`CATAPHRACT_MASTER_KEY`). The runbook says rotation "requires re-entering every stored secret". Ciphertext lives in five places: `credentials.ciphertext`, `users.mfa_secret`, `users.mfa_pending`, `monitors.config` (`enc:`), `tasks.payload`. OAuth state signing derives from the key's private `_signing_key`. | **Unfinished.** |
| P0-6 | Sandbox network policy | The pytest sandbox (`remediation/testing.py`) runs customer tests in Docker **with network access** (it installs requirements in the same container). Only the type-check container uses `--network none`. Worker egress is documented as "run on a network that only allows outbound internet", not enforced. | **Unfinished. Security gap.** |
| P0-7 | Data retention | Only incidental pruning: expired sessions, rate-limit windows, canaries, the newest 200 monitor runs. Audit log, scans, alert deliveries, contact requests, finished tasks and used reset tokens grow forever. Plan `history_days` limits what is *shown*, not what is kept. | **Unfinished.** |
| P1-1 | E-mail verification | None. Self-registration signs in immediately. Registration answers 409 for an existing address (account enumeration). | **Unfinished.** |
| P1-2 | Hashed lock file | `requirements.txt` has only minimum versions (`>=`), so each image build can resolve different packages, unhashed; the image's tools venv (`semgrep ruff mypy`) is unpinned apart from mypy. | **Unfinished.** |
| P1-3 | Config and secrets validation | `deploy.production_problems()` covers dangerous flags, master key presence, https URLs, SMTP TLS, the Razorpay webhook secret. Gaps: a malformed number crashes at import with a traceback; the master key's format isn't checked; `api`/`worker` roles on SQLite aren't refused; webhook secrets for Stripe; no way to check a config without starting the server. | **Partly done.** |
| P2 | Razorpay, Stripe, live LLM, GitHub/GitLab, AWS AssumeRole | Matrix in `DEVELOPMENT_STATUS.md` §13: all mocked or local-lab only. | **Blocked on real accounts and keys.** Not claimed verified. |

## 2. Dependencies

```
P1-3 config validation ──┬─> P0-1 migrations ──┬─> P1-1 e-mail verification (first versioned migration)
                         │                     └─> P0-2 compose migrate step ─> staging
                         ├─> P0-5 key rotation (validates previous keys)
                         └─> P0-4 observability (log format/level, metrics token)
P0-4 observability ──> P0-7 retention (sweep results logged and counted)
P0-3 backups ──> P0-5 key rotation (rotate only with a fresh, restorable backup; drill needs every key)
P1-2 lock file ──> P0-2 image build (Dockerfile installs with --require-hashes)
P2 integrations ──> staging deployment with real credentials (needs P0-1..P0-4 first)
```

## 3. Architectural risks

1. **Concurrent schema changes.** Mitigated by a database lock around all schema work (PostgreSQL advisory lock;
   SQLite is single-writer) and a one-shot `migrate` service that nodes wait for.
2. **Existing deployments have no version table.** The baseline migration is the existing idempotent schema code, so
   an existing database is simply recorded as at the baseline. No data is rewritten.
3. **Key rotation can strand data.** Rotation keeps old keys readable (`MultiFernet`) until every row is re-encrypted,
   and the re-encryption reports anything it couldn't decrypt instead of dropping it. Never remove an old key before
   the rotation command reports zero remaining rows.
4. **Retention deletes customer data.** Everything that deletes tenant content is off by default (`0` = keep) and has a
   dry run. Only data with no customer value (expired sessions and tokens, finished queue tasks, old rate-limit rows) is
   pruned by default.
5. **E-mail verification can lock people out.** Existing accounts, admin-created accounts, SSO accounts and the first
   (operator) account count as verified. Verification is required only when the policy is on, and production refuses
   to start with the policy on and no SMTP.
6. **Network-less test sandbox may break test suites that need the network.** That is the intended trade: customer
   code must not reach the network. Dependency installation keeps network access in a separate container that runs no
   customer tests.
7. **Lock file platform drift.** The lock is resolved for the image's platform (Linux, CPython 3.12) with a two-week
   cooldown on new releases. CI and development still install the unpinned `requirements.txt`, so they can run newer
   versions than the image; the container smoke test in CI is what exercises the locked set.

## 4. Execution order

| Order | Work | Why here |
|---|---|---|
| 1 | P1-3 config validation | Cheap; every later item adds settings it should validate |
| 2 | P0-1 versioned migrations + compose migrate step | Everything that changes schema depends on it |
| 3 | P0-4 structured logging, request IDs, metrics, error reporting | Needed to operate staging at all |
| 4 | P0-5 key rotation | Security procedure; small code change |
| 5 | P0-6 sandbox network | Closes a real gap in customer-code isolation |
| 6 | P0-7 retention | Needs the scheduler and logging |
| 7 | P0-3 scheduled backups + dump verification | Operational; builds on the existing drill |
| 8 | P1-1 e-mail verification | First versioned migration; touches auth and the console |
| 9 | P1-2 hashed lock file | Changes the image build, so last before the Docker check |
| 10 | Full test suite on SQLite and PostgreSQL, Docker builds, docs | Exit criteria |
| later | P2 real integrations | Needs credentials and a staging host from the owner |

Progress against this plan is recorded in section 5.

## 5. Progress (2026-12-05)

Everything below is on branch `production-readiness`. **Tests:** 372 pass on SQLite and on PostgreSQL 16 (348 before,
24 new in `tests/test_production_readiness.py`). The CI lint selection and `node --check` are clean.

| # | Done | Verified by |
|---|---|---|
| P1-3 | Malformed numbers and flags are collected and reported by variable name, not raised at import. `deploy.config_problems()` (all environments) checks the role, database URL, master key format, previous keys, URLs, minimums, log format and retention values; production additionally refuses distributed roles on SQLite, Stripe without a webhook secret, and e-mail verification without SMTP. `python -m app.checkconfig` runs the checks without starting anything. | Unit tests; checkconfig against a deliberately broken configuration (5 errors, all named) and in the staging stack (OK) |
| P0-1 | `migrations.py`: `schema_migrations` table, baseline = existing schema, numbered migrations 2 and 3, PostgreSQL advisory lock on a dedicated connection, `python -m app.migrate status/upgrade`, `CATAPHRACT_AUTO_MIGRATE`. `/readyz` reports `schema`. | Unit tests (fresh database, adopting a pre-versioning database without touching data, run-once, refusal when behind); **four processes racing on an empty PostgreSQL database: exactly one applied, three waited** |
| P0-2 | Compose: one-shot `migrate` service; nodes wait for it and run with `CATAPHRACT_AUTO_MIGRATE=0`; `backup` service; `/metrics` blocked by Caddy. `.env.example` documents every new setting. | **Staging-like stack in Docker** (db, migrate, API, backup): migrate exited 0 at version 3, API healthy, `/readyz` all ok |
| P0-3 | `deploy/backup.sh`: scheduled `pg_dump`, `pg_restore --list` check before a dump gets its final name, SHA-256 file, pruning that never removes the newest dump, one-off mode. `restore_drill.py --from-dump` verifies an existing backup (checksum, restore, secrets, app init). | In the stack: a backup ran; its dump restored into a fresh database at schema version 3; the drill passed on it; a dump with one changed byte **failed** the checksum |
| P0-4 | `observability.py`: JSON logs with request IDs, `cataphract.access` with route templates (never raw paths or queries), `X-Request-ID`, `/metrics` (requests, latency, in-flight, errors, tasks, active scans, schema version, database up) closed to proxied requests and token-protected when configured, optional Sentry with secrets and personal data scrubbed. | Unit tests; in the browser and in the container (JSON lines, metrics after real requests) |
| P0-5 | `MultiFernet` with `CATAPHRACT_MASTER_KEY_PREVIOUS`; `python -m app.rotate_keys` re-encrypts the 5 ciphertext columns with compare-and-swap and reports undecryptable values without touching them; OAuth state signing uses only the current key; the restore drill reads previous keys. Procedure for every other secret in the runbook. | Unit test: old data readable mid-rotation, rotated, readable after the old key is removed, a foreign-key value reported and unchanged |
| P0-6 | Repository tests in Docker now run with `--network none`; dependency installation happens first in a separate container with the repository mounted read-only. | Unit test on the generated commands (Docker execution itself is not exercised by the suite) |
| P0-7 | `retention.py`: daily sweep on the scheduler leader plus `python -m app.retention [--dry-run]`. Expired sessions and tokens and finished tasks (14 days) always; scans, audit log, deliveries and contact requests only when the operator sets days. Running scans are never removed. | Unit tests for both the defaults and configured periods |
| P1-1 | E-mail verification for self-registration (migration 2): no session until confirmed, sign-in refused with a resend option, single-use 24-hour links, sign-up no longer reveals existing accounts, first/admin-created/SSO/existing accounts unaffected. Console screens and `?verify=` handling. | Unit tests; **in the browser against a local SMTP sink**: sign-up, refused sign-in, link from the e-mail, confirmation, reused link refused |
| P1-2 | `requirements.lock` and `requirements-tools.lock` with SHA-256 hashes for every package; the Dockerfile installs both with `--require-hashes --no-deps`. A test fails when a direct dependency is missing from its lock. | **The `api` image built from the locks** |

### Not done, and why

| Item | Status |
|---|---|
| P2: Razorpay, Stripe, live LLM, GitHub/GitLab, AWS AssumeRole | **Blocked: needs real test-mode accounts and keys from the owner.** Still verified only against mocks, signed synthetic events and moto (`DEVELOPMENT_STATUS.md` §13). Section 6 lists exactly what each one needs. |
| A staging host | Needs a server, a domain and DNS. The stack was run locally without Caddy (no public certificate). |
| Off-host, encrypted backup copies | Operator tooling (restic, borg, cloud snapshots); documented, not built. |
| Egress filtering for workers | Network policy of the hosting platform; documented. In code, the SSRF guard and origin pinning remain the controls. |
| CI installing from the lock | CI still installs the unpinned files; changing it means maintaining a lock for the dev tools too. |

## 6. P2: what each real integration check needs

| Integration | Needs from the owner | Check |
|---|---|---|
| Razorpay | Test-mode key id and secret, a webhook secret, test plan ids, a public staging URL for webhooks | Subscribe with a test card, confirm the plan changes only after the signed webhook, cancel, check payment history |
| Stripe | Test-mode secret key, webhook signing secret, test price ids, staging URL | Same flow with Stripe test cards; also a failed payment |
| Live LLM | An `ANTHROPIC_API_KEY` with a spend limit | One remediation job with the organization's LLM opt-in on; check token accounting against `CATAPHRACT_LLM_MAX_TOKENS_PER_JOB` |
| GitHub | A GitHub App (id, slug, private key, client id/secret) installed on a test organization with a throwaway repository | Connect, scan, open a fix pull request, PR comment, issue sync |
| GitLab | A test project and access token | CI template run in a real runner; issue sync |
| AWS AssumeRole | A sandbox AWS account, a read-only role trusting `CATAPHRACT_AWS_PRINCIPAL_ARN` with an external ID | Connect, run a posture assessment, confirm no write calls in CloudTrail |
