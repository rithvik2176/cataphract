# Cataphract operations runbook

## Deploy

The production deployment is `docker-compose.yml`: Caddy (TLS) → `cataphract` (API) → PostgreSQL, plus `worker` replicas.

1. `cp .env.example .env` and set at least these:
   - `CATAPHRACT_DOMAIN`, `CATAPHRACT_MASTER_KEY` and `POSTGRES_PASSWORD`;
   - `CATAPHRACT_PLATFORM_ADMINS`, for operator access to `/#/admin`.
2. Optional integrations, each listed in `.env.example`:
   - billing: `CATAPHRACT_BILLING=1` plus the Razorpay and/or Stripe keys;
   - SMTP (`CATAPHRACT_SMTP_HOST` and related): alert e-mail and self-service password reset. Without it, admins hand
     out reset links from **Settings → Members**. Reset links point at `CATAPHRACT_PUBLIC_URL`;
   - the GitHub App;
   - `CATAPHRACT_AWS_PRINCIPAL_ARN` and AWS credentials for the Cloud division;
   - `ANTHROPIC_API_KEY` for AI-assisted remediation;
   - `CATAPHRACT_NUCLEI_BIN`;
   - `CATAPHRACT_NVD=1`.
3. `docker compose up -d --build`. The app refuses to start in production if the master key or HTTPS public URL is missing, or if lab-only flags such as `ALLOW_PRIVATE` are set (`deploy.enforce_production_safety`).
4. Webhooks to register with providers:
   - Stripe: `https://<domain>/api/billing/stripe/webhook`;
   - Razorpay: `https://<domain>/api/billing/razorpay/webhook`.

   Events and plan IDs are listed in `PRODUCT_CATALOG.md` and `billing_razorpay.py`.

Sessions last `CATAPHRACT_SESSION_HOURS` (default 12) and end sooner after `CATAPHRACT_SESSION_IDLE_MINUTES` (default
120) without use; set it to 0 to turn the idle limit off.

Behind Caddy, compose sets `CATAPHRACT_TRUST_PROXY=1` and `CATAPHRACT_PROXY_HOPS=1`, so per-IP limits see real client addresses. If you add a load balancer in front of Caddy, set `CATAPHRACT_PROXY_HOPS=2`. Never enable proxy trust when clients can reach the app directly.

## Back up

Back up three things, all of them encrypted and off-host:

| What | How | Why |
|---|---|---|
| PostgreSQL | `docker compose exec db pg_dump -U cataphract -Fc cataphract > cataphract-$(date +%F).dump` (daily; keep 30 days) | All tenants' data, the subscriptions and the audit log |
| Master key | Copy `CATAPHRACT_MASTER_KEY` into your secret manager once | Without it, stored repository tokens, alert URLs, test sessions and ticketing tokens can't be decrypted. Losing it can't be undone. |
| `/data` volume | Snapshot the `cataphract-data` volume | Repository clones and worktrees. These can be rebuilt by reconnecting repositories, so this is optional. |

## Restore

1. Provision the same version with the **same** `CATAPHRACT_MASTER_KEY`.
2. `docker compose up -d db`, then `docker compose exec -T db pg_restore -U cataphract -d cataphract --clean --if-exists < cataphract-YYYY-MM-DD.dump`.
3. `docker compose up -d`.
4. Check `/readyz` (database, scheduler and secrets must all be `ok`), then sign in as a platform admin and open `/#/admin`. Check the integration status and that the org count matches.
5. Runs that were in flight at backup time show as failed or interrupted. Assessments, agent runs, retests and pentests are never resumed half-way; users start them again.

Test a restore every quarter. A backup you haven't restored isn't a backup. `deploy/restore_drill.py` automates this:

- It dumps the live database and restores it into a new scratch database on the same server. The source is only read.
- It fails if a table is missing, if any table has more rows than the source, if any stored secret doesn't decrypt with `CATAPHRACT_MASTER_KEY`, or if the app can't initialise against the copy.
- The scratch database is dropped at the end; `--keep` keeps it. Exit code 0 means pass.

```
CATAPHRACT_DATABASE_URL=... CATAPHRACT_MASTER_KEY=... python deploy/restore_drill.py --pg-bin /usr/lib/postgresql/16/bin
```

Run it from any host with the PostgreSQL 16 client tools that can reach the database. Development result (2026-11-30): 44 tables and 4,171 rows restored in 4 s, PASS. The same database with a wrong master key: FAIL, as intended.

## Scale

- **Web nodes** (`CATAPHRACT_ROLE=api`) are stateless:
  - sessions, rate-limit counters and queues all live in PostgreSQL;
  - add replicas behind Caddy as needed.
- **Workers** (`CATAPHRACT_ROLE=worker`):
  - claim tasks with leases and heartbeats; one worker holds the scheduler lease;
  - `CATAPHRACT_WORKER_CONCURRENCY` sets parallel jobs per worker;
  - `CATAPHRACT_MAX_TASKS_PER_ORG` (default 2) caps how many tasks one organization runs at once across all workers,
    and the queue serves the organization with the fewest running tasks first, so one tenant's batch cannot starve
    the others;
  - use the `worker` image target, which adds headless Chromium for browser testing. Compose builds it with `shm_size: 256m`.
  - Chromium runs with its own sandbox off (Playwright's default), so the container is the isolation boundary: non-root, read-only root filesystem, all capabilities dropped, `no-new-privileges`.
  - Nuclei is optional. Build with `--build-arg NUCLEI_VERSION=<x.y.z> --build-arg NUCLEI_SHA256=<sha256 of nuclei_<x.y.z>_linux_amd64.zip>`. The build fails if the checksum doesn't match. Templates are fetched at build time, so rebuild to update them.
- **Egress:** run workers on a network that only allows outbound internet. The SSRF guard blocks private and metadata ranges in code, but network policy is the second layer. Nuclei and Chromium make their own connections; Chromium is origin-pinned in code, Nuclei is not.

## Load-test baseline

Measured 2026-11-30 against a single development worker (SQLite, Windows laptop) with 400 requests at 40 concurrent:

| Path | Throughput | p50 | p95 |
|---|---|---|---|
| `/healthz` | 360 req/s | 100 ms | 121 ms |
| `/pricing` (static) | 183 req/s | 212 ms | 302 ms |

`/api/catalog` and `/api/auth/state` returned 429 after the anonymous limit of 120 per minute per IP, as designed. This is a development baseline, not a capacity plan. Repeat the test on production hardware with PostgreSQL before sizing.

## Monitor

- `/healthz` is liveness and `/readyz` is readiness. Caddy blocks both externally; probe them from the orchestrator.
- Platform admin → Overview shows scans failed in the last 24 hours, the task queue by status, payment events and integration status.
- Logs are structured per module, such as `cataphract.agents`, `cataphract.cloud` and `cataphract.pentest`. Alert on repeated `subscription expiry sweep failed`, `cloud schedule tick failed`, `ticket status sync failed` and `posture snapshot failed`.

## Incidents

- **Suspected key exposure:**
  1. rotate the provider keys, the webhook secrets and the API keys (revoke them under Settings → API keys);
  2. rotating `CATAPHRACT_MASTER_KEY` requires re-entering every stored secret, so treat it as the last resort.
- **Abuse report against a target:** look up `scan.start`, `agent.run_started` and `cloud.assessment_started` in the audit log. Each records the user, the attestation and the IP.
- **A customer can't sign in after SSO enforcement:** owners keep password break-glass access by design.
