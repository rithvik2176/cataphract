# Cataphract operations runbook

## Deploy

The production deployment is `docker-compose.yml`: Caddy (TLS) → `cataphract` (API) → PostgreSQL, plus `worker` replicas,
a one-shot `migrate` service and a `backup` service. Staging uses the same file with its own `.env` (its own domain,
master key, database password and test-mode provider keys); never point staging at production data or keys.

1. `cp .env.example .env` and set at least these:
   - `CATAPHRACT_DOMAIN`, `CATAPHRACT_MASTER_KEY` and `POSTGRES_PASSWORD`;
   - `CATAPHRACT_PLATFORM_ADMINS`, for operator access to `/#/admin`.
2. Optional integrations, each listed in `.env.example`:
   - billing: `CATAPHRACT_BILLING=1` plus the Razorpay and/or Stripe keys;
   - SMTP (`CATAPHRACT_SMTP_HOST` and related): alert e-mail and self-service password reset. Without it, admins hand
     out reset links from **Settings → Members**. Reset links point at `CATAPHRACT_PUBLIC_URL`;
   - the GitHub App;
   - `CATAPHRACT_AWS_PRINCIPAL_ARN` and AWS credentials for the Cloud division;
   - `ANTHROPIC_API_KEY`, or [another AI provider](#ai-provider), for AI-assisted remediation;
   - `CATAPHRACT_NUCLEI_BIN`;
   - `CATAPHRACT_NVD=1`.

   Most of these have [not been tried against the real service yet](integrations.md#what-has-been-tested-against-the-real-service).
   Test each one on a test account before customers use it.
3. Check the configuration before starting anything:
   `docker compose run --rm --no-deps cataphract python -m app.checkconfig`.
   It lists every problem that would stop the server (by variable name, never printing a secret), warnings, and which
   integrations are configured. Exit code 0 means the server would start. Run it for `worker` as well: each role gets
   only the credentials it uses, so the two can differ.
4. `docker compose up -d --build`. Order: `db` → `migrate` (applies schema migrations, then exits) → `cataphract` and
   `worker`. The app refuses to start if the configuration is invalid (malformed numbers or flags, an invalid master
   key, an unknown role), and in production also if the master key or HTTPS public URL is missing, if lab-only flags
   such as `ALLOW_PRIVATE` are set, if an `api`/`worker` node has no PostgreSQL, if Stripe or Razorpay lack webhook
   secrets, or if e-mail verification is on without SMTP (`deploy.enforce_production_safety`).
5. Webhooks to register with providers:
   - Stripe: `https://<domain>/api/billing/stripe/webhook`;
   - Razorpay: `https://<domain>/api/billing/razorpay/webhook`.

   Events and plan IDs are listed in `PRODUCT_CATALOG.md` and `billing_razorpay.py`.
6. Create the operator account in the console straight away: until it exists, the first visitor to sign up becomes
   the operator. Then check the deployment as described in [Check a deployment](#check-a-deployment).

## Check a deployment

Run both halves after every deployment and upgrade. Each check prints `ok` or `FAIL`, and the exit code is 0 only if
all passed. Create an organization API key under **Settings → API keys** and put it in `CATAPHRACT_SMOKE_KEY` in your
shell (not on the command line). Without it, the API key and scan checks are skipped.

- From your own machine, through Caddy:
  `python deploy/smoke.py --url https://<domain> --target https://<a site you own>/`.
  It checks:
  - HTTPS with a valid certificate, and plain HTTP redirecting to it;
  - HSTS and the console's security headers;
  - the health probes and `/metrics` answering 404 from outside;
  - sign-up closed;
  - the key works, and is refused outside the CI allow-list.

  With `--target`, it also runs one passive scan, which must complete and give JSON and SARIF reports. A passive scan
  needs no domain verification.
- On the host, from inside an API container:
  `docker compose exec -T -e CATAPHRACT_SMOKE_KEY cataphract python - --internal --url http://127.0.0.1:8000 < deploy/smoke.py`.
  It checks that `/healthz` and `/readyz` report every check ok, that `/metrics` is refused to proxied requests, and
  that at least one worker is live.

### Rehearse failures on staging

`deploy/rehearsal.py` breaks the deployment on purpose and checks that it recovers. Run it on the staging host, next
to `docker-compose.yml`, with the same key, and never against production:

`python deploy/rehearsal.py --url https://<staging domain> --target https://<a site you own>/`

1. **Worker lost mid-scan.** It starts a scan, kills the worker container while the scan runs (as a crash or an
   out-of-memory kill would), then starts it again. The scan must be picked up again after about a minute and
   complete. The target needs enough pages that a scan lasts over a minute.
2. **Database outage.** It stops PostgreSQL for 20 seconds (`--outage`). The API must answer with an error rather
   than hang, recover by itself once the database is back, and a new scan must complete.

It prints how long each recovery took. Record the staging times here. CI runs both scripts on every change, against
the compose stack behind Caddy with its local certificate authority (`--ca-file`) and a deliberately slow test site.
Staging has not been rehearsed yet (roadmap 4.1).

### Which node holds which credentials

`.env` is read by every node, so `docker-compose.yml` blanks what a role never uses. A node started another way logs a
warning at startup when it holds a credential it doesn't need.

| Credential | API nodes | Workers |
|---|---|---|
| Stripe and Razorpay keys, webhook secrets | yes | no |
| GitHub client secret, metrics token | yes | no |
| AI credentials (Anthropic, or `CATAPHRACT_LLM_API_KEY`) | no (only `CATAPHRACT_LLM_ON_WORKERS`, so the console can offer AI) | yes |
| Sandbox runner token | no | yes |
| AWS credentials | yes (a role is checked when it is connected) | yes |
| SMTP password, GitHub App key, master key, database | yes | yes |

### AI provider

AI features use Claude by default (`ANTHROPIC_API_KEY`). They can use any server that speaks the OpenAI
chat-completions format with tool calls instead, such as NVIDIA's hosted Nemotron or a model you run yourself:

```
CATAPHRACT_LLM_PROVIDER=openai
CATAPHRACT_LLM_BASE_URL=https://integrate.api.nvidia.com/v1
CATAPHRACT_LLM_MODEL=nvidia/nemotron-3-super-120b-a12b
CATAPHRACT_LLM_API_KEY=...
```

- **A server without authentication** still needs `CATAPHRACT_LLM_API_KEY`; set it to any value.
- **Your own vLLM or NIM server** must have tool calling turned on (`--enable-auto-tool-choice` and the tool-call parser
  for the model). In production, plain `http://` is accepted only for a server on your own network.
- **`CATAPHRACT_LLM_EXTRA_BODY`** adds fields to every request, as a JSON object. Some models need it for tool calls, for
  example `{"chat_template_kwargs": {"enable_thinking": true, "force_nonempty_content": true}}`.
- **`CATAPHRACT_LLM_EFFORT`** applies to Claude only.
- **Organizations are asked again.** The opt-in in Settings names who receives the code. After you change the provider, AI
  remediation stays off for each organization until an admin allows the new one.
- **Check the provider's terms** before sending it customers' code. Trial access often excludes production use.

Path limits, tool permissions, step limits, token budgets and citation checks are the same for every provider. Only a
simulated server has been used so far, so run one fix job on a test repository first. Expect fix quality to vary by model.

### Private beta profile

For an invite-only beta, leave these off until each has been tried against the real service:

| Setting | Value | What is off |
|---|---|---|
| `CATAPHRACT_OPEN_SIGNUP` | `0` | Strangers can't create organizations |
| `CATAPHRACT_REQUIRE_VERIFIED_TARGETS` | unset (on in production) | Active scans of domains nobody verified |
| `CATAPHRACT_BILLING`, Stripe and Razorpay keys | `0`, empty | Payments; every organization gets all features |
| `ANTHROPIC_API_KEY`, `CATAPHRACT_LLM_API_KEY` | empty | AI-assisted fixes and explanations |
| `CATAPHRACT_AWS_PRINCIPAL_ARN`, AWS credentials | empty | Connecting cloud accounts |
| `CATAPHRACT_NUCLEI_BIN` | empty | Nuclei templates |
| `CATAPHRACT_NVD` | `0` | Suspected exposures from version banners |

GitLab has no switch. Ask participants to connect GitHub repositories only.

Sessions last `CATAPHRACT_SESSION_HOURS` (default 12) and end sooner after `CATAPHRACT_SESSION_IDLE_MINUTES` (default
120) without use; set it to 0 to turn the idle limit off.

Behind Caddy, compose sets `CATAPHRACT_TRUST_PROXY=1` and `CATAPHRACT_PROXY_HOPS=1`, so per-IP limits see real client addresses. If you add a load balancer in front of Caddy, set `CATAPHRACT_PROXY_HOPS=2`. Never enable proxy trust when clients can reach the app directly.

## Network separation

Compose puts the services on four networks:

| Network | Who is on it | Reaches the internet |
|---|---|---|
| `public` | Caddy | yes: its published ports and certificate renewal |
| `edge` | Caddy, API nodes (and your Prometheus) | no |
| `data` | the database, `migrate`, both backup services, API nodes, workers | no |
| `egress` (bridge `cata-egress`) | API nodes, workers | yes, through the egress filter |

So a worker, which handles untrusted repositories, pages and scanner output, cannot reach the API nodes or their
`/metrics`, and the database has no route out at all.

The app already refuses private and metadata addresses for every request it makes (`app/net.py`). The egress filter is
the second layer, for anything that doesn't go through that code (Chromium, git, Nuclei, a bug). Run it on the Docker
host after Docker starts, and again after every reboot:

```
sudo CATAPHRACT_EGRESS_ALLOW="10.0.5.7/32" deploy/egress-firewall.sh apply
```

- It rejects traffic from `cata-egress` to private, loopback, link-local (cloud metadata), carrier-grade NAT,
  documentation and multicast ranges, and to the host's own addresses. The host's DNS resolvers are allowed on port 53.
- `CATAPHRACT_EGRESS_ALLOW` lists what may be reached anyway: the sandbox runner, a self-hosted GitLab. Keep it short.
- Applying it twice is safe; `deploy/egress-firewall.sh remove` takes it out.
- To keep it across reboots, run `apply` from a systemd unit with `After=docker.service` and `Requires=docker.service`
  (`Type=oneshot`, `RemainAfterExit=yes`), or from your configuration management.
- IPv4 only: the compose networks have no IPv6. If you enable IPv6 on them, add the matching `ip6tables` rules first.
- Check it from inside the containers with `deploy/net_check.py`, for example:
  `docker compose exec -T worker python - reach db:5432 1.1.1.1:443 blocked 169.254.169.254:80 < deploy/net_check.py`.
  CI runs the same checks against the compose stack on every change, with a control showing the check catches an open
  path.
- On a cloud host, also turn off metadata access you don't need (on AWS, require IMDSv2 with a hop limit of 1), so a
  mistake in these rules isn't the only protection.

## Schema migrations

The schema has a version (`schema_migrations`). Version 1 is the baseline, the tables earlier releases created; later
changes are numbered migrations in `backend/app/migrations.py`, applied once each, in order.

- `python -m app.migrate status` shows what the database has and what this release would apply.
- `python -m app.migrate upgrade` applies pending migrations under a PostgreSQL advisory lock, so two runs can't race.
- Compose runs `upgrade` in the `migrate` service and starts the nodes with `CATAPHRACT_AUTO_MIGRATE=0`: a node whose
  database is behind refuses to start instead of changing the schema itself. Outside compose, the default
  (`CATAPHRACT_AUTO_MIGRATE=1`) has each node upgrade at startup, serialized by the same lock.
- An existing database from before versioned migrations is recorded as being at the baseline the first time; no data
  changes.
- `/readyz` reports `schema: ok` only when nothing is pending, and `/metrics` exposes `cataphract_schema_version` and
  `cataphract_schema_head`.
- Compose takes a backup before every migration: the `pre-migrate-backup` service writes
  `cataphract-<timestamp>-pre-migrate.dump` to the backups volume, and `migrate` doesn't run if that fails.
- A release refuses to start, or to migrate, against a database that a newer release has upgraded (`migrate status`
  says NEWER and exits 1; `/readyz` reports it). Migrations change data as well as adding columns (16 rewrote
  duplicate credit references, 17 stored the AWS external IDs), so an older release can't be trusted on a newer
  schema. To go back, restore the pre-upgrade backup: see [Roll back an upgrade](#roll-back-an-upgrade).
- CI upgrades a populated database from the last release on every change (`deploy/upgrade_check.py`): the old
  release's code creates organizations, a member, a scan, duplicate credit packs and an AWS external ID, and this
  release must upgrade it with every row and that ID unchanged. When a server release ships, set `UPGRADE_FROM` in
  `.github/workflows/ci.yml` to its commit.

## Back up

Back up three things, all of them encrypted and off-host:

| What | How | Why |
|---|---|---|
| PostgreSQL | The `backup` service (`deploy/backup.sh`): a daily `pg_dump`, checked with `pg_restore --list`, written with a SHA-256 file to the `cataphract-backups` volume and pruned after `BACKUP_KEEP_DAYS` (default 30; the newest dump is never pruned). One-off: `docker compose run --rm -e BACKUP_ONCE=1 backup`. **Copy the volume off-host, encrypted**, with the `offsite` service below: dumps hold tenant data in clear. | All tenants' data, the subscriptions and the audit log |
| Master key | Copy `CATAPHRACT_MASTER_KEY` into your secret manager once | Without it, stored repository tokens, alert URLs, test sessions and ticketing tokens can't be decrypted. Losing it can't be undone. |
| `/data` volume | Snapshot the `cataphract-data` volume | Repository clones and worktrees. These can be rebuilt by reconnecting repositories, so this is optional. |

### Off-host copy

The optional `offsite` service (`deploy/offsite.sh`) copies the backups volume to storage you choose with
[restic](https://restic.net): S3 or any S3-compatible store, Backblaze B2, SFTP and others. restic encrypts and
authenticates everything on this host, so the provider holds only ciphertext. Set it up in `.env`:

```
COMPOSE_PROFILES=offsite
RESTIC_REPOSITORY=s3:https://s3.eu-west-1.amazonaws.com/your-bucket/cataphract
RESTIC_PASSWORD=<long random value: keep a copy in your secret manager>
OFFSITE_AWS_ACCESS_KEY_ID=...        # write access to that bucket only, not the app's AWS key
OFFSITE_AWS_SECRET_ACCESS_KEY=...
```

- Every 6 hours (`OFFSITE_INTERVAL_HOURS`) it uploads what is new, keeps 30 days of snapshots (`OFFSITE_KEEP_DAYS`),
  prunes the rest and reads back a random 5% of the stored data, which fails on any pack that doesn't decrypt or
  match its hash.
- Losing `RESTIC_PASSWORD` makes the copy unreadable. Losing the host must not lose it, so store it elsewhere too.
- For a store on a private address (a NAS, a self-hosted MinIO), add it to `CATAPHRACT_EGRESS_ALLOW` (see
  [Network separation](#network-separation)).
- With a bucket that has object lock or versioning, a compromised host can't delete old copies. Turn it on if your
  provider offers it.
- `/metrics` reports `cataphract_offsite_last_success_timestamp` once the service has run, and the
  `CataphractOffsiteCopyStale` alert fires after 50 hours without a good copy. The time is recorded by the daily backup
  run, hence the margin.
- CI runs the script against a local restic repository on every change: the copy restores byte for byte, the wrong
  password reads nothing, and a corrupted copy fails the check.

To restore from the off-host copy on a new host (with the same `.env`):

1. `docker compose run --rm -v "$PWD/restore:/restore" --entrypoint restic offsite snapshots`, then
   `... --entrypoint restic offsite restore latest --target /restore`.
2. Check the dump: `cd restore/backups && sha256sum -c cataphract-<timestamp>.dump.sha256`.
3. Restore it as in [Restore](#restore) step 2, or rehearse with `deploy/restore_drill.py --from-dump`.

**Targets to agree before the beta** (proposed, not yet agreed): at most 24 hours of data lost (daily dumps, copied
off-host within 6 hours), and service back within 4 hours of deciding to restore. Time the first restore from the
off-host copy on staging and record it here (roadmap 4.2).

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

Run it from any host with the PostgreSQL 16 client tools that can reach the database.

To prove the *scheduled backups* restore, not just a fresh dump, pass one of them:
`python deploy/restore_drill.py --from-dump cataphract-<timestamp>.dump`. It checks the dump against its `.sha256` file,
restores it into a scratch database, decrypts every stored secret and initialises the app against it (which also
applies any migrations newer than the backup). Do this monthly with a dump taken from the off-host copy. Development result (2026-11-30): 44 tables and 4,171 rows restored in 4 s, PASS. The same database with a wrong master key: FAIL, as intended.

## Roll back an upgrade

Use this when a release misbehaves after its migrations ran. Data written since the upgrade is lost, so first decide
whether fixing forward with a patch release is better.

1. Stop the nodes: `docker compose stop cataphract worker`.
2. Find the backup taken just before the upgrade: the newest `cataphract-*-pre-migrate.dump` in the backups volume
   (`docker compose run --rm --entrypoint ls backup -lt /backups`). Check it against its `.sha256` file.
3. Restore it as in [Restore](#restore), step 2.
4. Set the image tags in `docker-compose.yml` or `.env` back to the previous release and `docker compose up -d`.
   `python -m app.migrate status` must show nothing pending and nothing newer.
5. Check `/readyz`, then sign in and confirm the organization count and a recent scan.
6. Record what happened and how long each step took.

Rehearse this on staging before the first upgrade that matters (roadmap 4.4): upgrade a copy, roll it back, and
time it.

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
- **Stopping and losing workers:**
  - A stopped worker (a deployment, a scale-down) takes no new work, gives up the scheduler lease and lets running tasks
    finish for `CATAPHRACT_DRAIN_SECONDS` (default 300). What is left is handed back without using up an attempt. The
    container's `stop_grace_period` must be longer (330 s in compose), so `docker compose up -d` can wait that long.
  - A worker that dies is noticed after 60 s without a heartbeat. Scans, analyses, discovery, dependency, image and cloud
    checks and monitor runs start again on another worker, once. Agent runs, attack-path validations and fix jobs are not
    repeated: they fail with a message, and the user starts them again.
  - A job that is given up on is marked failed, its credits are returned, and a failed monitor run alerts its channels.
    The log says `recovered N task(s) from lost workers` and `closing <kind> <id>: active, but no worker has it`.
- **Limits:**
  - Every container has memory, CPU and process limits (`docker-compose.yml`). The defaults suit 2 CPUs and 8 GB; set
    `WORKER_MEMORY`, `WORKER_CPUS`, `API_MEMORY`, `DB_MEMORY` and the others in `.env`. They apply per container, so adding
    workers adds to the total. Docker refuses a CPU limit above the host's CPU count.
  - A scan runs for at most `CATAPHRACT_MAX_SCAN_MINUTES` (default 120). Over that it ends as failed with "Timed out". What
    it found is kept, and the checks that did not finish are marked, so nothing is reported as fixed or absent.
- **Egress:** run workers on a network that only allows outbound internet. The SSRF guard blocks private and metadata ranges in code, but network policy is the second layer. Nuclei and Chromium make their own connections; Chromium is origin-pinned in code, Nuclei is not.
- **Repository code sandbox:** customer repository tests and type checks run in Docker with `--network none`, so the
  code under test can neither reach internal services nor send data out. Dependencies are installed first in a
  separate container that has network access, the repository mounted read-only and no tests run. Test suites that
  need the network fail by design. The production images ship with `CATAPHRACT_TEST_SANDBOX=none` (no Docker socket),
  so workers never execute repository tests themselves.
- **Sandbox runner (recommended for production):** a separate service, `app.sandbox.service`, on hosts of its own (a
  node pool that runs nothing else). Workers send it a job's files over HTTP and get the test results back; they never
  need Docker. Only test runs from the runner make a fix eligible for the low risk tier (automatic application under the
  `autonomous` repository policy); without a runner every fix needs a person's approval.
  - Runner hosts: Docker plus gVisor (`runsc`), the `cataphract-api` image, and
    `CATAPHRACT_SANDBOX_TOKEN=<32+ random characters> CATAPHRACT_SANDBOX_RUNTIME=runsc uvicorn app.sandbox.service:app --host 0.0.0.0 --port 8090`.
    Each run is extracted into a fresh directory, tested by one container that installs dependencies (network, project
    read-only) and one that runs the tests (`--network none`, not root, CPU/memory/PID limits), then deleted.
    `CATAPHRACT_SANDBOX_CONCURRENCY` (default 2) caps parallel runs.
  - Workers: `CATAPHRACT_SANDBOX_URL=http://<runner>:8090` and the same `CATAPHRACT_SANDBOX_TOKEN`. Startup refuses a
    URL without a 32+ character token.
  - Network: only workers may reach the runner's port; the runner needs outbound internet for dependency installs and
    nothing else (no database, no internal services, no object storage).
  - The runner holds no Cataphract data or secrets other than its token. Files a project's tests create stay on the
    runner and are deleted with the run.

## Load-test baseline

Measured 2026-11-30 against a single development worker (SQLite, Windows laptop) with 400 requests at 40 concurrent:

| Path | Throughput | p50 | p95 |
|---|---|---|---|
| `/healthz` | 360 req/s | 100 ms | 121 ms |
| `/pricing` (static) | 183 req/s | 212 ms | 302 ms |

`/api/catalog` and `/api/auth/state` returned 429 after the anonymous limit of 120 per minute per IP, as designed. This is a development baseline, not a capacity plan. Repeat the test on production hardware with PostgreSQL before sizing.

## Load and fairness

`benchmarks/load/queue_fairness.py` floods the task queue from one organization while five others each submit one task,
and drains it with simulated workers through the real claim and finish code. It fails if another organization waits
longer than three task durations plus a second, or if the flooding organization ever has more than
`CATAPHRACT_MAX_TASKS_PER_ORG` tasks running. CI runs it on PostgreSQL on every change.

Development result (2026-12-17, local PostgreSQL 16, 8 workers, 200 tasks of 200 ms, cap 2):

| | Before | After |
|---|---|---|
| Most tasks of the flooding organization running at once | 8 (every worker) | 2 |
| Longest wait for another organization | 0.03 s | 0.01 s |
| Throughput of the flooding organization | 16.8 tasks/s | 9.0 tasks/s (the cap allows 10) |
| Claim time p50 / p95 | 3.5 / 19.3 ms | 12.7 / 29.7 ms |

"Before" is the claim code up to PR 36: simultaneous claims each counted the running tasks before the others had
committed, so the cap didn't hold. With 200 ms tasks the others still started at once, but with real scans that run
for tens of minutes, one organization could fill every worker and make everyone else wait a whole scan. Claims now
take turns under an advisory lock, which costs a few milliseconds per claim.

This measures the queue, not scans. A scan's cost is Chromium, the target and the scanners: measure simultaneous scans
per worker size on staging (`CATAPHRACT_WORKER_CONCURRENCY`, `WORKER_MEMORY`, `WORKER_CPUS`) and record the limits
here (roadmap 4.5).

## Rotate the master key

`CATAPHRACT_MASTER_KEY` encrypts stored secrets: repository and provider tokens, alert URLs, monitor configs, MFA
secrets and queued task payloads. Rotate it yearly, when someone with access leaves, or on suspected exposure. There is no
downtime:

Customers have nothing to do: their AWS external IDs are stored, not derived from this key, so connected accounts keep
working. (Before migration 17 they were derived from it. Upgrade to a release that has it before you rotate.)

1. Take a backup and restore it with the drill.
2. Generate a key (see `.env.example`). On every node set `CATAPHRACT_MASTER_KEY=<new>` and
   `CATAPHRACT_MASTER_KEY_PREVIOUS=<old>` (comma-separated if several), then restart. Nodes encrypt with the new key and
   still read data written under the old one.
3. `docker compose run --rm cataphract python -m app.rotate_keys --dry-run`, then without `--dry-run`. It re-encrypts
   every value row by row. A value no configured key can decrypt is reported and left untouched.
4. When it reports nothing left on an old key and nothing unreadable, remove `CATAPHRACT_MASTER_KEY_PREVIOUS` and
   restart. Keep the old key in the secret manager until no backup made before the rotation is still kept, because
   those backups need it (the drill reads `CATAPHRACT_MASTER_KEY_PREVIOUS` too).

Other secrets rotate at their source; none of them is stored by Cataphract in a way that needs re-encryption:

| Secret | How |
|---|---|
| `POSTGRES_PASSWORD` | `ALTER ROLE cataphract PASSWORD '...'` in the database, update `.env`, restart the nodes |
| Stripe / Razorpay API keys and webhook secrets | Roll in the provider dashboard, update `.env`, restart. Webhook secrets: the provider keeps the old one valid for a while |
| GitHub App private key, client secret | Generate a new one in the App settings, replace the file / variable, restart, then delete the old key |
| `ANTHROPIC_API_KEY`, `CATAPHRACT_LLM_API_KEY`, `CATAPHRACT_NVD_API_KEY`, SMTP password | Create the new key, update `.env`, restart, revoke the old one |
| `CATAPHRACT_METRICS_TOKEN` | Change it here and in the scraper together |
| Organization API keys | Customers revoke and create them under Settings → API keys |
| Sessions | Stored only as hashes. To sign everyone out, `DELETE FROM sessions` |

## Data retention

`python -m app.retention --dry-run` shows what the daily sweep would remove (it runs on the worker that holds the
scheduler lease). Always removed: expired sessions, expired reset and verification tokens, expired canaries, and finished
queue tasks after `CATAPHRACT_RETENTION_TASK_DAYS` (default 14; their payloads are encrypted scan inputs that can include
credentials). Tenant content is kept forever unless you set a period in days:

| Variable | Removes |
|---|---|
| `CATAPHRACT_RETENTION_SCAN_DAYS` | Finished scans and their reports, and finished cloud, dependency, image, discovery, validation, agent and monitor runs (never queued or running ones) |
| `CATAPHRACT_RETENTION_AUDIT_DAYS` | Audit log entries |
| `CATAPHRACT_RETENTION_DELIVERY_DAYS` | The alert delivery log |
| `CATAPHRACT_RETENTION_CONTACT_DAYS` | Contact-form requests |

Choose periods at least as long as the longest plan's `history_days` (730 for Enterprise) and your compliance commitments.
Backups keep removed data until they are pruned. Findings, remediation records and settings have no period: they stay
until they are deleted in the product, or with the organization.

## Delete an organization

On a customer's request, or when a beta participant leaves:

```
docker compose run --rm cataphract python -m app.delete_org org_1234abcd                        # counts, changes nothing
docker compose run --rm cataphract python -m app.delete_org org_1234abcd --confirm "Acme Ltd"   # deletes
```

- It can't be undone, except by restoring a backup.
- It refuses while Stripe or Razorpay still bills the organization. Cancel there first.
- It closes access at once. If jobs are still running it stops there (exit code 3): run it again a few minutes later.
- It removes every row, stored secret, clone and upload, and the accounts of people who belong to no other organization.
- It keeps payment records unless you add `--include-payments`, and hashed trial claims.
- Backups still hold the data for `BACKUP_KEEP_DAYS` (default 30). If you restore one in that time, run the command again.
- Ask the customer to remove their side: the GitHub App installation, GitLab, ticketing and alert tokens, and the AWS role.

## Monitor

- `/healthz` is liveness and `/readyz` is readiness. Caddy blocks both externally; probe them from the orchestrator.
- Platform admin → Overview shows scans failed in the last 24 hours, the task queue by status, payment events and integration status.
- **Logs:** JSON lines on stdout in production (`CATAPHRACT_LOG_FORMAT=json`; `text` for development;
  `CATAPHRACT_LOG_LEVEL`). Each line has `ts`, `level`, `logger`, `msg` and, during a request, `request_id`.
  `cataphract.access` logs every API request with method, route template (never the raw path or query string), status,
  `duration_ms` and `org_id`; client IPs stay in the audit log. Every response carries `X-Request-ID`, kept from the
  request when well formed, so a user's report can be traced. Alert on `level=ERROR`, and on repeated
  `subscription expiry sweep failed`, `cloud schedule tick failed`, `ticket status sync failed`, `posture snapshot failed`,
  `retention sweep failed` and `backup FAILED` (backup service).
- **Metrics:** `GET /metrics` (Prometheus text format) on each API node: request counts and latency histograms by route
  template, requests in flight, unhandled errors, queue tasks by status, active scans, schema version, database up.
  Caddy answers `/metrics` with 404 from outside. Scrape it on the internal network; with `CATAPHRACT_METRICS_TOKEN`
  set, the scraper must send `Authorization: Bearer <token>`. Also exposed: `cataphract_workers_live` (every worker
  announces itself every 10 s, busy or idle), `cataphract_task_oldest_queued_seconds`, `cataphract_tasks_stuck`,
  `cataphract_backup_last_success_timestamp` (written by the backup service after each good dump) and
  `cataphract_data_disk_free_ratio`.
- **Alerts:** load `deploy/alerts/cataphract.rules.yml` into Prometheus, with the API nodes scraped as job
  `cataphract`, and route them with Alertmanager to e-mail or chat. It alerts on: an API node down, the database down,
  no live worker, a task waiting over 15 minutes, stuck tasks, more than 5% server errors, a burst of unhandled
  errors, no good backup for 26 hours, less than 10% free disk, and a schema that doesn't match the release. CI checks
  each rule fires on a bad series and stays quiet on a healthy one (`cataphract.test.yml`). Watch the database host's
  own disk with your host monitoring (for example node_exporter): the app can only see its data volume. On staging,
  trigger each alert once and confirm the message arrives (roadmap 4.3).
- **Errors:** set `CATAPHRACT_SENTRY_DSN` (Sentry or a compatible service such as GlitchTip) to report unhandled
  exceptions with their request ID. Cookies, authorization headers, request bodies, query strings and user details are
  removed before sending; no performance tracing is sent.

## Incidents

- **Suspected key exposure:**
  1. rotate the provider keys, the webhook secrets and the API keys (revoke them under Settings → API keys);
  2. if the master key may be exposed, [rotate it](#rotate-the-master-key). Stored secrets are re-encrypted, so nobody
     has to enter them again. Rotation alone doesn't help if someone may also have the database or a backup: they can
     read what was in it, so replace those secrets at their source too (repository tokens, alert URLs, MFA).
- **Abuse report against a target:** look up `scan.start`, `agent.run_started` and `cloud.assessment_started` in the audit log. Each records the user, the attestation and the IP.
- **A customer can't sign in after SSO enforcement:** owners keep password break-glass access by design.
- **Jobs wait and nothing runs** (`CataphractNoLiveWorker`, `CataphractQueueBacklog`):
  1. `docker compose ps worker` and `docker compose logs --tail 100 worker`. A worker that keeps restarting prints the
     setting it is missing at startup, or was killed for memory:
     `docker inspect -f '{{.State.OOMKilled}}' $(docker compose ps -q worker)`.
  2. Count the live workers and see the queue:
     - `docker compose exec -T cataphract python - --internal --url http://127.0.0.1:8000 < deploy/smoke.py`;
     - `docker compose exec db psql -U cataphract -d cataphract -c "SELECT kind, status, count(*), to_timestamp(min(created)) FROM tasks WHERE status IN ('queued', 'running') GROUP BY 1, 2"`.
  3. Workers running but none live: they can't reach the database. Check the `data` network and `docker compose logs db`.
  4. Workers live but busy: add more within the host's limits, with `docker compose up -d --scale worker=N`. One
     organization waiting at its running-task cap while others run is the fairness rule working, not a fault.
- **Tasks stuck running** (`CataphractStuckTasks`): a task whose worker stops heartbeating for 60 seconds is taken back
  automatically, then run again once if its type allows. After that it fails as "worker lost" and its credits are
  refunded. A scan past its time limit ends as timed out. If the alert lasts, no worker is alive to take the task
  back: see the item above. If the same task keeps killing its worker, it fails after its second attempt. Then check
  its target and the worker memory limit (`WORKER_MEMORY`).
- **Database lost:**
  1. `docker compose stop cataphract worker`, so that nothing writes while you decide.
  2. If the data volume survived, find out why PostgreSQL won't start: `docker compose logs db`, then check the disk
     (`CataphractDiskAlmostFull`).
  3. Otherwise [restore](#restore) the newest dump from the `cataphract-backups` volume. If the host is gone too,
     restore from the [off-host copy](#off-host-copy) onto a new host.
  4. Work out the data lost: from the dump's timestamp to the failure. Tell the affected customers. Runs that were in
     flight show as failed, and users start them again.
  5. Run both halves of [Check a deployment](#check-a-deployment).

None of these has been rehearsed on staging yet (roadmap 6.3). Practise each once, timed, starting from the alert, and
record the times here.
