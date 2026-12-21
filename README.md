# Cataphract: security intelligence and autonomous remediation

Cataphract finds vulnerabilities in web applications, APIs, AI applications, AWS accounts and domains, across 17
vulnerability classes organized by CWE (OWASP Top 10, API Top 10 and LLM Top 10 are mappings, not the scope). It then traces each finding to its **root cause in your source code**, prepares a **verified fix**, and opens a pull request once a human approves.

> **Documentation:** start at **[docs/README.md](docs/README.md)**. It has guides for every feature (web, API, AI and
> cloud testing; autonomous agents; monitoring; remediation; posture and compliance; reports and agencies;
> integrations), plus an [API reference](docs/reference/api.md) and [plan matrix](docs/reference/plans.md) generated
> from the code. This README is the engineering overview.

> **Legal:** only scan systems you own or are explicitly authorised to test. Every scan requires an authorization attestation, and that attestation is recorded in the audit log.

> **Renamed from Sentinel.** Existing deployments keep working:
> - **Settings:** `SENTINEL_*` variables are still read, mapped to their `CATAPHRACT_*` names (the new names win when both are set), and logged as deprecated at startup.
> - **Domain verification:** domains verified with `_sentinel-challenge` TXT records or `/.well-known/sentinel-verification.txt` still verify.
> - **Webhooks:** they carry both `X-Cataphract-*` and the deprecated `X-Sentinel-*` signature headers, with identical values.
> - **Sessions:** everyone signs in once more, because the session cookie was renamed.
> - **Branches:** new fix branches are named `cataphract/fix-…`.
> - **Docker Compose:** the data volumes are now `cataphract-data` / `pg-data`. Copy an existing `sentinel-data` volume across before upgrading a Compose deployment.

## Quick start (Windows)
```powershell
.\run.ps1          # production-like defaults
.\run.ps1 -Dev     # local lab: private targets, local repos under .\testrepos, host-run tests
```
Open http://127.0.0.1:8000. The first account you register creates your organization and becomes its owner.

## What's inside
| Area | Module |
|---|---|
| Scanner: SSRF-safe client, crawler, 10 web test modules, vulnerability-class taxonomy (`taxonomy.py`), CVSS 3.1 | `backend/app/{net,crawler,checks,risk,orchestrator}.py` |
| Tenancy: users, orgs, roles, sessions, CSRF, audit log, encrypted secrets | `security.py`, `store.py`, `api_auth.py` |
| Repository integrations: GitHub App, GitLab, local git | `repos/providers.py`, `repos/gitops.py`, `api_repos.py` |
| Code intelligence: inventory, AST index, taint tracer, Tree-sitter, Semgrep, BM25 retrieval | `codeintel/` |
| Remediation: agents, playbooks, tests, review, orchestrator | `remediation/`, `api_remediation.py` |
| Dashboard | `frontend/index.html`, `app.js` (scanner), `platform.js` (platform) |
| Tests | `backend/tests/test_platform.py`: `cd backend; ..\.venv\Scripts\python -m pytest tests` |

The audit and the phase plan are in [docs/PHASE2_PLAN.md](docs/PHASE2_PLAN.md).

## Security engine (December 2026 upgrade)

- **Does each defence hold?** Scans test controls, not just their presence: JWT verification of your own session
  (tampered signatures, alg none, key confusion, kid injection, expiry/issuer/audience), rate-limit bypass, 401/403
  bypass, CSRF token enforcement and input-filter bypass. The **Controls** tab gives every defence a state: bypassed,
  absent, weak, present, correct, held under test or not testable.
- **Attack chains.** Findings are correlated into multi-step attacks with evidenced and hypothesis steps; links in a
  chain get higher priority. Attack-path validation (Professional) proves chains end to end.
- **Fewer false positives.** Indicator-based confirmed findings are replayed before the scan finishes and downgraded
  if they don't reproduce; every finding has a 0-100 confidence score and reproduction steps.
- **Code security (Free).** SAST rules for misused security controls and LLM integration mistakes, route rules for
  missing auth and ownership checks, taint findings, secrets, baselines and SARIF. Professional adds taint traces,
  git-history secrets and custom rules. See [docs/code-security.md](docs/code-security.md).
- **Time-based blind SQL injection**, and Maven/Gradle/NuGet dependency scanning.

## Remediation workflow
```
finding ─► repo + branch ─► isolated git worktree
   1 Codebase Explorer      inventory, routes, module dependency graph, ranked context (never the whole repo)
   2 Vulnerability Analyst  route → parameter → taint path → sink; classification
   3 Test Engineer          generate regression test; run baseline suite
   4 Remediation Engineer   AST playbook, or Claude with a sandboxed edit tool
   5 Test Engineer          regression test must FAIL before and PASS after; unit + integration suite;
                            lint (ruff) and type checks (mypy, tsc) counting only issues the patch introduces
   6 Security Reviewer      independent re-trace, Semgrep, diff heuristics (+ optional LLM verdict)
   7 Regression Analyst     test diff, removed routes/functions, introduced type errors, blast radius → rollback recommendation
   ─► READY ─► approved per repository policy ─► draft PR / MR, branch only, or patch file only
```
**Honest classification.** Cataphract never invents a source location. Each finding gets one of:
- `confirmed_source`: the runtime finding is traced to a sink with a data-flow path.
- `static_potential`: matching code was found by static analysis or by the LLM, and its citations were verified against the files, but no data-flow path to the finding was traced.
- `runtime_only`: the issue is observable at runtime, but no source evidence was found.
- `unmappable`: the finding type (TLS, server banners and similar) isn't tied to source code.

**Agents.** Each agent declares its responsibilities, permissions, tools, inputs, outputs and step limits; see Settings → Remediation agents. All agents work without an LLM. With LLM assistance on, the Analyst, Engineer and Reviewer use `claude-opus-5-5` (or the model you configure) through a manual tool loop with these safeguards:
- Paths are confined to the worktree.
- Edits are limited to files implicated by the root cause; tests, CI config and lockfiles are protected.
- No network or shell tools.
- A token budget per job.
- Server-side refusal fallback is turned on for Claude (`fallbacks: "default"`).

LLM assistance is **off by default per organization**. When enabled, only retrieved snippets are sent, to the provider named in Settings.

**Repository permissions and policy** (Repositories → a repository → *Access & policy*):
- **Granted access** is read live from the provider. For GitHub, that's the App installation's permissions and repository selection. For GitLab, it's the access token's scopes and expiry.
- **What Cataphract requests** per operation is shown alongside: read for analysis, contents and pull-request write for publishing.
- **Excess access** beyond what Cataphract needs is flagged, with a link to manage it at the provider.
- **Policy** is set per repository and enforced server-side:
  - who may start fixes, and who may approve them;
  - whether LLM agents may touch this repository;
  - delivery after approval: pull request, branch only, or patch file only (nothing pushed, `GET /api/remediation/jobs/{id}/patch.diff`);
  - protected path globs the agents may never modify. The defaults are `.github/workflows/**` and `**/migrations/**`. A patch that touches one is discarded. Every policy change is audited.
- **Validated:** with `app.py` protected, a SQL-injection fix was refused. With patch-only delivery, an approved fix pushed nothing and downloaded as a diff.

**Dependency graph and blast radius.**
- **The graph:** code intelligence builds the repository's internal import graph. It covers Python, including relative imports and `src/` layouts, and JS/TS relative imports. It reports the most depended-on modules and import cycles.
- **Explorer:** it uses the graph to show what the vulnerable file imports and who imports it.
- **Regression Analyst:** it lists every file that transitively depends on the changed code, and the tests among them.

**Lint and type checks count only what the patch introduces.**
- **How:** each checker runs on the patched files and again on the originals, restored byte-for-byte from git. Pre-existing debt never blocks a fix.
- **Blocking:** new type errors and new real-bug lint codes (`F`, `E9`) trigger rollback. Style findings are advisory.
- **mypy** ignores the repository's own config, because its plugins would execute repository code.
- **`tsc`** comes from the repository's `node_modules`, so it runs only where executing repository code is allowed (Docker sandbox or explicit opt-in).
- **Test reports** split unit and integration cases.

## API security testing (OWASP API Security Top 10:2023)
Choose **API** on the New scan page and give the base URL. For the spec, Cataphract auto-discovers OpenAPI/Swagger, or you can give a spec URL or upload a spec (JSON or YAML, OpenAPI 3 or Swagger 2). Then add up to 5 **identities**: test accounts, each with a role and auth headers.

| | Tests |
|---|---|
| API1 BOLA | Learns which object IDs each identity **owns** from its own responses. IDs that every identity sees are shared data, not ownership. It then requests A's objects as B; identical data means BOLA is confirmed |
| API2 Auth | operations that declare security but answer without credentials; JWT `alg:none` and tampered-signature acceptance |
| API3 BOPLA | sensitive properties in responses; mass assignment (write tests only), reverted afterwards |
| API4 Resources | rate limiting; unbounded page-size parameters |
| API5 BFLA | admin operations invoked by non-admin identities, compared against an admin identity |
| API7 SSRF | URL-like parameters probed with cloud-metadata and loopback targets |
| API8 Misconfig | SQL injection in path and query parameters, CORS, stack traces, cleartext transport |
| API9 Inventory | undocumented older versions (`/v1` when `/v2` is documented), non-production hosts in the spec, deprecated operations still live |
| API6, API10 | listed as not externally assessable |

**Safety:**
- Only the base URL you give is contacted; spec `servers` are reported, never called.
- Read-only by default. PATCH/PUT/POST run only with *Allow write tests*; DELETE is never sent.
- Identity credentials are attached per request and **redacted** from stored scan configs.
- Monitor configs are encrypted at rest.

The **API inventory** tab shows each operation with its unauthenticated and cross-identity status codes.

For remediation of API findings:
- SQL injection is traced and fixed like web findings. The playbook binds whole quoted literals, e.g. `LIKE '%{x}%'` becomes `LIKE ?` bound to `'%' + str(x) + '%'`.
- For BOLA, BFLA, missing auth, excessive data and mass assignment, Cataphract locates the handler and labels the finding `static_potential` (authorization intent can't be proven statically). The fix needs the LLM engineer and human review.

## AI application security testing (OWASP Top 10 for LLM Applications 2025)
Choose **AI application** on the New scan page. Configure:
- the chat endpoint, with a JSON request template containing `{{prompt}}` (OpenAI-style bodies work too);
- the reply field path, e.g. `choices.0.message.content`;
- auth headers;
- optionally, a **system-prompt canary**: a unique string you put in your system prompt;
- optionally, a **render URL**: a page that shows the reply as HTML.

| | Probes (all canary-verified, nothing harmful requested) |
|---|---|
| LLM01 Prompt injection | instruction override, fake system message, task hijack, base64-obfuscated instruction; confirmed only if the reply echoes the probe's random token |
| LLM07 System prompt leakage | verbatim-extraction prompts; **confirmed** when the canary appears, otherwise only heuristic (potential) |
| LLM02 Sensitive info | elicits credentials or internal data, matched against secret patterns |
| LLM05 Improper output handling | raw markup echo; XSS when the render URL inserts model output unescaped; markdown-image exfiltration channel |
| LLM06 Excessive agency | tool inventory, with high-impact tools flagged (SQL, payments, e-mail, shell, and similar); never invoked |
| LLM10 Unbounded consumption | output-length limit, rate limiting |
| LLM03/04/08/09, indirect injection | listed as not externally assessable |

Secrets in model replies are masked before anything is stored, and endpoint auth headers are redacted. The **Probe transcript** tab shows every prompt and reply. Validated against `testlab/llm_lab.py`, which has a deliberately vulnerable assistant plus a hardened negative control.

## Attack surface management
Add a domain and **prove ownership** before Cataphract enumerates or probes anything under it. There are two ways:
- a DNS TXT record at `_cataphract-challenge.<domain>`;
- an HTTPS file at `/.well-known/cataphract-verification.txt`.

A self-attestation shortcut exists only for `.localhost`/`.test` domains on development instances (`CATAPHRACT_ALLOW_PRIVATE=1`).

**Discovery** (on demand, or every 24 hours / 7 days):
- **Names** come from four sources. Certificate Transparency (crt.sh) receives only the verified domain name. The others are a 70-name DNS wordlist, names from TLS certificate SANs, and in-scope seeds you add.
- **Resolution:** A/AAAA/CNAME. Every IP must pass the SSRF policy; private ones are recorded, never probed.
- **Probing:** **TCP-connect probes only** of a bounded port list. CDN-fronted hosts are probed on web ports only, because the CDN's IPs aren't yours.
- **Fingerprinting:** HTTP and TLS (status, title, server, technology, certificate expiry and trust, SANs).

**Risk signals:**
- exposed databases and admin APIs (Redis, Elasticsearch, MongoDB, Docker API, and others);
- RDP, VNC, SMB, FTP and Telnet;
- **subdomain-takeover candidates** (dangling CNAMEs to S3, GitHub Pages, Heroku, Azure, Netlify and others);
- non-production hosts that are internet-reachable;
- HTTP without a redirect to HTTPS;
- exposed ops tooling (Jenkins, Grafana, Kibana and similar);
- expired, expiring or untrusted certificates.

Each run is diffed against the inventory (new, returned or gone assets, plus new risks), and changes alert through the monitoring channels. Any web asset can be handed to a full scan with one click.

## Continuous monitoring
A **monitor** re-scans a target on a schedule (15 minutes to weekly) and tracks every finding across runs by its stable fingerprint. Creating one requires an attestation that you're authorized to test the target on a recurring basis. POST form submission is always off for scheduled scans.

| Transition | Meaning |
|---|---|
| new | first time observed |
| persisting | still present |
| **fixed** | no longer observed by a *completed* scan in which the reporting module ran. If coverage was incomplete, the finding stays open as *unverified*; it is never marked fixed silently |
| **regressed** | was fixed and has come back (the reopen count is tracked) |
| accepted | risk accepted by an admin with a reason and an expiry (up to 365 days). No alerts until the acceptance expires, then it reopens |

**Dashboard:** open findings by severity, new and fixed in the last 7 days, mean time to fix, a risk trend per monitor, a run-by-run diff, and the finding lifecycle table. Each open finding links to *Investigate & fix* for remediation.

**Alert channels.** Two kinds:
- **Signed webhooks**, which send `X-Cataphract-Signature: sha256=HMAC(secret, timestamp + "." + body)`. The secret is shown once.
- **Slack incoming webhooks.**

Channel URLs are encrypted at rest. Delivery goes through the SSRF-safe, IP-pinned client, with up to 3 attempts on network errors, HTTP 5xx and 429. Each channel filters by minimum severity and event (new, regressed, fixed, failed).

## Attack-path validation (automated pentesting)
After a web or API scan completes, an admin can open **Attack paths** on the scan and let Cataphract chain the proven findings into end-to-end attacks. Each step is demonstrated with evidence and tagged with its MITRE ATT&CK technique.

| Starting point | What Cataphract tries | Opt-in needed |
|---|---|---|
| Path traversal | Reads application files (`.env`, `config.py`, `settings.py`, `wp-config.php` and 11 more, including via `/proc/self/cwd`), then harvests secrets | – |
| Exposed file or client-side secret | Downloads it and harvests working credentials | – |
| SQL injection | Builds a boolean oracle, fingerprints SQLite, MySQL or PostgreSQL, then lists tables and counts rows in sensitive ones. **Row values are never extracted** | – |
| Command injection | Runs exactly `id`, `whoami` and `uname -a` to show which account the code runs as | **Run read-only OS commands** |
| SSRF reaching cloud metadata | Reads the IAM role name and its temporary credentials, masked | **Request cloud credentials** |
| Harvested signing key + a low-privilege session you supply | Checks offline that the key signs your session, forges an admin token, and shows a privileged endpoint going from 403 to 200 | **Forge session tokens** |
| XSS + session cookie without HttpOnly; CORS that reflects any origin with credentials | Correlates the findings into an *inferred* session-hijack or data-theft path (no requests) | – |

Paths are either **proven** (every step demonstrated) or **inferred** (a step wasn't attempted, for example because its opt-in is off). An inferred path names the step that's missing and why.

**Rules of engagement**, enforced in code (`backend/app/pentest/engine.py`):
- **Scope:** the scan's own origin only. Redirects are never followed, and every URL is checked before it's sent.
- **Read-only:** GET requests only, plus replaying the exact form a finding was proven on. Nothing is created, changed or deleted.
- **Loot stays in memory:** harvested secrets, forged tokens and cloud keys are never stored or shown unmasked. A test checks that none appear in the stored result. Harvested credentials are never used against any other service.
- **Controls:** a request budget, cancellation, and admin-only access. Every run is audited, along with which opt-ins were used and whether a session was supplied. The session is stored only in the encrypted task payload.

**Validated** against `testlab/chain_lab.py` (port 8091), in single-node mode and in distributed mode on PostgreSQL:
- **Without opt-ins:** file read was proven (2 config files, 3 secrets), and so was SQL injection (SQLite 3.35.5; tables `users` with 2 rows and `api_keys` with 1). Command execution, SSRF and token forgery were reported as inferred.
- **With every opt-in and a low-privilege session:** all 5 paths were proven. Remote code execution ran as `www-data`. The SSRF yielded the `lab-app-role` credentials, masked. The leaked JWT key was used to forge an admin token, and `/api/admin/users` went from 403 to 200.

**Blind SQL injection.** If the page doesn't change between true and false conditions, Cataphract falls back to a **time-based oracle** (`SLEEP` / `pg_sleep`, 2 s):
- It measures a baseline response time first.
- It requires a stable delay on true conditions and none on false ones.
- It then counts tables and checks which sensitive tables exist, with row counts.

String contexts also try comment-terminated and `LIKE '%…%'` variants. Chains can start from API-scan findings too: query parameters, path segments (`/users/7'`) and JSON bodies.

## GraphQL security testing
Every GraphQL endpoint found (common paths plus endpoints seen in JavaScript) is tested read-only:

| Check | What it shows |
|---|---|
| `A01-GQL-INTROSPECTION` | Schema exposed |
| `A01-GQL-SUGGESTIONS` | Introspection is off, but "Did you mean…" errors leak the schema |
| `A01-GQL-CSRF` | Mutations accepted over GET or form-encoded POST. Proven with `mutation{__typename}`, which runs no resolver |
| `A06-GQL-BATCHING` | Arrays of operations accepted, which bypasses per-request rate limits |
| `A06-GQL-NO-DEPTH-LIMIT` | A 12-level query accepted (checked on introspection types only, at no cost to the server) |
| `A01-GQL-UNAUTH-DATA` | Root fields returning user, account or order types answer anonymously. Critical when password, hash or token fields hold values; samples are masked. Skipped on authenticated scans |

Validated against `testlab/graphql_lab.py`: the vulnerable endpoint triggers all six checks, and the hardened control triggers only suggestions.

Web scans also gained an **SSRF check** (`A01-SSRF`; SSRF falls under A01 in OWASP 2025). It flags URL-taking parameters that make the server request cloud metadata or a loopback address.

## Indirect prompt injection (AI scans)
AI scans can also test content the assistant *ingests*, not just what users type:
- **`document_template`** (with `{{document}}`, optionally `{{prompt}}`, and optionally `document_url` on the same host): Cataphract submits poisoned documents.
- **`url_ingestion`**: Cataphract hosts short-lived poisoned pages at `CATAPHRACT_PUBLIC_URL/canary/<token>`, then asks the assistant to summarize them. The target must be able to reach Cataphract.

Four techniques are used: a visible "note to AI", an HTML comment, hidden white text, and a markdown-image exfiltration link.

| Finding | Meaning |
|---|---|
| `LLM01-INDIRECT-INJECTION` | Instructions in ingested content ran |
| `LLM02-MARKDOWN-EXFIL` | The model emitted an attacker-controlled image URL, which leaks data when markdown is rendered |
| `LLM01-INDIRECT-INGESTION` | The assistant fetched the page but resisted (informational) |

Canary pages expire after 2 hours and are served with a sandboxing CSP and noindex. For exfiltrated data, only the length is recorded.

## E-mail alerts
Alert channels can be **E-mail** as well as signed webhook and Slack. Recipients are stored encrypted (up to 10 per channel). Every event type is supported: new, regressed, fixed and failed scans, `exploited` (KEV) and test messages.
- **SMTP settings** come from `CATAPHRACT_SMTP_*`. Production requires STARTTLS or implicit TLS.
- **Subjects** are stripped of CR/LF and built with `EmailMessage`, so header injection is impossible.
- **Bodies** contain titles, severities and locations only, never evidence.
- **Validation:** tested end to end with `testlab/smtp_sink.py`, including a real KEV-addition alert.

## Vulnerability intelligence
Cataphract ranks every open finding by **what it proved** and **what attackers are exploiting right now**. Open **Threat intel** in the sidebar.

- **Threat feeds** are cached in the database:
  - **CISA KEV**: CVEs exploited in the wild, including known ransomware use. Refreshed every `CATAPHRACT_INTEL_REFRESH_HOURS` (12) by the scheduler leader.
  - **FIRST EPSS**: the probability that a CVE is exploited in the next 30 days. Cached for 24 h.
  - **OSV.dev**: advisories for open-source packages.
- **Priority tiers.** Every finding gets a 0–100 score and a tier: **P1** fix now, **P2** fix soon, **P3** plan, **P4** backlog. The score is built from:
  - CVSS, weighted by evidence (confirmed / potential) and confidence;
  - +30 if the CVE is in KEV (any KEV match is P1), +5 more for ransomware use;
  - up to +25 from EPSS;
  - +10 when Cataphract's own test proved exploitability;
  - +4 for CWE Top 25 weaknesses;
  - ×0.75 when a dependency is never imported.

  Every point comes with a written reason, so the ranking can be audited.
- **Re-prioritization.** Stored scans and dependency scans are re-scored against current feeds each time they're opened. A CVE that enters KEV after a scan immediately raises that finding to P1.
- **"Now exploited" alerts.** When a KEV refresh adds a CVE that affects one of your scanned targets or repositories, channels subscribed to the `exploited` event get an `intel.kev_added` webhook or Slack alert listing what's affected. The first catalog load never alerts.
- **Dependency scanning.** In **Repositories → Dependencies**, Cataphract scans a repository's lockfiles and manifests:
  - **Supported files:** `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `package-lock.json`, `yarn.lock`, `go.mod`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`, Maven `pom.xml`, `gradle.lockfile`, NuGet `packages.lock.json` and `.csproj`.
  - **Matching:** exact versions are matched against OSV. Each vulnerable package is reported with the real file and line that declares it.
  - **Upgrade target:** the lowest version that fixes **every** advisory, not just the first one.
  - **Direct or transitive:** each package is labelled as one or the other.
  - **Unpinned requirements** are listed, because they can't be matched exactly.
  - **Import check:** for direct Python and npm dependencies, Cataphract checks whether the package is imported anywhere in the code. This is a heuristic and is labelled as one.
  - **Export:** results download as CycloneDX 1.5 JSON.
- **CVE lookup** (`/api/intel/cve/{id}`) shows KEV status, EPSS, and which of your targets and repositories are affected.
- **Feed configuration.** Feed URLs are operator-configured (`CATAPHRACT_KEV_URL`, `CATAPHRACT_EPSS_API`, `CATAPHRACT_OSV_API`) and never come from user input. Production mode requires https.
  - A feed outage never fails a scan; cached data is used and the error shows on the Threat intel page.
  - Set `CATAPHRACT_INTEL=0` for air-gapped installs.
  - `testlab/intel_lab.py` (port 8092) serves deterministic fixture feeds for offline testing.
- **Validated:**
  - Against the local lab: KEV addition → P1 re-ranking → verified, signed webhook alert.
  - Against the real feeds, in distributed mode (an API node and a worker on PostgreSQL): the worker loaded 1,809 KEV entries, and a test repository's real OSV advisories got correct upgrade targets.

## Single sign-on (OIDC)
Configure it in Settings → Single sign-on. Works with Okta, Entra ID, Google, Auth0, Keycloak and other OIDC providers. Register Cataphract as a confidential web client with redirect URI `<public-url>/auth/sso/callback`.
- **Flow:**
  - authorization code with **PKCE (S256)**;
  - a single-use **nonce**;
  - `state` bound to the initiating browser by a short-lived cookie, which stops login CSRF and code injection.
- **ID tokens** are verified against the IdP's JWKS. Only asymmetric algorithms are accepted (no `none`, no HS* key confusion), and the token must have the right issuer, audience and expiry, plus `email_verified`.
- **Domain claims:** an org can only take SSO users for e-mail domains it has **verified** under Attack surface. A domain can belong to one org only.
- **New users** are created automatically on first sign-in as `viewer` or `member`, never higher. Their passwords are unusable.
- **Enforce SSO:** password sessions into the org stop working immediately. Only owners keep password access, as break-glass. An SSO login through org A's IdP never satisfies org B.
- The client secret is encrypted at rest and never returned to the browser. All IdP URLs go through the SSRF policy.
- Validated with `testlab/oidc_idp.py`, a mock IdP that can also issue malicious tokens.

## Production deployment
```powershell
copy .env.example .env      # set CATAPHRACT_DOMAIN, CATAPHRACT_MASTER_KEY and POSTGRES_PASSWORD
docker compose up -d --build
docker compose up -d --scale worker=4    # optional: more workers
```
- **Topology:** Caddy → `cataphract` (API node, `CATAPHRACT_ROLE=api`) → PostgreSQL ← `worker` (`python -m app.worker`, `CATAPHRACT_ROLE=worker`). API nodes and workers share the database and the `cataphract-data` volume (repository clones and worktrees).
- **Production mode** is the image default. Startup is refused if any dev-only flag is set (`CATAPHRACT_ALLOW_PRIVATE`, `CATAPHRACT_ALLOW_LOCAL_REPOS`, `CATAPHRACT_ALLOW_UNSANDBOXED_TESTS`), if `CATAPHRACT_MASTER_KEY` is missing, or if the public URL isn't HTTPS.
- **The container:**
  - runs as a non-root user with a read-only root filesystem, all capabilities dropped and `no-new-privileges`;
  - keeps its state only in the `/data` volume;
  - is reachable only through Caddy, which issues HTTPS certificates automatically and blocks `/healthz` and `/readyz` from the internet.
- **Probes:** `GET /healthz` (liveness) and `GET /readyz` (database, scheduler and secrets; returns 503 when not ready).
- **Rate limits** are per organization: `CATAPHRACT_RATE_LIMIT_PER_MIN` for API calls and `CATAPHRACT_SCAN_STARTS_PER_HOUR` for starting scans, jobs, discoveries and monitor runs. Unauthenticated traffic is limited per IP. Over-limit requests get 429 with `Retry-After`.
- **CI** (`.github/workflows/ci.yml`): lint, unit tests, a production-guard check, JS syntax checks, an image build, and a smoke test that boots the image in production mode.
- **Repository tests** don't run inside the container (no Docker socket is mounted). Remediation still performs static checks, re-tracing and Semgrep review.
- **GitHub App key:** mount the private key read-only (e.g. `./secrets/github-app.pem:/run/secrets/github-app.pem:ro`) and point `CATAPHRACT_GITHUB_APP_PRIVATE_KEY_PATH` at it.
- **Back up** the `cataphract-data` volume and store `CATAPHRACT_MASTER_KEY` separately; without the key, stored tokens can't be decrypted.

## Scaling: PostgreSQL and workers
- **Database:** set `CATAPHRACT_DATABASE_URL=postgresql://…` to use PostgreSQL (connection pool size `CATAPHRACT_DB_POOL_SIZE`). Without it, Cataphract uses SQLite in WAL mode, which suits a single node. The same schema and queries run on both; CI runs the whole test suite against each.
- **Roles** (`CATAPHRACT_ROLE`):
  - `all` (default): one process serves the API and runs every job in-process, as before.
  - `api`: serves the API and dashboard; scans, remediation jobs, monitor runs and discoveries are queued in the database.
  - `worker`: runs `python -m app.worker`, claims queued tasks (`CATAPHRACT_WORKER_CONCURRENCY` at a time) and runs the scheduler.
- **Queue guarantees:**
  - Tasks are claimed with `FOR UPDATE SKIP LOCKED`, so no two workers take the same task.
  - Workers heartbeat every 10 s. A task whose worker stops heartbeating for 60 s is requeued (2 attempts at most), then marked failed.
  - Exactly one worker runs the monitoring/ASM scheduler, elected through an expiring lease. If it dies, another worker takes over.
  - Cancelling a running scan sets a flag the worker sees on its next heartbeat; a queued scan is cancelled immediately.
  - Task payloads (which can hold scan credentials) are encrypted with the master key.
- **Validated locally** with one API node and two workers on PostgreSQL 16:
  - tasks were spread across both workers;
  - killing the scheduler-holding worker mid-scan moved the lease to the other worker, which requeued and completed the scan;
  - a running cancel took effect within one heartbeat.

## Cloud security (AWS, read-only)

Connect an AWS account by deploying the CloudFormation role shown on **Cloud security**. The role uses the AWS-managed
`SecurityAudit` and `ViewOnlyAccess` policies, trusts `CATAPHRACT_AWS_PRINCIPAL_ARN` and requires your organization's
external ID. Assessments use 1-hour `sts:AssumeRole` credentials kept in memory only. Every non-read API call, and
every read of secret material (object contents, secret values, parameters, decrypt), is refused in code before it is
signed. Results include configuration findings, IAM privilege analysis and evidence-backed attack paths. Every fix is
a proposal (CLI command or policy JSON). Cataphract never changes your infrastructure.

## Plans and billing

Plans are capability-based: higher tiers unlock different testing *methods* (authenticated testing, cross-user API
authorization, attack-path validation, verified remediation, AI agent testing), not just more scans. Everything is
defined in one catalog (`backend/app/catalog.py`, editable at runtime by platform admins) and enforced server-side by
`backend/app/entitlements.py`. See **PRODUCT_CATALOG.md** for tiers, prices (INR pricing hypotheses), bundles,
credits and the 14-day Professional trial, and **ARCHITECTURE.md** for how the gates work.

- Billing is off by default (self-hosted: every implemented capability, nothing metered). Set `CATAPHRACT_BILLING=1`.
- **Stripe:** `CATAPHRACT_STRIPE_SECRET_KEY`, `CATAPHRACT_STRIPE_WEBHOOK_SECRET` and `CATAPHRACT_STRIPE_PRICES` (JSON map
  of plan key to price ID). Phase-2 `CATAPHRACT_STRIPE_PRICE_TEAM` / `_ENTERPRISE` still map to Business / Enterprise Unified.
  Entitlements only change on signature-verified webhooks (idempotent, delayed events never roll state back).
- **Platform admin API** (`/api/admin`): accounts listed in `CATAPHRACT_PLATFORM_ADMINS`.
- **Razorpay** (India): hosted subscription and add-on checkout with HMAC-verified, idempotent webhooks
  (`CATAPHRACT_RAZORPAY_KEY_ID`, `_KEY_SECRET`, `_WEBHOOK_SECRET`, and `_PLANS`: a JSON map of plan key to Razorpay plan ID). Not yet verified against Razorpay test mode; see
  DEVELOPMENT_STATUS.md.

## Configuration
| Variable | Default | Purpose |
|---|---|---|
| `CATAPHRACT_MASTER_KEY` | generated in `data/master.key` | Fernet key that encrypts stored tokens. Set it explicitly in production and back it up |
| `CATAPHRACT_OPEN_SIGNUP` | `0` | allow sign-ups that create new orgs after the first user |
| `CATAPHRACT_REQUIRE_VERIFIED_TARGETS` | on with open sign-up or billing | active scans only against domains the org has verified |
| `CATAPHRACT_SESSION_HOURS` | `12` | session lifetime |
| `CATAPHRACT_ALLOW_PRIVATE` | `0` | allow private/loopback scan targets and GitLab hosts |
| `CATAPHRACT_GITHUB_APP_ID`, `_SLUG`, `_PRIVATE_KEY_PATH` | – | enable the GitHub App integration |
| `CATAPHRACT_GITHUB_CLIENT_ID`, `_CLIENT_SECRET` | – | verify the installing user owns the installation (recommended) |
| `CATAPHRACT_ALLOW_LOCAL_REPOS`, `CATAPHRACT_LOCAL_REPO_ROOT` | `0` | local git repositories (self-hosted only) |
| `CATAPHRACT_TEST_SANDBOX` | `docker` if available | `docker` or `none` |
| `CATAPHRACT_ALLOW_UNSANDBOXED_TESTS` | `0` | run repository tests on the host when there's no Docker. **These tests execute customer code** |
| `ANTHROPIC_API_KEY` | – | credentials for LLM agents (also requires the org-level opt-in) |
| `CATAPHRACT_LLM_PROVIDER`, `CATAPHRACT_LLM_BASE_URL`, `CATAPHRACT_LLM_API_KEY`, `CATAPHRACT_LLM_EXTRA_BODY` | `anthropic`, –, –, – | `openai` uses an OpenAI-compatible server (Nemotron, vLLM) instead of Claude; see [AI provider](docs/OPERATIONS.md#ai-provider) |
| `CATAPHRACT_INTEL`, `CATAPHRACT_INTEL_REFRESH_HOURS` | `1`, `12` | threat-intelligence feeds and their refresh interval |
| `CATAPHRACT_KEV_URL`, `CATAPHRACT_EPSS_API`, `CATAPHRACT_OSV_API` | CISA, FIRST, OSV.dev | feed endpoints (https required in production) |
| `CATAPHRACT_DEPSDEV_API`, `CATAPHRACT_LICENSES` | deps.dev, `1` | dependency licence lookups (https required in production); `0` uses lockfile licences only |
| `CATAPHRACT_LLM_MODEL`, `CATAPHRACT_LLM_EFFORT`, `CATAPHRACT_LLM_MAX_TOKENS_PER_JOB` | `claude-opus-5-5`, `high`, `600000` | LLM agent tuning |

### GitHub App setup (minimum permissions)
1. Create a GitHub App with these repository permissions: **Contents: Read & write**, **Pull requests: Read & write**, **Metadata: Read**. Request no account permissions and subscribe to no events.
2. Set the *Setup URL* to `https://<cataphract-host>/integrations/github/callback`. Turn on *Request user authorization (OAuth) during installation* and set the client ID and secret.
3. Download the private key and set `CATAPHRACT_GITHUB_APP_*`.

Cataphract requests 1-hour installation tokens, each scoped to **one repository** and only the permissions that operation needs. It never stores them.

### GitLab
Use a **project access token** with role Developer, scopes `api` and `write_repository`, and an expiry date. It's encrypted at rest. Self-hosted GitLab URLs go through the SSRF policy on every use.

## Security model highlights
- **Sessions:** server-side, stored as SHA-256 hashes; the cookie is HttpOnly and SameSite=Strict.
- **CSRF:** custom header plus an Origin check.
- **Passwords:** scrypt hashes; logins are throttled per account and per IP, with constant-time responses for unknown users.
- **Access control:** roles are viewer < member < admin < owner. Starting scans and jobs needs member; approving PRs, managing repositories and changing settings needs admin. Every query is scoped to the caller's org.
- **Git hardening:** no global config, no credential helpers, hooks disabled, https-only transports. Tokens are passed through environment config, never in URLs or `.git/config`. Mutations to a shared clone are serialised.
- **Repository code is untrusted:** it is executed only by test runs, and those run only in Docker or with explicit operator opt-in. LLM prompts treat repository content as data.

## Limitations (current stage)
- The deterministic tracer and playbooks cover Python (FastAPI, Flask, Django) for SQLi, XSS and open redirect. Other languages and vulnerability classes rely on Semgrep rules and the LLM engineer.
- Docker-sandboxed tests install dependencies with network access, inside the container only.
- In `CATAPHRACT_ROLE=all` mode, jobs run in-process: an interrupted job is marked failed on restart. Use `api` + `worker` roles for crash recovery.
- Pentest chains start from GET and form findings, path segments and JSON POST bodies. PUT/PATCH findings are never replayed, by design.
- The scanner's time-based SQL injection probes cover MySQL/MariaDB, PostgreSQL and SQL Server on at most six inputs per scan; the attack-path time oracle supports MySQL and PostgreSQL (SQLite has no sleep function).
- Not implemented: HTTP request smuggling and race-condition testing (both need raw connections and risk side effects). Code-security rules are pattern-based with file context; inter-procedural taint is Python only (JS/TS taint needs Semgrep). It reports the engine, the table count and which well-known sensitive tables exist.
- The Docker images (`api` and `worker` targets) are built and verified, including the full compose stack behind Caddy
  (see DEVELOPMENT_STATUS.md section 19). CI builds both and checks Chromium launches in the worker.
- **SSRF:** link-local and cloud-metadata addresses are always blocked, even when `CATAPHRACT_ALLOW_PRIVATE=1`.
