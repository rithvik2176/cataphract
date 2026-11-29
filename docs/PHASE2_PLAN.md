# Cataphract Phase 2: audit and implementation plan

## 1. Audit of the existing codebase (as of 2026-11-28)

| Area | What exists | Gaps and limitations |
|---|---|---|
| Scanning engine | `net.py` (SSRF-safe pinned client), `crawler.py`, 10 OWASP modules in `checks/`, `risk.py` (CVSS 3.1), `orchestrator.py` (async phases, cancel, per-module isolation). Validated against `testlab/`. | Finding IDs are random per scan, so the same issue can't be recognised across scans. Needed for remediation and monitoring. |
| Persistence | `db.py`: one SQLite table `scans` holding each scan as a JSON document | No users, orgs, repositories, credentials, jobs or audit log. Runs in a single process. |
| Authentication / authorization | **None.** Anyone who can reach port 8000 can start, read and delete scans. | Blocker: repository credentials can't be stored behind an unauthenticated API. |
| API | FastAPI REST plus static SPA, CSP and security headers | No CSRF protection (nothing needed it before auth), no tenancy scoping, no rate limiting |
| Frontend | Vanilla-JS SPA: scans, live progress, findings drawer, coverage, reports | No login, settings, repository or remediation views |
| Deployment | `run.ps1`, `requirements.txt` | No container, CI, migrations or tests. `ALLOW_PRIVATE` is a process-wide switch |
| Reusable pieces | `SafeClient` and `validate_url` (also for outbound GitLab/GitHub hosts), A03 manifest parsers, CVSS calculator, report renderer, UI primitives | |

## 2. Stage 1 (this iteration): tenancy foundation and the Autonomous Remediation Engine

1. **Tenancy and security foundation**
   - Users, organizations and memberships with roles (owner, admin, member, viewer).
   - Scrypt password hashes.
   - Server-side sessions: HttpOnly, SameSite=Strict, token stored hashed.
   - CSRF protection with a custom header plus an Origin check.
   - Login throttling and an audit log.
   - Scans scoped to an org.
   - Secrets encrypted at rest with Fernet (`CATAPHRACT_MASTER_KEY` or a generated key file).
2. **Repository integration**
   - **GitHub App:** installation flow with a signed state, installation verification, and short-lived installation tokens scoped per job to one repository and `contents:write` + `pull_requests:write`.
   - **GitLab:** project access token, encrypted. The instance URL goes through the SSRF guard.
   - **Local git:** dev and self-hosted only, behind a flag.
   - Repositories are associated with scan targets.
   - Git runs with hooks disabled and the token passed through environment config, never in URLs.
3. **Codebase intelligence**
   - Inventory: languages, frameworks, dependencies and config files.
   - Symbol and route index: Python `ast`; Tree-sitter for the other languages.
   - Pattern catalogs for sources, sinks, auth, validation and middleware.
   - Python taint tracer that follows calls one level deep.
   - Semgrep with bundled offline rules.
   - BM25 plus structural retrieval, so only small ranked snippets ever reach an LLM. Embeddings are left out on purpose: lexical and structural retrieval is enough to locate code, and embeddings would need another data egress.
4. **Root-cause classification**
   - Outcomes:
     - `confirmed_source`: the runtime finding is linked to a route, the parameter, and a taint path into a sink of the matching class.
     - `static_potential`: static analysis found the weakness but couldn't link it to the finding.
     - `runtime_only`: the finding is real at runtime but no source evidence was found.
     - `unmappable`: the finding can't be tied to source code.
   - Every cited location is checked against file contents, so a fabricated location can't get through.
5. **Agents.** Each has a declared spec: responsibilities, tool permissions, inputs, outputs, step limits and token limits.
   - **Codebase Explorer:** deterministic retrieval.
   - **Vulnerability Analyst:** deterministic tracer, plus an optional LLM with read-only tools.
   - **Remediation Engineer:** deterministic playbooks (Python SQLi, XSS, open redirect) or an LLM with a path-sandboxed edit tool.
   - **Test Engineer:** test discovery, generated regression tests (checked to fail before the patch and pass after), static checks, and test runs. Tests run only in a sandbox (Docker `--network none`) or with explicit opt-in.
   - **Security Reviewer:** an independent context that sees only the diff and finding. It re-runs taint analysis and Semgrep, applies diff heuristics, and can add an optional LLM verdict. Both the deterministic checks and the LLM must approve.
   - **Regression Analyst:** compares test results and the route inventory before and after, and recommends rollback.
6. **Workflow**
   - select finding → select repo → isolated worktree → explore → analyse → patch → test → review → regression → **human approval** → push branch and open a PR or MR (local repos: push the branch).
   - The pasted spec was cut off at workflow step 5; the remaining steps above follow from its other sections.
7. **UI:** login/registration, repositories, a remediation launcher in the findings drawer, a job timeline with code citations, data-flow trace, diff, tests and review verdicts, and settings for members, LLM opt-in and the agent catalog.

## 3. Later stages

All Phase 2 capabilities are built. The items below list what remains inside each one.

Spec audit (2026-11-29), checked line by line against the pasted Phase 2 brief:
- **2.1 "Manage repository permissions":** added a live provider-permission view with excess-access flags, plus per-repository policy: run and approve roles, LLM allowance, delivery mode, and protected paths.
- **2.2 "Dependency graph analysis":** added an internal module import graph for Python and JS/TS, with fan-in, cycles and transitive dependents. The Explorer and Regression Analyst use it.
- **2.4 Test Engineer "run linting and type checking":** added ruff with repository config, mypy, and sandboxed tsc. Each runs before and after the patch, and only introduced issues count. Unit and integration cases are reported separately.
- **Optional items not built:** embeddings and the Language Server Protocol were optional ("where justified" / "where useful"). BM25 retrieval with structural boosting covers retrieval without sending code to an embedding service, and AST and Tree-sitter indexing cover what an LSP would provide for these checks.

- **Automated pentesting (attack-path validation):** done in stage 9.
  - Chains proven findings:
    - traversal → files → secrets → offline JWT key proof → forged admin → privileged API;
    - SQLi → boolean oracle → DBMS fingerprint → schema and sensitive-table row counts;
    - command injection → id/whoami/uname;
    - SSRF → IMDS → IAM credentials (masked);
    - exposed files and client-side secrets → credentials;
    - XSS + non-HttpOnly cookie and credentialed CORS → inferred paths.
  - Enforced guardrails:
    - same-origin scope;
    - GET or finding-replay only, no redirects;
    - opt-ins for token forgery, OS commands and cloud credentials;
    - loot kept in memory only;
    - request budget and cancellation;
    - admin only, audited.
  - Each step is mapped to a MITRE ATT&CK technique.
  - Adds a web-scan SSRF check (A01-SSRF).
  - API-scan injection points (query, path-segment, JSON body) and time-based blind SQLi oracles (MySQL/PostgreSQL) are supported. PUT/PATCH findings are never replayed.

- **API security testing:** done in stage 3. OpenAPI/Swagger import and discovery, multi-identity BOLA/BFLA with learned ownership, JWT forgery, mass assignment, SSRF, inventory checks, and remediation mapping. GraphQL testing covers introspection, suggestion leaks, CSRF via GET/form mutations, batching, depth limits and anonymous sensitive-data access.
- **AI application security testing:** done in stage 5. It covers the OWASP LLM Top 10 with canary-verified probes: prompt injection, system-prompt leakage, secret disclosure, output handling and XSS, excessive agency, and consumption limits. Indirect injection through ingested documents and fetched web pages (Cataphract-hosted canary pages) is covered, including the markdown-image exfiltration channel.
- **Attack surface management:** done in stage 4.
  - Ownership-verified domains.
  - Discovery from CT, DNS, SANs and seeds.
  - Safe TCP and HTTP/TLS fingerprinting.
  - Exposure risks, including subdomain takeover.
  - Inventory diffing and alerts, plus a handoff to scans.
- **Vulnerability intelligence:** done in stage 8.
  - CISA KEV, FIRST EPSS and OSV feeds cached in the database.
  - Explainable P1–P4 prioritization for every finding, re-scored against current feeds whenever it's read.
  - `exploited` alerts when a CVE that affects an org enters KEV.
  - Repository dependency scanning across 9 lockfile and manifest formats, with real file and line locations, upgrade targets that fix every advisory, and import-based reachability hints.
  - CycloneDX export and CVE exposure lookup.
- **Continuous monitoring:** done in stage 2. Scheduled monitors, a fingerprint-based finding lifecycle (new, fixed, regressed, accepted), signed webhook and Slack alerts, and a monitoring dashboard with mean time to fix and risk trends.
- **SaaS infrastructure:** done in stages 6 and 7.
  - Production startup guard, health/readiness probes, per-tenant rate limits, a hardened container, compose with Caddy HTTPS, and CI.
  - SSO/OIDC: PKCE, nonce, browser-bound state, JWKS verification, verified-domain claims, just-in-time user creation, and enforcement with owner break-glass.
  - PostgreSQL through a portable adapter (SQLite stays the single-node default). CI runs the test suite on both.
  - Database-backed task queue with `api` and `worker` roles:
    - `SKIP LOCKED` claims, heartbeats, and a reaper that requeues stalled tasks;
    - a leased scheduler leader;
    - cancellation through the task row;
    - encrypted payloads.
  - Validated: worker crash recovery, and cancellation of running and queued tasks.
  - Billing:
    - plans with monthly metering and count limits (HTTP 402 when exceeded);
    - feature gates for SSO, LLM scans, LLM remediation and API scans;
    - Stripe Checkout;
    - a signature-verified, idempotent Stripe webhook.
  - Stripe customer portal and lapsed-subscription downgrades; e-mail alert channel over SMTP with TLS.
  - Not verified here: Stripe with real keys, the Docker image build, and live LLM calls (no keys or daemon in this environment).
