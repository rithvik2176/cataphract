# Phase 4, Sprint 1: Cataphract CLI architecture and technical design

Status: **approved 2026-12-06 with the recommended defaults (section 13).** Implementation follows the phases in
section 12, on branch `phase4-cli`; progress is tracked in section 14.
Base: branch `production-readiness` at `ebe0ead`. Phase 4 needs that branch merged first, because every new table
below is a versioned migration (`backend/app/migrations.py`), and that framework only exists on the branch.

Each claim about existing code comes from reading the code, not the docs. File references are
`path:line` at `ebe0ead`.

---

## 1. Existing architecture assessment

### 1.1 What exists and can be reused

| Capability | Where | State |
|---|---|---|
| Session auth (cookie + CSRF header), roles viewer < member < admin < owner, MFA, SSO with enforcement | `security.py:107-191`, `api_auth.py`, `sso.py` | Production-grade. Browser only. |
| Organization API keys `ctph_<id>_<secret>`, SHA-256 at rest, hard-coded allow-list | `api_keys.py:32-65`, guard in `main.py:72-88` | Works for CI. Not suitable as developer credentials (see 1.2, P1). |
| Code analysis engine: rule SAST (`codeintel/sast.py`), Python inter-procedural taint (`pyindex.py`), Semgrep taint rules (`engine.py:36`), secrets incl. git history (`secrets_scan.py`), IaC (`iac.py`), merge and dedupe with stable fingerprints (`code_findings.py:47,100`) | `backend/app/codeintel/` | Solid. Imports nothing from the app except `config.SEMGREP_BIN` and `checks/signatures.py`, so it can be extracted. |
| Dependency SCA, licenses, SBOM, container images | `intel/sca.py`, `intel/images.py`, `api_intel.py` | Server-side; works from a connected repository or an image reference. |
| Code findings to SARIF with code flows | `report.py:262` (`code_sarif`), `GET /api/repos/{id}/code-findings.sarif` | Reusable as is. |
| Web scan findings to JSON/SARIF/HTML/CSV | `report.py`, `GET /api/scans/{id}/report.{fmt}` | Reusable as is. |
| Remediation pipeline: isolated git worktree, then Explorer, Analyst, Test Engineer, Engineer, Reviewer, Regression Analyst, then READY, then human approval, then branch/PR/patch | `remediation/orchestrator.py:97-209`, `remediation/agents.py` | Strong pipeline. Entry point accepts web-scan findings only (1.2, P4). |
| Repository policy: `run_min_role`, `approve_min_role`, `allow_llm`, `delivery`, `mode` (suggestion/assisted/autonomous), `protected_paths`; enforced server-side | `repos/policy.py`, `api_remediation.py:60-64,113-116`, `orchestrator.py:141,229` | Reusable as the base of the hybrid policy. |
| Live fix verification (retest of one check family, fingerprint comparison, own record) | `verify.py`, `finding_verifications` table | Web findings only. |
| Nine-agent assessment workflow with persisted steps, budgets and **approval checkpoints** | `agents/workflow.py`, `agents/runtime.py:26,128-170`, `api_agents.py` | The `agent_approvals` pattern is a good model for remediation approvals. |
| Durable task queue with leases, heartbeats, reaper, sealed payloads | `taskqueue.py` | Reuse for every long-running CLI operation. |
| Audit log | `store.audit()` (`store.py:179`), `GET /api/org/audit` | Reuse. Needs device and token attribution. |
| Entitlements: `web.sast`, `web.sast_deep`, `web.iac_scan`, `web.remediation_assisted`, `web.remediation_ai`, `web.remediation_autonomous`, `platform.cicd` | `entitlements.py`, `catalog.py` | Reuse. CLI gating is a product decision (section 13). |
| Standalone pre-commit checker (secrets + OSV), GitHub Action, GitLab template | `integrations/cli/cataphract_check.py`, `integrations/github-action/action.yml`, `integrations/gitlab/` | The "CLI" that exists today is this script. It does not talk to Cataphract at all. |
| Test sandbox: Docker, `--network none` for repository code, read-only source during dependency install | `remediation/testing.py:62,142-196` | Correct when enabled. **Disabled in production images** (`docs/OPERATIONS.md:111`). |

### 1.2 Architectural problems found (fix these before adding abstractions)

**P1. No developer credential.** Two principals exist:
- A browser session (cookie + CSRF).
- An org API key. The key resolves to `Principal(created_by, …, role="member", auth_method="api_key")` (`api_keys.py:61`).

Org API keys have these problems as developer credentials:
- **Wrong identity.** A key acts as the admin who created it. Every action a CLI user took would be attributed to someone else in the audit log.
- **Survives its creator.** `principal_for` joins only `orgs`, never `memberships` or `users` (`api_keys.py:53`). A removed or disabled admin's keys keep working. That is acceptable for org-owned CI keys, but unacceptable for a personal credential.
- **Ignores SSO enforcement.** `principal_from_request` enforces SSO (`security.py:165`). Keys bypass that check entirely.
- **Scopes are not enforced.** The `scopes` column is written as `["ci"]` and never read. Authorization is a regex allow-list in middleware (`api_keys.py:34-36`).
- **Password login fails for SSO orgs.** In an org that enforces SSO, non-owner password sessions are rejected. So the CLI cannot log in with a password; it needs a browser-mediated flow.

**P2. Code findings have no identity of their own.**
- **Code findings:** each repository has one JSON blob, `repositories.intel`, which `analyze_repo` overwrites on every run (`api_repos.py:337`). There is no per-finding ID and no `GET` for a single finding.
- **Web findings:** these live inside `scans.doc` with per-scan IDs.
- **Other stores:** dependency, image and cloud findings each have their own store.
- **Monitors:** `finding_state` (`store.py:51`) tracks lifecycle, but only per monitor.
- **Two fingerprint namespaces:** web findings hash `check|path|parameter` (`verify.py`, `api_remediation.py:53`), while code findings hash `rule|file|normalised code` (`code_findings.py:47`).

Without a finding index, the CLI cannot implement `finding <id>`, `investigate <id>`, `fix <id>` or `verify <id>`.

**P3. Code analysis only runs on a server-side clone, synchronously, on the API node.**
- `POST /api/repos/{id}/analyze` fetches the repository's configured remote branch (`engine.py:170-204`). It runs inside the request through `asyncio.to_thread` (`api_repos.py:331`), not through the task queue.
- There is no way to analyze uncommitted work, staged content, or a diff. So `scan --staged` and `--changed` have no server path today.
- Running a multi-minute analysis on a web node contradicts the API/worker split that production readiness introduced.
- Analyzing a feature branch would overwrite the default branch's results (single `intel` column).

**P4. Remediation only accepts web-scan findings, and only from connected remotes.**
- `StartJob` requires `scan_id` + `finding_id` (`api_remediation.py:37-41`).
- `mapping.investigate()` maps a runtime URL and parameter to a route (`mapping.py:57-140`).
- A SAST or secret finding cannot be remediated.
- The pipeline needs a server-side clone (`orchestrator.py:105-108`). It cannot work on a developer's local, unpushed code.

**P5. Policy enforcement lives in HTTP handlers.**
- The role, mode, entitlement and branch checks for starting a job are written inline in `start_job` (`api_remediation.py:45-81`).
- The approval checks are inline in `approve` (`api_remediation.py:109-117`).
- A second API surface (the CLI) would either duplicate these checks, which invites drift, or call one handler from another.
- These checks must move into a service layer before anything new calls them.

**P6. "Autonomous" mode is not risk-tiered.**
- `_maybe_autopublish` opens a draft PR for any finding class once the regression test proves the fix and the reviewer approves (`orchestrator.py:229-249`). That includes changes to authentication, access control and crypto.
- The hybrid model requires those classes to never be applied autonomously.

**P7. Production never executes repository tests.**
- Production images ship `CATAPHRACT_TEST_SANDBOX=none` (no Docker socket). With that setting, `sandbox_mode()` returns `disabled` unless unsandboxed tests are allowed, and production refuses unsandboxed tests (`deploy.py:16`).
- So in production, `tests.fix_verified` is never true. Autonomous publication can never trigger, and "test execution before approval" is not met.
- This needs a dedicated sandbox runner, not a Docker socket on the worker.

**P8. The existing CLI duplicates and drifts from the engine.** `integrations/cli/cataphract_check.py` carries its own copy of the secret signatures, and they have already diverged from `codeintel/secrets_scan.py` and `checks/signatures.py`:
- **Anthropic keys:** the script accepts `{40,}` trailing characters; the engine requires `{80,}`.
- **GitLab tokens:** the script matches `{20,}`; the engine matches exactly `{20}`.
- **Missing signatures:** the script has no Azure, Hugging Face or database-URL signatures.
- **Second OSV client:** it has its own OSV client, separate from `intel/sca.py`.

The new CLI must not become a third copy.

**P9. Verification is web-only.** `verify.py` re-runs a live check family. For code findings there is no "is it gone" check, and no record linking a fix job to an independent re-analysis.

**P10. The patch can be downloaded before it is approved.** `GET /api/remediation/jobs/{id}/patch.diff` is open to any viewer as soon as the job is `ready` (`api_remediation.py:129-140`). This is fine for review, but it means "approval" today governs only what Cataphract pushes, not what a developer applies. The design below makes that boundary explicit instead of pretending the server controls a developer's working tree (section 9.4).

---

## 2. CLI technology recommendation

**Python 3.10+, distributed as the `cataphract` package (`pipx install cataphract` / `uv tool install cataphract`).**

| Option | For | Against |
|---|---|---|
| **Python** (recommended) | Same language as the engine. Local mode can import the extracted engine package instead of duplicating it (the requirement "do not duplicate the security engine"). Team expertise, shared pydantic models, existing hash-locked build tooling (`requirements*.lock`, uv). | Needs a Python runtime; startup ~150 ms. A standalone build (PyInstaller) can come later for people without Python. |
| Go / Rust single binary | Fast startup, one file, easy distribution. | Local scanning would require re-implementing the engine, which is the duplication the brief forbids. Or the CLI would be remote-only. |
| Node | npm reach | Same duplication problem; no team advantage. |

Dependencies are deliberately few, because a CLI that handles credentials is supply-chain sensitive. All are hash-locked like the server:
- **`click`:** command tree, with consistent help and exit codes.
- **`httpx`:** already a server dependency. Gives HTTP/2, timeouts, and transport injection for tests.
- **`keyring`:** OS credential stores.
- **`pydantic` v2:** response models, shared with the server where useful.
- **`rich`:** tables and progress. Optional; the CLI falls back to plain text.
- **`cataphract-engine`:** an optional extra (`pip install cataphract[local]`) for local scanning.

Rejected: Typer, which adds a layer over click with no benefit at this size.

---

## 3. CLI package structure

A new top-level `cli/` directory, a sibling of `backend/`, released on its own version line. The engine is extracted in phase C (section 12).

```
cli/
  pyproject.toml                 name = "cataphract", entry point: cataphract = cataphract_cli.main:cli
  requirements.lock              hash-locked, generated like backend locks
  src/cataphract_cli/
    __main__.py                  python -m cataphract_cli
    main.py                      root group; global options --profile --server --json --no-color --debug --timeout
    exitcodes.py                 the exit-code contract (4.1)
    commands/
      auth.py                    login / status / logout
      project.py                 init / status
      scan.py                    scan [--staged|--changed|--full]
      findings.py                findings, finding <id>
      investigate.py             investigate <id>
      fix.py                     fix <id> [--approve] [--dry-run] [--revert]
      verify.py                  verify <id>
      report.py                  report [--format]
    api/
      client.py                  httpx client: base URL pinning, auth header, refresh-on-401, retries with jitter,
                                 version negotiation (GET /api/v1/meta), redaction hook for --debug
      models.py                  pydantic response models for /api/v1
      errors.py                  HTTP problem to typed error to exit code
    (as built: api.py = client + refresh; credentials.py = keyring / opt-in file store + refresh lock;
     config.py = profiles, origin rules, untrusted project file; commands/auth.py = device-flow client;
     phase B: git/safe_git.py, git/scope.py, git/snapshot.py; commands/project.py, scan.py, findings.py (+ report))
    auth/
      device_flow.py             RFC 8628 device authorization grant client
      credentials.py             keyring store; file fallback only with explicit opt-in
      session.py                 access-token cache, refresh rotation under a cross-process lock
    config/
      user.py                    <config dir>/config.json (profiles: server)
      project.py                 .cataphract.toml reader. UNTRUSTED input (section 10)
    git/
      safe_git.py                git runner with hostile-repo hardening (10.3)
      scope.py                   staged / changed / full file selection, merge-base resolution
      snapshot.py                tar.zst builder, manifest + SHA-256, size and count limits, ignore rules
    patch/
      apply.py                   validate diff paths, git apply --check, backup ref, apply, record
      rollback.py                reverse-apply from the stored patch
    local/
      engine.py                  adapter to cataphract_engine (absent when the [local] extra isn't installed)
    output/
      render.py                  tables, finding detail, diff view; --json mirrors API models
  tests/                         see section 11
packages/engine/                 (phase C) cataphract_engine: sast, secrets_scan, iac, signatures, code_findings
```

Server-side additions, all in the existing `backend/app/` layout:

```
backend/app/
  services/                      NEW: policy and business logic moved out of handlers (fixes P5)
    remediation_service.py       start_job / approve / discard / apply_grant checks, used by old and v1 routes
    findings_service.py          finding index reads, ID resolution, tenancy-scoped lookups
    analysis_service.py          code analysis orchestration (snapshot or clone) through the task queue
  cli_auth.py                    device codes, CLI devices, personal tokens, scope checks
  projects.py                    project <-> repository link, consent records
  snapshots.py                   upload intake, safe extraction, encryption at rest, retention
  findings_index.py              ingestion from web scans / code analyses / SCA into the `findings` table
  remediation/autonomy.py        risk-tier classifier (section 9)
  remediation/investigate_code.py  investigation entry for code findings (complements mapping.investigate)
  api_v1.py                      /api/v1 router (thin: validation + service calls)
  sandbox/runner.py              client for the dedicated test sandbox service (section 9.5)
frontend/
  device.html route (#/device)   approve a CLI login in the console
```

---

## 4. Command specifications

### 4.1 Global contract

- **Global options:** `--profile NAME`, `--server URL` (overrides the profile), `--json` (machine output: exactly the API models), `--no-color`, `--debug` (request IDs and timings, secrets redacted), `--timeout SECONDS`.
- **Environment variables for CI:**
  - `CATAPHRACT_TOKEN`: a personal access token or an org `ctph_` key. Never written to disk.
  - `CATAPHRACT_SERVER`, `CATAPHRACT_PROFILE`.
  - `CATAPHRACT_NO_KEYRING=1` forces env-only operation.
- **Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Success. For gating commands (`scan`, `verify`): nothing at or above `--fail-on`, or the finding is verified fixed. |
| 1 | Findings at or above `--fail-on`, or verification `still_reproducible` |
| 2 | Usage error |
| 3 | Not authenticated / token expired and refresh failed |
| 4 | Denied by server policy (role, scope, tier, entitlement, consent) |
| 5 | Server or network error |
| 6 | Timed out waiting (the operation continues server-side; the ID is printed) |
| 7 | Consent required (the project has not consented to the upload this scope needs) |
| 8 | Inconclusive (verification could not decide) |

- **Request IDs:** every server error prints its `X-Request-ID` (already emitted by `observability.py`), so support can trace it.

### 4.2 Commands

Status column: **E** = exists server-side, **P** = partly exists, **N** = new.

| Command | Behaviour | Server calls | Status |
|---|---|---|---|
| `auth login [--server URL] [--org ID] [--no-browser] [--insecure-file-store]` | Device flow (section 5): prints the verification URL and user code, opens the browser unless `--no-browser`, polls, stores the refresh token in the OS keyring, prints user, org, role and scopes. With several orgs, the org is chosen on the approval page. | `POST /api/v1/auth/device`, `POST /api/v1/auth/token` | N |
| `auth status` | Server, org, user, role, granted scopes, token expiry, storage backend, CLI and server versions, compatibility. Exits 3 if not logged in. | `GET /api/v1/auth/whoami`, `GET /api/v1/meta` | N |
| `auth logout [--all-devices]` | Revokes the refresh token server-side, then deletes it locally. Local deletion happens even if the server is unreachable (and says so). `--all-devices` revokes every CLI device of this user. | `POST /api/v1/auth/revoke` | N |
| `project init [--name] [--consent none\|changed\|full] [--link REPO_ID] [--yes]` | Detects the git root, the remote URL (credentials stripped) and the default branch. If the org already has a connected repository with the same normalised remote, offers to link it, so remediation can use the GitHub/GitLab integration. Otherwise creates a CLI project. Shows the exact consent text (what is uploaded, retention, who can see it) and records the consent server-side. Writes `.cataphract.toml` (project ID and server origin, no secrets). | `POST /api/v1/projects`, `PUT /api/v1/projects/{id}/consent` | N (reuses the `repositories` table, P) |
| `project status` | Project, linked repository, consent, last analysis (commit, scope, age), open findings by severity and tier, policy (mode, delivery, approver role, protected paths), entitlements relevant to the CLI. | `GET /api/v1/projects/{id}` | N |
| `scan` | Default scope from the project config (initial default: `--changed`). | see scope rows | P |
| `scan --staged` | Scans exactly what `git commit` would record (index blobs via `git show :path`), not the working tree. With consent `none`, or `--local`: runs the local engine only (secrets, rules, IaC), with no upload; this is the pre-commit path. Otherwise uploads a snapshot of the staged tree and reports **only findings in staged files**. | local engine, or `POST …/snapshots` + `POST …/analyses` | N |
| `scan --changed [--base REF]` | Files changed since `merge-base(HEAD, base)` (default: the project's default branch), including uncommitted edits. Uploads per consent (`changed` = changed files only; `full` = full tracked tree, results filtered to changed files). Reports **new** findings (baseline = last analysis of the base). | same | N |
| `scan --full` | All tracked files (`git ls-files`), honouring `.gitignore` and `.cataphractignore`. Requires consent `full`. | same | N |
| `scan` common options | `--fail-on SEV` (default `high`), `--wait/--no-wait`, `--format table\|json\|sarif`, `--output FILE`, `--local`, `--history` (git-history secrets; needs `web.sast_deep`) | | |
| `findings [--project] [--status open\|fixed\|accepted\|all] [--severity >=SEV] [--source code\|web\|dependency\|cloud\|image] [--tier low\|medium\|high] [--limit N]` | Paginated list from the finding index, newest-first within severity. | `GET /api/v1/findings` | N (index) |
| `finding <id>` | Full detail: title, severity, confidence, engines that agreed, location (`file:line` or URL + parameter), trace or data flow, evidence (secrets masked), CWE/OWASP, risk tier with reasons, history (analyses seen, jobs, verifications). Unique prefixes accepted. | `GET /api/v1/findings/{id}` | N (data exists, P) |
| `investigate <id> [--wait]` | Starts an investigation job (no patching). Prints: root cause, data flow, entry point and reachability, related findings across engines, attack-path context (web findings), recommended fix, risk tier and why. | `POST /api/v1/findings/{id}/investigations`, `GET /api/v1/investigations/{id}` | P (Explorer/Analyst + `mapping.investigate` exist; code-finding entry is new) |
| `fix <id>` | Starts a remediation job against the current snapshot or the linked repository's ref. Waits; shows the diff, tests, review and regression verdicts, and the tier. Then: **low** + policy `auto`: requests an apply grant and applies locally. **Medium**: stops with "approval required" (exit 4) unless `--approve`. **High**: recommendation only; never a patch to apply. | `POST /api/v1/findings/{id}/remediations`, `GET /api/v1/remediations/{job}`, `GET …/patch`, `POST …/apply-grant`, `POST …/applied` | P (pipeline exists; code findings, tiers, grants are new) |
| `fix <id> --approve` | Same, but submits a human approval. **The server decides** whether this user, token scope, tier and repository policy allow it. High tier is always 403. Org API keys are always 403. | `POST /api/v1/remediations/{job}/approve` | P (`/approve` exists; tier and scope checks are new) |
| `fix <id> --dry-run` / `--no-apply` / `--revert` | Show only / approve without applying (server delivery: PR or branch) / reverse a patch this CLI applied (from `.git/cataphract/applied/<job>.diff`) | | N |
| `verify <id> [--wait]` | Code findings: snapshot of the current state; the server re-analyzes and runs the job's regression test in the sandbox when there is one. Web findings: existing live retest. Prints `fixed` / `still_reproducible` / `inconclusive` (exit 0 / 1 / 8). | `POST /api/v1/findings/{id}/verifications`, `GET /api/v1/verifications/{id}` | P (web: E; code: N) |
| `report [--format table\|json\|sarif\|html] [--output FILE] [--analysis ID]` | Project report from the latest analysis (or a given one). SARIF reuses `report.code_sarif`; JSON is the v1 finding model. | `GET /api/v1/projects/{id}/report?format=` | P |

---

## 5. Authentication and credential storage

### 5.1 Login: OAuth 2.0 Device Authorization Grant (RFC 8628), implemented by Cataphract

Why this flow:
- It works for SSO-enforced orgs and MFA, because approval happens in a real browser session that already passes `principal_from_request`.
- Passwords never touch the CLI.
- It works over SSH and on headless machines (`--no-browser`).

```
CLI                                   Server                                   Browser (console session)
 | POST /api/v1/auth/device            |                                          |
 |  {client:"cataphract-cli", version, |                                          |
 |   hostname, os}                     |-- store device_code_hash, user_code,      |
 |<- device_code, user_code(XXXX-XXXX),|   expires 10 min, status pending         |
 |   verification_uri, interval 5s     |                                          |
 | print code, open browser ---------------------------------------------------->  | /#/device?code=XXXX-XXXX
 |                                     |<- GET /api/v1/auth/device/XXXX-XXXX      | shows client, hostname, IP, time,
 |                                     |                                          | requested scopes, org picker
 |                                     |<- POST …/XXXX-XXXX/approve {org, scopes} | (session + CSRF; SSO rules apply)
 | POST /api/v1/auth/token             |                                          |
 |  grant=device_code (poll)           |-- issue access (1 h) + refresh (30 d,    |
 |<- access_token, refresh_token,      |   rotating), bound to cli_devices row    |
 |   scopes, org, user                 |                                          |
```

Rules:
- **User code:** 8 characters from an unambiguous alphabet, single use, 10-minute expiry. Polling is rate-limited per device code (`slow_down` per RFC 8628). Approval is rate-limited per user.
- **Anti-phishing on the approval page:** it shows the requesting hostname and IP. The user must confirm that the code matches the one in their terminal.
- **Scopes:** chosen on approval, never wider than the user's role allows at that moment.
  - `read`: findings, projects, reports.
  - `scan`: upload snapshots, start analyses.
  - `remediate`: start investigations, fix jobs and verifications.
  - `approve`: approve medium-tier fixes. Offered only if the user meets the org's highest `approve_min_role`. The org can disable CLI approvals entirely (section 9.3).

### 5.2 Token format and server storage

- **Access token:** `ctpa_<id>_<secret>`. **Refresh token:** `ctpr_<id>_<secret>`. These prefixes are distinct from org keys (`ctph_`) and are recognised by secret scanners: the signature is added to `checks/signatures.py`, so leaked CLI tokens are detected by Cataphract itself.
- **Storage:** only SHA-256 hashes are stored, as for `api_keys`. Comparison uses `hmac.compare_digest`.
- **Refresh rotation:** every refresh issues a new pair. Presenting a refresh token that was already used revokes the whole device (reuse detection).
- **Principal resolution, on every request:**
  - joins `cli_tokens → cli_devices → users → memberships → orgs`;
  - rejects disabled users and removed memberships (fixes P1 for personal credentials);
  - uses the **live** role, so a role downgrade immediately narrows what scopes can do;
  - applies the SSO-enforcement rule: a device approved from a password session is rejected once the org enforces SSO (owner break-glass excepted, matching `security.py:165`).
- **Revocation:** a user can revoke their own devices, and an admin can revoke any device in the org. Removing a member deletes their devices.
- **New tables (migration 4):**
  - `cli_device_codes(id, device_code_hash, user_code, client, hostname, ip, status, org_id, user_id, scopes, created, expires)`
  - `cli_devices(id, org_id, user_id, name, hostname, os, scopes, created, last_used, revoked, approved_session_method)`
  - `cli_tokens(id, device_id, kind access|refresh, secret_hash, expires, used, created)`
- **Org API keys (`ctph_`)** keep working for CI with the existing allow-list. The v1 read, scan and report routes are added to that list, but approve, fix and the `remediate` routes are not. CI can scan and gate. It can never approve.

### 5.3 Client-side storage

| Item | Where | Notes |
|---|---|---|
| Refresh token | OS keyring (Windows Credential Manager, macOS Keychain, Secret Service/libsecret), service `cataphract`, account `<profile>@<server-origin>` | Never in config files. |
| Access token (1 h) | Same keyring entry as the refresh token | *Changed during phase A:* keeping it in memory only would make every CLI process refresh. Refresh tokens are single use, so two processes refreshing at once (a pre-commit hook and a shell command) would trigger reuse detection and revoke the device. Refreshes also run under a cross-process lock. |
| No keyring available (headless Linux) | **Refuse by default.** `--insecure-file-store` writes `<config dir>/credentials.json` with mode 0600 (on Windows, a user-only ACL); later runs use that file. | For CI use `CATAPHRACT_TOKEN` instead. |
| Profiles | `<config dir>/config.json` (`%APPDATA%\cataphract`, `~/Library/Application Support/cataphract`, `$XDG_CONFIG_HOME/cataphract`): server origin per profile | No secrets. JSON because only the CLI writes it. |
| Project | `.cataphract.toml` in the repo: project ID, server origin, include/exclude globs | Committed; treated as untrusted (10.3). |

Tokens are **bound to the server origin**. If `.cataphract.toml` or `--server` names a different origin than the stored credential, the CLI never sends that credential there. It stops and asks the user to log in to that server explicitly. This blocks the attack where a malicious repository points the CLI at an attacker's server to harvest tokens.

---

## 6. Backend service reuse map

| CLI need | Reused as is | Reused after refactor | New |
|---|---|---|---|
| Identity, roles, MFA, SSO | `security.Principal`, `require()`, roles, sessions, SSO enforcement | `principal_from_request` gains a bearer branch for `ctpa_` | `cli_auth.py` |
| CI usage | `api_keys.py` keys, `evaluate()` gate logic | allow-list extended to v1 read/scan/report | n/a |
| Code analysis | `CodeIntel`, `code_findings.build/merge/fingerprint/baseline_diff`, `sast`, `secrets_scan`, `iac`, `run_semgrep` | `analyze_branch` split into `prepare_source()` (clone **or** snapshot) + `analyze_tree()`; runs as task kind `code_analysis` on workers (fixes P3) | `snapshots.py`, `code_analyses` table |
| Plan gating of results | `gate_code_findings()` (`api_repos.py:343`) | moved into `findings_service` so v1 and the console share it | n/a |
| Dependency findings | `intel/sca.py`, `intel/service.py` | callable on a snapshot path, not only a repo | n/a |
| Finding identity | fingerprints from `code_findings.fingerprint` and the web `check\|path\|param` hash | namespaced as `code:`, `web:`, `dep:`, `cloud:`, `img:` | `findings` index (P2) |
| Investigation | `agents.Explorer`, `agents.Analyst`, `mapping.investigate` (web), `graph.py`/`chains.py` attack paths | `JobManager` gains an `investigate` mode (stops after Analyst) | `investigate_code.py` for code findings |
| Remediation | `JobManager._pipeline`, all six remediation agents, `repo_policy`, `protected_hits`, `pr_body`, `publish` | `create()` accepts a normalised finding of any source and a source = clone or snapshot; checks move to `remediation_service` (P4, P5) | `autonomy.py` tiers, apply grants |
| Approvals | `agent_approvals` pattern (`runtime.py`) | n/a | `remediation_approvals` table modelled on it |
| Tests | `testing.run_tests`, `_sandbox_cmd`, `quality_checks` | executor swapped to a sandbox-runner client when configured | sandbox runner (P7) |
| Verification | `verify.py` (web) | `finding_verifications` gains `source` and `analysis_id` | code verification path |
| Reports | `report.to_json`, `to_sarif`, `code_sarif` | n/a | project report endpoint |
| Long-running work | `taskqueue.enqueue/claim/heartbeat/reap` | new kinds: `code_analysis`, `investigation`, `code_verification` | n/a |
| Audit | `store.audit` | `meta` always carries `{via: cli\|console\|api_key, device_id, token_id}` | new event names (10.5) |
| Retention | `retention.py` sweep | new rules for snapshots, analyses, device codes | n/a |

---

## 7. API endpoints

All new CLI routes live under **`/api/v1/`**, a versioned contract the CLI can rely on while the console keeps its unversioned `/api/*`. Handlers are thin and call the services, so the console and the CLI enforce identical rules. Every lookup is `WHERE id=? AND org_id=?`.

| Method + route | Auth | Scope | Purpose |
|---|---|---|---|
| `GET /api/v1/meta` | public | n/a | Server version, minimum and recommended CLI version, feature flags (local engine compatible, sandbox available, CLI approvals allowed) |
| `POST /api/v1/auth/device` | public, rate-limited | n/a | Start device authorization |
| `GET /api/v1/auth/device/{user_code}` | session | n/a | Approval page data |
| `POST /api/v1/auth/device/{user_code}/approve` · `/deny` | session + CSRF | n/a | Approve with org and scopes / deny |
| `POST /api/v1/auth/token` | public, rate-limited | n/a | `device_code` and `refresh_token` grants |
| `POST /api/v1/auth/revoke` | bearer | any | Revoke this device (or all of the user's devices) |
| `GET /api/v1/auth/whoami` | bearer or key | any | Identity, org, live role, scopes, token expiry |
| `GET /api/me/cli-devices` · `DELETE /api/me/cli-devices/{id}` | session | n/a | User manages own devices (console) |
| `GET /api/org/cli-devices` · `DELETE /api/org/cli-devices/{id}` | session, admin | n/a | Admin oversight and revocation |
| `POST /api/v1/projects` | bearer | `scan` (+ admin to create a new repository row, matching `POST /api/repos`) | Create or link a project |
| `GET /api/v1/projects/{id}` | bearer or key | `read` | Status |
| `PUT /api/v1/projects/{id}/consent` | bearer, admin (configurable) | `scan` | Record upload consent (mode, history, retention acknowledgement) |
| `POST /api/v1/projects/{id}/snapshots` | bearer or key | `scan` | Upload a `tar.zst` with a manifest (paths, sizes, SHA-256, scope, base/head commit). 413 above limits; 412 if consent doesn't cover the scope |
| `POST /api/v1/projects/{id}/analyses` | bearer or key | `scan` | `{snapshot_id \| ref, scope, changed_files, history}`, queued as `code_analysis` |
| `GET /api/v1/analyses/{id}` | bearer or key | `read` | Status, summary, new/fixed vs baseline, findings in scope |
| `GET /api/v1/findings` | bearer or key | `read` | Filtered, cursor-paginated index |
| `GET /api/v1/findings/{id}` | bearer or key | `read` | Detail (plan-gated like `gate_code_findings`) |
| `POST /api/v1/findings/{id}/investigations` · `GET /api/v1/investigations/{id}` | bearer | `remediate` | Investigation jobs |
| `POST /api/v1/findings/{id}/remediations` | bearer | `remediate` | Start a fix job (policy and entitlement checks in `remediation_service`) |
| `GET /api/v1/remediations/{job}` | bearer | `read` | Job status, tier, reasons, verdicts |
| `GET /api/v1/remediations/{job}/patch` | bearer | `read` | Diff **for review** |
| `POST /api/v1/remediations/{job}/approve` | bearer (personal only) | `approve` | Human approval; server enforces tier, role, repository policy, org CLI-approval setting |
| `POST /api/v1/remediations/{job}/apply-grant` | bearer | `remediate` | Returns `{grant_id, diff, base_commit, files}` only when the job is approved (low/auto or medium/approved); audit-logged |
| `POST /api/v1/remediations/{job}/applied` | bearer | `remediate` | CLI reports `{grant_id, result, head_commit}`, or a revert |
| `POST /api/v1/remediations/{job}/discard` | bearer | `remediate` | Existing discard semantics |
| `POST /api/v1/findings/{id}/verifications` · `GET /api/v1/verifications/{id}` | bearer or key | `remediate` (key: read-only status) | Code or web verification |
| `GET /api/v1/projects/{id}/report?format=json\|sarif\|html&analysis=` | bearer or key | `read` | Report |

The existing routes stay unchanged for the console. `POST /api/remediation/jobs` and `/approve` are re-pointed at `remediation_service`, so they gain the tier checks too. That is a behaviour change, called out in section 9.6.

New tables (migrations 4 to 8, in `migrations.MIGRATIONS`, SQLite and PostgreSQL compatible via the existing DDL tokens):

1. **migration 4:** `cli_device_codes`, `cli_devices`, `cli_tokens`.
2. **migration 5:** `projects` as columns on `repositories`: `source` (`clone` | `cli`), `consent` JSON, `remote_fingerprint`. Reusing the table keeps policy, jobs and the console working.
3. **migration 6:** `snapshots(id, org_id, repo_id, scope, sha256, bytes, files, base_commit, head_commit, path, created_by, created, expires, deleted)` and `code_analyses(id, org_id, repo_id, snapshot_id, ref, commit, scope, status, result, created, finished, created_by)`. `repositories.intel` is kept as the latest default-branch result for the console.
4. **migration 7:** `findings(id, org_id, repo_id, asset_id, source, fingerprint, check_id, title, severity, confidence, status, tier, tier_reasons, location JSON, first_seen, last_seen, last_ref, fixed_at)`, unique `(org_id, source, fingerprint)`.
5. **migration 8:** `remediation_approvals(id, org_id, job_id, tier, decision, decided_by, via, device_id, justification, created)`, `apply_grants(id, org_id, job_id, user_id, device_id, created, reported, result)`, `finding_verifications` gains `source`, `analysis_id`.

---

## 8. Local versus remote scanning

| | Local (CLI machine) | Remote (Cataphract workers) |
|---|---|---|
| Engines | Rule SAST, secrets (working tree / staged), IaC: pure-Python parts of the engine, via `cataphract_engine` | Everything: plus Python taint across files, Semgrep taint rules, git-history secrets, SCA with advisory intelligence, investigation, remediation, verification |
| Source leaves the machine | Never | Only with recorded consent, only the files the scope needs |
| Speed | Under 2 s for a typical commit | Upload + queue + analysis: tens of seconds to minutes |
| Results stored | No (printed; `--json`/SARIF to file) | Yes, in the finding index, with history |
| Use | `scan --staged` pre-commit hook, consent `none` projects, offline | `scan --changed` in PRs, `--full`, everything after `scan` |

**One engine, two places.** Phase C extracts `codeintel/{sast,secrets_scan,iac,code_findings}.py` and `checks/signatures.py` into `packages/engine/cataphract_engine`. The backend then imports from it, so the code is moved, not copied. The CLI's `[local]` extra installs the same package, pinned to a version range the server advertises in `/api/v1/meta`. `integrations/cli/cataphract_check.py` is then retired, or rebuilt as a thin wrapper over the engine, which fixes P8. Until phase C ships, `scan --staged --local` is unavailable, and `--staged` uses the remote path when consent allows it.

**Consent modes** (stored server-side per project; changing them needs admin, recorded in audit):
- `none`: local engine only. The server receives findings metadata only if the user runs `scan --upload-results`, which sends findings (masked) and no source. That is a phase-D option.
- `changed`: uploads only changed or staged files. Cross-file taint is reduced, and the CLI says so in its output ("analysis limited to N changed files").
- `full`: uploads all tracked files for scans, investigation, remediation and verification. Required for `fix` on CLI-only projects, because the pipeline needs the whole tree.

**Snapshot pipeline.** The CLI builds a `tar.zst` from git, never from a raw directory walk, so `.gitignore` is honoured and untracked secrets such as `.env` files are excluded by default. It also writes a manifest: path, mode, size and SHA-256 per file. The server:
1. streams the upload to disk with hard limits: 50 MB compressed, 300 MB uncompressed, 20,000 files (aligned with `inventory.MAX_FILES`), 1.5 MB per file;
2. verifies the manifest hashes;
3. extracts with a strict allow-list: regular files only; no absolute paths, `..`, symlinks, hardlinks or device files; no paths under `.git/`; and a compression-ratio cap against decompression bombs;
4. encrypts the archive at rest with the master key (MultiFernet, so key rotation covers it);
5. deletes the snapshot when its analysis finishes, unless a remediation or verification job references it. Hard expiry is 7 days, enforced by a new `retention.py` rule.

When a project is linked to a GitHub or GitLab repository, `--full` on a pushed commit can skip the upload: the server clones the commit through the existing integration (`ref` instead of `snapshot_id`).

---

## 9. Hybrid remediation policy

### 9.1 Tiers

The tier describes **the risk of applying a change without a human**, not the severity of the finding. A critical SQL injection with a one-line parameterisation fix can be lower-risk to fix than a medium IDOR.

| Tier | Meaning | What the server allows |
|---|---|---|
| **Low** | Automatically eligible under the configured policy | Job runs to `ready`; if policy is `auto` the server records `approved_by = policy` and issues apply grants / publishes per delivery setting without a human |
| **Medium** | Explicit developer approval required | Job runs to `ready` and stops at `awaiting_approval`; only a human with `approve` scope and the repository's `approve_min_role` can approve |
| **High** | Investigation and recommendation only | Explorer + Analyst only; **no Engineer, no patch artifact, no apply grant, no publish**; output is the investigation and written guidance |

### 9.2 Classification (`backend/app/remediation/autonomy.py`), server-side and deterministic

The classifier runs twice. The final tier is the **higher** of the two runs, and the LLM never decides the tier.

1. **Pre-patch, from the finding.** This decides whether the Engineer runs at all.
   - **High** when any of these hold:
     - the weakness class is authentication, session or access control (A01/A07 families, BOLA/BFLA, missing auth), cryptography (A04), business logic (A06), deserialization, or anything from the simulation or attack-chain engines;
     - the finding is a secret: the fix is rotation, which happens outside the repository, plus removal;
     - the finding is IaC network exposure or IAM;
     - the finding's location matches a protected path;
     - the analysis is `runtime_only` or `unmappable`, meaning no source-level root cause was found.
   - **Low candidates** (anything else defaults to medium):
     - a dependency bump to the advisory's fixed version within the same major version;
     - an IaC hardening attribute with no reachability impact (encryption-at-rest flags, logging flags);
     - deterministic playbook fixes from `playbooks.py` for well-bounded classes such as missing `yaml.safe_load`, `shell=False` with list arguments, or `autoescape=True`.
2. **Post-patch, from the actual diff.** This can only raise the tier.
   - **High** when the patch:
     - touches protected paths, auth/session/crypto modules (by path heuristics plus the code-intel route map), migrations, CI or workflow files, dependency manifests outside the targeted package, or file permissions;
     - deletes functions;
     - or was rejected by the Reviewer or flagged by the Regression Analyst. A rejected or flagged patch is rolled back anyway, as today.
   - **Medium** when the patch:
     - is LLM-authored (low requires a deterministic playbook);
     - changes more than 2 files or more than 40 lines;
     - lacks a passing sandboxed test run (low requires one);
     - lacks `fix_verified` for classes where a regression test can be generated.

The output is `{tier, reasons: [...], inputs: {...}}`. It is stored on the job and on the finding index, so the CLI can show why a fix needs approval.

### 9.3 Policy configuration

- **Repository policy:** extends the existing `repos/policy.py` `mode`, so nothing new is needed for most orgs.

| Existing `mode` | Low | Medium | High |
|---|---|---|---|
| `suggestion` | recommend | recommend | recommend |
| `assisted` (default) | approval | approval | recommend |
| `autonomous` (Enterprise) | **auto** | approval | recommend |

- **Org setting `cli_approvals`:** `allowed` (default) or `console_only`. With `console_only`, `fix --approve` returns 403 with a link to the console approval page. This suits orgs that want approvals to happen only under SSO and MFA in a browser.
- **Monotonic:** policy can only make tiers stricter. No setting, flag or token makes a high-tier fix applicable.

### 9.4 Enforcement points

What the server can and cannot enforce:

1. **Job start (`remediation_service.start`):**
   - role ≥ `run_min_role`, entitlement, token scope `remediate`;
   - the pre-patch tier decides whether the Engineer runs; high-tier jobs are created in investigate mode.
2. **Agent edit tools:** `Ctx.safe_path` and protected paths still apply inside the pipeline.
3. **Post-patch:** the classifier assigns the final tier; a high result discards the patch, and the job ends `recommendation_only`.
4. **Approval (`remediation_service.approve`):**
   - tier must be medium (or low under `assisted`);
   - the principal must be a personal credential, never an org key;
   - scope `approve`, role ≥ `approve_min_role`, and the org allows CLI approvals;
   - the job is `ready`, and the approval's base commit equals the job's.
   - Approvals are idempotent, and each one writes a `remediation_approvals` row and an audit event.
5. **Apply grant and publication:**
   - The server issues an apply grant, pushes a branch or opens a PR **only** when the job is low/`auto` or approved.
   - Server-side delivery (PR, branch) is fully enforced, because only the server holds the provider credentials.
   - Verification status, finding closure and the audit trail are fully enforced, because only the server writes them.
6. **Local application, honestly stated:**
   - A developer can always edit their own working tree, and the review diff (`GET …/patch`) is readable so it can be reviewed.
   - The CLI applies a patch only with a server-issued grant. That makes "applied by Cataphract" an audited event, and the `--approve` flag can't skip it: the flag only *requests* an approval, which the server can refuse.
   - What the server enforces is what reaches shared state (branches, PRs, finding status, verification).
   - For high-tier findings, no patch artifact exists at all, so there is nothing to apply.

### 9.5 Isolated remediation environments (fixes P7)

- Worktrees stay per job under `WORK_DIR/<org>/` (existing).
- Test execution moves from "Docker on the worker" to a **dedicated sandbox runner service**:
  - a separate host or node pool, reached over an authenticated internal API (`sandbox/runner.py` client);
  - each run in a fresh gVisor or Firecracker sandbox with no network for test execution (dependency install keeps the existing two-phase model);
  - CPU, memory, PID and time limits, and no access to Cataphract's database, secrets or object storage. The worker never mounts a Docker socket.
- Without a runner configured:
  - jobs still run, with tests reported as "not executed";
  - nothing is low tier, because low requires a sandboxed passing run;
  - `meta` advertises `sandbox: false`, so the CLI can explain why everything needs approval.

### 9.6 Behaviour changes to call out

- `autonomous` mode stops auto-publishing medium and high-tier fixes. Today it publishes any fix that passes verification (P6). That is stricter, so it is safe, but customers who rely on it will see more approvals.
- Console approvals go through the same tier check. High-tier jobs can no longer be approved anywhere.

---

## 10. Security threat model

### 10.1 Assets

- user and CLI credentials;
- customer source code (snapshots, worktrees);
- findings and evidence (may contain masked secrets);
- remediation patches;
- provider tokens (GitHub App, GitLab), which never leave the server;
- the audit trail;
- tenant isolation.

### 10.2 Threats and mitigations (STRIDE)

| # | Threat | Mitigation |
|---|---|---|
| S1 | Phished device code (an attacker gets a victim to approve the attacker's CLI) | Approval page shows requesting hostname/IP/time and requires confirming the code typed in *your* terminal; 10-min expiry; single use; device appears in "your CLI devices" with revoke; audit event `cli.device_approved` |
| S2 | Stolen refresh token | Keyring storage, 30-day expiry, rotation with reuse detection (reuse revokes the device), live membership/role check, admin revocation |
| S3 | Org key used as a person | `ctph_` keys can never approve, fix or remediate; audit marks `via: api_key` with the key ID (not the creator as actor) |
| T1 | Malicious repo redirects the CLI to an attacker server via `.cataphract.toml` | Credentials bound to the server origin; origin mismatch stops and asks for explicit login; TLS required except loopback |
| T2 | Snapshot tampering in transit or at rest | TLS; manifest SHA-256 verified server-side; encrypted at rest; tied to the uploader and project |
| T3 | Tampered patch between server and CLI | Apply grant carries the diff and its SHA-256 plus the base commit; the CLI refuses if the hash or base differs |
| R1 | Denying an approval or application | `remediation_approvals` and `apply_grants` rows plus audit events with user, device, token ID, IP and request ID |
| I1 | Cross-tenant read via guessed IDs | Every query scoped by `org_id`; IDs random; 404 (not 403) for other orgs' objects; automated two-org tests for every v1 route (11.3) |
| I2 | Source uploaded without consent | Server rejects snapshots whose scope exceeds the recorded consent (412); consent is server-side, so a repo file cannot grant it |
| I3 | Secrets in logs | CLI: `Authorization` and token fields redacted in `--debug`; no source or finding evidence in logs. Server: existing Sentry scrubbing (`observability.scrub_event`); snapshot contents never logged, only counts and hashes |
| I4 | Secrets in uploaded code | Snapshots built from git (untracked `.env` excluded); secret findings stored masked plus a SHA-256 prefix (existing); snapshots deleted after use |
| I5 | Prompt injection from repository content into LLM agents | Agents' edit tools confined by `safe_path` and protected paths; Reviewer and Regression checks deterministic; tier computed deterministically from the diff; high-tier never patched |
| D1 | Upload or decompression bombs, pathological files | Size, file-count and ratio limits; streaming intake; per-file parser limits (existing `MAX_BYTES`); Semgrep timeouts (existing); per-org analysis concurrency through the task queue |
| D2 | Device-flow polling floods | RFC 8628 `slow_down`; per-IP and per-code rate limits through the existing `rate_limited` |
| E1 | Malicious repo executing code on the developer's machine via git | Hardened git runner (10.3) |
| E2 | Malicious repo executing code on Cataphract | Analysis never executes repository code; tests only in the sandbox runner; tar extraction allow-list; workers non-root, read-only filesystem (existing) |
| E3 | CLI flag bypassing approvals | All decisions server-side (9.4); the CLI holds no policy logic beyond display |
| E4 | Patch writing outside the repository | CLI validates every diff path (relative, normalised, inside the git root, not `.git/`, no symlink targets, no mode changes to executables); `git apply --check` first |

### 10.3 Hostile-repository hardening in the CLI (`git/safe_git.py`)

A cloned repository's own config can run commands through git. Every git call uses:
- `-c core.fsmonitor=false -c core.hooksPath=<empty dir> -c core.untrackedCache=false -c diff.external= -c core.sshCommand=`;
- `--no-ext-diff --no-textconv` on diffs;
- `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`;
- no `git status`, which can trigger fsmonitor.

`.cataphract.toml` is parsed as data with a strict schema. It can only narrow what is uploaded (extra excludes). It can never widen the upload, change consent or change the server without confirmation. Symlinks in the tree are not followed. Files over the size limit are skipped and reported.

### 10.4 Rollback

- **Before applying:** the CLI saves the patch to `.git/cataphract/applied/<job>.diff` and records a backup with `git stash create`, kept under `refs/cataphract/backup/<job>`.
- **`fix <id> --revert`:** reverse-applies the patch and reports `reverted` to the server (`POST …/applied`).
- **Server-side delivery:** rollback is the existing rejected/rolled-back states, or simply closing the PR.

### 10.5 Audit events (new)

| Area | Events |
|---|---|
| CLI devices and tokens | `cli.device_approved`, `cli.device_denied`, `cli.device_revoked`, `cli.token_reuse_detected` |
| Projects and analysis | `project.created`, `project.linked`, `project.consent_changed`, `snapshot.uploaded` (bytes, files, scope, SHA-256), `snapshot.deleted`, `analysis.started`, `analysis.completed` |
| Investigation and remediation | `finding.investigated`, `remediation.tier_assigned`, `remediation.approved`, `remediation.auto_approved` (with reasons), `remediation.denied`, `remediation.apply_granted`, `remediation.applied_locally`, `remediation.reverted_locally` |
| Verification | `verification.completed` |

Every event carries `via` and `device_id`.

---

## 11. Testing strategy

1. **CLI unit tests (`cli/tests/unit`):**
   - option parsing and the exit-code contract;
   - config precedence (flag > env > profile > project);
   - keyring store, with an in-memory backend;
   - origin binding;
   - `--debug` redaction;
   - diff path validation.
2. **Hostile-repository fixtures (`cli/tests/hostile`):**
   - repositories with `core.fsmonitor` set to a command that writes a marker file; the test asserts the marker is never created;
   - malicious hooks, `diff.external`, symlinks to `/etc` or outside the root, huge and binary files;
   - `.cataphract.toml` pointing at another server;
   - submodules.
3. **Server tenancy tests:** a parametrised suite that walks every `/api/v1` route with two orgs and asserts that IDs from org B are 404 for org A. It runs on SQLite and PostgreSQL, extending the existing dual-database CI.
4. **Policy matrix tests:** every (tier × repository mode × role × scope × credential type) combination against `remediation_service`. The flag-bypass cases are asserted explicitly:
   - `--approve` on high returns 403;
   - an org key on approve returns 403;
   - missing scope returns 403;
   - `console_only` returns 403;
   - an apply grant before approval returns 409;
   - a stale base commit returns 409.
5. **Device-flow tests:** expiry, reuse, `slow_down`, deny, org selection, scope narrowing by role, SSO-enforced org with a password-session approval (rejected), refresh rotation and reuse detection, live role downgrade.
6. **Snapshot intake tests:** path traversal, absolute paths, symlinks, hardlinks, device files, `.git/` entries, decompression bomb, manifest mismatch, consent mismatch (412), expiry and retention sweep, encryption-at-rest round trip including after key rotation.
7. **Engine parity tests (phase C):** the same fixture repository analysed by the backend import path and by the CLI local path must produce identical fingerprints. This prevents a repeat of P8.
8. **End-to-end:** the CLI runs against the real FastAPI app in-process through an httpx ASGI transport, with no network, a real worker loop and a real database, using the existing `testrepos/` vulnerable repositories. The path covered: login (device approval via a test session) → init → scan `--changed` → findings → investigate → fix (low auto, medium approve, high recommend) → verify → report SARIF validated against the SARIF 2.1.0 schema.
9. **Sandbox runner:** a contract test with a fake runner in unit CI, and a real gVisor run in a Linux job. A network-access attempt from test code must fail.
10. **Platform matrix:** CLI tests on Windows, macOS and Linux on Python 3.10 to 3.13. Keyring backends are mocked on CI and checked manually on each OS before release.
11. **Not claimed until done:** real GitHub/GitLab delivery from CLI-initiated jobs, and the production sandbox runner. These are verified against real accounts in a staging environment, consistent with the production-readiness rule that mocks don't count as verification.

---

## 12. Phased implementation plan

Each phase is shippable on its own and ends with the full suite green on SQLite and PostgreSQL.

| Phase | Scope | Depends on | Main risks |
|---|---|---|---|
| **0. Prerequisite** | Merge `production-readiness` (migrations framework, worker split, observability) | n/a | n/a |
| **A. Foundations** | Service layer (`services/remediation_service.py`, `findings_service.py`) with existing routes re-pointed and no behaviour change; `/api/v1` router and `meta`; device flow, CLI devices, tokens, scopes, bearer principal; console approval page and device management; CLI skeleton with `auth login/status/logout`, profiles, keyring, origin binding, exit codes; tenancy test harness | 0 | Refactoring handlers without regressions (mitigated by the existing 372-test suite); SSO edge cases |
| **B. Remote scanning and findings** | Projects + consent; snapshot intake (hardened), encryption, retention; `analyze_branch` split; `code_analysis` task kind on workers (fixes P3); `code_analyses` table; finding index + ingestion from web scans, code analyses and SCA (fixes P2); CLI `project init/status`, `scan --staged/--changed/--full` (remote), `findings`, `finding`, `report` | A | Upload limits vs. real monorepos; index backfill for existing data; diff-scope accuracy |
| **C. One engine, local mode** | Extract `packages/engine` (`cataphract_engine`), backend imports it; parity tests; CLI `[local]` extra; `scan --staged --local` and pre-commit hook; retire or rebuild `integrations/cli/cataphract_check.py` (fixes P8) | B | Import-path churn in the backend; version skew between CLI engine and server (handled through `meta`) |
| **D. Investigation and hybrid remediation** | `investigate_code.py`; investigate mode in `JobManager`; remediation for code and dependency findings and snapshot sources (fixes P4); `autonomy.py` two-pass tiers; approvals table; apply grants; `--approve`, `--dry-run`, `--revert`; tier enforcement on console routes (fixes P6); CLI `investigate`, `fix` | B (C optional) | Classifier false negatives, so default to medium on doubt; customer reaction to stricter autonomous mode |
| **E. Sandbox and verification** | Sandbox runner service + client (fixes P7); low tier enabled only with a runner; code verification (re-analysis + regression test) and unified `finding_verifications` (fixes P9); CLI `verify` | D | Runner hosting cost and isolation hardening; flaky customer test suites |
| **F. Release** | PyPI publishing with hash-locked deps, signed release artifacts and SBOM; docs (`docs/cli.md`, threat model summary); staging validation with real GitHub/GitLab; beta with design partners | E | Distribution trust (publish via trusted publishing, no long-lived PyPI token) |

---

## 13. Decisions (approved 2026-12-06, recommended defaults)

1. **CLI language: Python (section 2).** It is the only option that avoids duplicating the engine.
2. **Default consent for new projects: `changed`.** Only changed or staged files are uploaded. `none` and `full` remain available per project.
3. **CLI approvals: `allowed` by default** for personal tokens with the `approve` scope. Orgs can switch to `console_only`.
4. **Entitlement: no new capability.**
   - Logging in and reading through the CLI work on every plan, because authentication is not a feature.
   - Each CLI operation needs the same capability as its console equivalent: `web.sast` for code scans, `web.remediation_assisted` / `web.remediation_ai` / `web.remediation_autonomous` for fixes.
   - Local scans never contact the server, so they need no plan.
5. **Sandbox runner hosting (phase E): gVisor on a dedicated node pool.**
6. **Behaviour change in 9.6: applied directly, without a setting.** Tier restrictions only make autonomous mode stricter, never weaker. The change is announced in `CHANGELOG.md` when phase D ships.

---

## 14. Progress

### Phase A: foundations, done 2026-12-06 (branch `phase4-cli`, not merged)

| Item | Where | Verified by |
|---|---|---|
| Service layer for remediation (start, approve, discard); console routes re-pointed, behaviour unchanged; audit records `via` | `backend/app/services/remediation_service.py`, `api_remediation.py` | existing remediation suites unchanged and green |
| Device authorization grant, CLI devices, access/refresh tokens (hashed), scopes narrowed to the live role, refresh rotation with reuse detection, SSO-enforcement rule, revocation on member removal, password change and reset | `backend/app/cli_auth.py`, migration 4, `api_auth.py` hooks, `retention.py` rules | `tests/test_cli_auth.py` (15) |
| Guard: `ctpa_` tokens only on `/api/v1`, 401 for bad tokens; org keys may call `whoami` only | `main.py`, `api_keys.py` | `test_cli_auth.py` |
| `/api/v1` router: `meta`, `auth/device`, `auth/token`, device describe/approve/deny (session only), `whoami`, `revoke`; console device management | `backend/app/api_v1.py` | `test_cli_auth.py`, regenerated `docs/reference/api.md` |
| Console approval page and Settings → CLI devices | `frontend/cli.js`, routes in `app.js`/`platform.js` | browser check against a local server: approval with chosen scopes, device listed, sign-out |
| CLI package with `auth login/status/logout`, exit codes, origin binding, keyring + opt-in file store, cross-process refresh lock, redacted `--debug`, no redirects | `cli/` | `cli/tests` (26), `tests/test_cli_e2e.py` (7, the real CLI against the real app), a live login on Windows with Credential Manager |
| Cataphract tokens detected by secret scanning | `checks/signatures.py`, `secrets_scan.py` | `test_cli_auth.py` |
| CI: CLI installed in both backend jobs; CLI job on Windows, macOS and Linux with Python 3.10 and 3.13 | `.github/workflows/ci.yml` | not yet run on GitHub |

Results: 394 backend tests pass on SQLite and on PostgreSQL 16; 26 CLI unit tests pass on Windows with Python 3.10.

Deviations from the design:
- The access token is cached in the credential store, not only in memory (section 5.3 explains why).
- The user config is `config.json`.
- The CLI is a flat package (`api.py`, `config.py`, `credentials.py`, `commands/`). It will be split as in section 3 when phase B adds the git and snapshot modules.

Not verified yet:
- The CLI on macOS and Linux keyrings (CI covers the code with an in-memory keyring).
- The new CI jobs on GitHub.

### Phase B: remote scanning and findings, done 2026-12-07 (branch `phase4-cli`, not merged)

| Item | Where | Verified by |
|---|---|---|
| Projects as `repositories` rows (`source`, `consent`, `remote_fingerprint`); link by normalised remote (any URL form) or create (admin, `web.sast`, repository limit); CLI projects have no server-side clone, and every clone path refuses them | `backend/app/projects.py`, migration 5, `repos/gitops.ensure_clone`, `remediation_service.start` | `tests/test_cli_projects.py` |
| Consent recorded server-side by an admin, audited; linking never widens it; uploads beyond it are 412 | `projects.py`, `snapshots.intake` | same |
| Snapshot intake: streamed with a byte cap, SHA-256 of the body, archive checks (regular files only; no absolute, `..`, `.git/`, links, devices; size, count and ratio caps; exact manifest match), MultiFernet encryption at rest, single use, deleted after analysis, 7-day sweep | `backend/app/snapshots.py`, migration 6, `retention.py`, `main.py` body limit, `deploy/Caddyfile` | parametrised hostile-archive tests, encryption and retention tests |
| `analyze_branch` split into checkout + `analyze_tree`; `code_analysis` task kind on workers (role all: started on the event loop); branch analyses from the CLI update the console view exactly as Analyze does | `codeintel/engine.py`, `services/analysis_service.py`, `worker.py`, `api_repos.analyze_repo` | `test_cli_projects.py` (including a run with the real dispatch, no monkeypatching) |
| Finding index with stable IDs, open/fixed/reopened lifecycle, backfill of existing analyses, dependency scans and web scans; ingestion as each producer finishes; plan gating on read | `backend/app/findings_index.py`, `services/findings_service.py`, migration 7, `orchestrator.py`, `intel/sca.py` | `test_cli_projects.py` |
| `/api/v1`: projects, consent, consent text, snapshots, analyses, findings (cursor pages, ID prefixes), project report (JSON, SARIF 2.1.0); org keys may read and scan | `backend/app/api_v1.py`, `api_keys.py` | tenancy test (other org gets 404), scope and key tests, regenerated `docs/reference/api.md` |
| CLI: `project init/status`, `scan --staged/--changed/--full`, `findings`, `finding`, `report`; hardened git runner; scope selection that never lets git read the working tree; deterministic snapshots | `cli/src/cataphract_cli/git/`, `commands/project.py`, `scan.py`, `findings.py` | `cli/tests/test_git.py`, `tests/test_cli_scan_e2e.py` (real git repository, real CLI, real server; hostile-repository test with a control showing plain git does run the planted commands) |

Results: 425 backend tests pass on SQLite and on PostgreSQL 16 (31 new in phase B); 35 CLI unit tests pass on Windows
with Python 3.10. One combined run of the CLI-related test files timed out once at 10 minutes and did not recur in
five later runs (each file alone, the pairs, and the whole suite); the cause was not found.

Live check on Windows against a local server over real HTTP, signed in through the console with Windows Credential
Manager: `project init`, `scan` (one changed file uploaded, the untracked `.env` not; SQL injection found, exit 1),
`findings`, `finding`, `report --format sarif` (valid 2.1.0), `scan --full` refused with exit 7, `project status`.
It found two bugs the in-process tests had hidden, both fixed with regression tests: the analyses route was
synchronous, so single-process dispatch had no event loop (500); and the CLI reused idle connections that the server
closes after 5 s, the device-flow poll interval (ReadError).

Deviations from the design:
- **Snapshot format is tar.gz, not tar.zst:** zstd is not in the standard library before Python 3.14, and the CLI keeps
  its dependencies minimal. The manifest travels inside the archive at `.git/cataphract-manifest.json`, a path git
  can never track, so it cannot collide with a repository file.
- **Hostile-repository hardening goes further than 10.3:** overriding config cannot neutralise every `filter.<name>.clean`
  driver, so the CLI never asks git to read working-tree files at all. It compares index and tree blob IDs itself and
  hashes working-tree files in Python (CRLF-normalised, so `core.autocrlf` does not mark every file as changed).
- **The console's Analyze button stays synchronous** (its page expects the result in the response). It now shares
  indexing and gating with worker analyses through `analysis_service.store_repo_intel`; moving it to the queue is a
  console change for later.
- **`--fail-on` judges new and reopened findings** for `--staged` and `--changed`, and every finding for `--full`.
- **Fixed status:** only a complete analysis (full upload of the default branch, a server-side branch analysis, or a
  dependency scan) marks findings fixed. Web findings are never closed by absence (scans differ in modules); phase E's
  verification will close them.
- **Not built:** `scan --history` (git-history secrets need a server-side clone; branch analyses of connected
  repositories already include it on plans with `web.sast_deep`), HTML project reports, and `--local` (phase C).

Not verified yet: the CLI and snapshot paths on macOS and Linux (the new tests run there in CI, which has not run on
GitHub yet); the Caddy snapshot body-size rule (syntax not checked against a running Caddy); the `code_analysis` task
kind on a real multi-node deployment (covered by the dispatch test and the worker's kind table, not by running
`python -m app.worker`).

### Phase C: one engine, local mode, done 2026-12-07 (branch `phase4-cli`, not merged)

| Item | Where | Verified by |
|---|---|---|
| Engine extracted with `git mv` (history kept): `signatures`, `sast`, `secrets_scan`, `iac`, `code_findings`, plus `files` (the file walker the server inventory now imports), `local` and `sarif` | `packages/engine/src/cataphract_engine/` | `packages/engine/tests` (8) |
| Server loads the engine from the repository (`backend/app/__init__.py` puts `packages/engine/src` first on `sys.path`); the old module paths are aliases of the engine modules, not copies; the Docker image copies the folder | `backend/app/__init__.py`, alias modules, `Dockerfile` | `test_engine_parity.py` asserts the modules are identical objects |
| History scan takes an injectable git runner (server passes its hardened `gitops.run`; standalone default hardens itself) | `secrets_scan.scan_history(git=...)`, `codeintel/engine._server_git` | engine tests |
| Parity: both sides read the same files; every finding the local engines can make has the same fingerprint, file, line, severity and title as the server's | `backend/tests/test_engine_parity.py`, `test_cli_scan_e2e.py` | a multi-language fixture (11 of 14 findings compared exactly; the other 3 are lines where taint or Semgrep took the identity) and the real CLI against the real server |
| `scan --local` (staged/changed/full; table, JSON, SARIF), `hook install/uninstall`, `[local]` extra; `/api/v1/meta` reports `engine.version` | `cli/src/cataphract_cli/local.py`, `commands/scan.py`, `commands/hook.py`, `cli/pyproject.toml` | `cli/tests/test_local.py` (a real commit blocked by the installed hook), live check on Windows |
| Old checker: `secrets` uses the engine (`scan_text`), its own signature list is gone; `deps` unchanged | `integrations/cli/cataphract_check.py` | `tests/test_cli_check.py` |
| **Security fix found by the new tests:** the AWS key signature captured only its prefix, so 16 characters of every key stayed in stored findings and all AWS keys hashed alike. Fixed in the signature; migration 8 masks stored findings, analyses, repository results and scan documents | `signatures.py`, `migrations._m8_scrub_aws_key_remnants` | `test_engine_parity.py`, engine tests |

Results: 433 backend tests pass on SQLite and on PostgreSQL 16 (8 new in phase C); 49 engine and CLI tests pass on
Windows with Python 3.10. A faster run exposed a test-isolation gap: the app's in-memory rate limiters were shared by
every test, so quick suites crossed the 120-per-minute anonymous limit and later sign-in tests got 429.
`tests/conftest.py` now resets them before each test; the product limit is unchanged.

Deviations from the design:
- **No PyPI release yet:** the `local` extra names `cataphract-engine`, which CI and developers install from
  `packages/engine` (phase F publishes both packages).
- **No server version check in local mode:** a pre-commit hook must work offline, so `scan --local` never contacts the
  server. `/api/v1/meta` reports the server's engine version for a later `auth status` comparison.
- **`integrations/cli/cataphract_check.py` is rebuilt, not retired:** its OSV dependency check has no local-engine
  equivalent yet, so that part (and its separate OSV client, the remaining P8 item) stays until local dependency
  scanning exists.
- **Local and server identities differ where the server's taint tracer or Semgrep also reports a line:** merging keeps
  the first engine's fingerprint, and changing that would re-key every stored finding. Documented in
  `cataphract_engine.local` and asserted by the parity tests.
- **`cataphract:allow` now also suppresses on the server.**

Not verified yet: the Docker image with the copied engine (Docker was not run in this phase); the hook and local scan
on macOS and Linux (the tests run there in CI, which has not run yet); a real `pipx install 'cataphract[local]'`
(the packages are not published).

### Phase D: investigation and hybrid remediation, built 2026-12-07 (branch `phase4-d`, not merged)

| Item | Where | Verified by |
|---|---|---|
| Two-pass deterministic tiers (pre-patch from the finding and analysis; post-patch from the diff, tests and reviews; only ever raised) and `decide(mode, tier)` | `backend/app/remediation/autonomy.py` | `tests/test_cli_remediation.py` |
| Investigation of code and dependency findings, same analysis shape as web findings; Explorer and Reviewer dispatch on the finding's source | `remediation/investigate_code.py`, `agents.py` | same, and `test_cli_fix_e2e.py` |
| Jobs from code findings, sourced from the project's clone or an uploaded full snapshot (an isolated git repository with no remote); investigate mode; high tier stops before the Engineer or discards the patch; autopublish only on `auto` (P6); tier written to the finding index | `remediation/orchestrator.py`, `repos/gitops.init_snapshot_repo`, `services/remediation_service.start_finding` | same |
| Approvals with tier, scope, role, `cli_approvals` and base-commit checks; apply grants; application reports; console approvals tier-checked (P4, P6) | `remediation_service.approve/apply_grant/report_applied`, migration 9, `api_v1.py`, `frontend/platform.js` | same |
| Dependency playbook: exact `requirements*.txt` pin bumped to the advisory's fixed version | `remediation/playbooks.bump_requirement` | same |
| CLI `investigate`, `fix` (`--dry-run`, `--approve`, `--no-apply`, `--revert`, `--job`) and the strict patch applier | `cli/src/cataphract_cli/commands/fix.py`, `git/patch.py` | `cli/tests/test_patch.py`, `tests/test_cli_fix_e2e.py` (real CLI, server and git repository: investigate, refusal without approval, dry run, approve and apply, revert, a secret that never gets a patch, a fix refused on a different commit) |

Live check on Windows against a local server over real HTTP, signed in through the console with Windows Credential
Manager and all four scopes: consent `full`, `scan --full`, `investigate` (confirmed source, data flow, entry point),
`fix` (stopped at medium risk, exit 4), `--dry-run`, `--approve` (approved, patch applied to the working tree, backup
and records under `.git/cataphract/applied/`), `--revert` (original restored), and the console job page showing the
tier and its reasons. It found two bugs that only appear when a project's tests really run, both fixed with tests:
files the test run creates (the app's SQLite database) entered the patch and failed the review, and a generated
regression test that failed both before and after the patch rolled the fix back. CI (where Docker exists) found a
third: bytecode written inside the sandbox container entered the patch.

Deviations from the design:
- **The CLI does not use `git apply`.** With the repository's `.gitattributes` in effect, git can run filter drivers
  while it reads and writes files, and `--attr-source` / `GIT_ATTR_SOURCE` (the switch that ignores them) crashes
  `git apply` on Git for Windows 2.53 (reproduced: exit 0xC0000005). The CLI applies the reviewed diff itself, strictly,
  and keeps each touched file's original bytes instead of `git stash create` (which also reads the working tree).
- **Web-scan findings are still fixed from the console** (where the repository is chosen); the CLI fixes code and
  dependency findings.
- **High-tier and investigate jobs still run the Explorer and Analyst**, which need the code: CLI projects upload a
  full snapshot (consent `full`) even to investigate.
- **The investigation is a remediation job in investigate mode**, so `/investigations/{id}` and `/remediations/{id}`
  serve the same resource.
- **Credits:** an investigation costs one remediation-agent credit, like a fix.

Not verified yet: real GitHub or GitLab delivery of CLI-approved fixes (`--no-apply` on a linked repository; covered by
the existing publish path, which is verified only against local repositories); low tier in practice (it needs the
phase E sandbox runner); macOS and Linux for the CLI (CI).

### Phase E: sandbox runner and verification, built 2026-12-07 (branch `phase4-e`, on `phase4-d`, not merged)

| Item | Where | Verified by |
|---|---|---|
| Sandbox runner service: token-authenticated HTTP API; archive checked with the snapshot member rules; fresh directory per run; dependency container (network, project read-only) and test container (`--network none`, not root, limits) with a configurable runtime (`runsc`); concurrency cap; nothing returned but results | `backend/app/sandbox/service.py`, `remediation/testing.execute_in_containers` | `tests/test_sandbox_runner.py` (auth, hash, hostile archives, unsafe test paths, what the client sends, output kept on the runner); `tests/test_sandbox_real.py` with real Docker in CI (pass, fail, no network) |
| Client used by workers when `CATAPHRACT_SANDBOX_URL` is set; an unreachable runner is a test run that did not happen; startup refuses a URL without a 32+ character token | `backend/app/sandbox/client.py`, `remediation/testing.run_tests`, `deploy.config_problems` | same |
| Low tier only from runner test runs (P7); `/meta` reports the sandbox only when a runner is configured | `remediation/autonomy.post_patch`, `api_v1.meta` | `test_cli_remediation.py` (a runner-proven playbook fix is low; Docker on the worker and unsandboxed runs are not) |
| Code and dependency verification: re-analysis of an upload or the server clone; taint findings only confirmed from the whole project; dependency versions compared with the fixed version; the fix's regression test run on the runner; `fixed` closes the finding; verifications share `finding_verifications` with web retests (migration 10); task kind `code_verification`; lost and interrupted runs are inconclusive (P9) | `services/verification_service.py`, `verify.py`, `worker.py`, `taskqueue.py`, `api_v1.py` | `tests/test_cli_verify.py` |
| CLI `verify` (exit 0 / 1 / 8; uploads per consent) | `cli/src/cataphract_cli/commands/verify.py` | `test_cli_fix_e2e.py` (still reproducible before the fix, fixed after `fix --approve`) |

Results: 460 backend tests pass on SQLite and on PostgreSQL 16 (13 new in phase E; the real-Docker runner test is
skipped locally and runs in CI), 60 engine and CLI tests.

Deviations from the design:
- **The runner is a FastAPI service in this repository** run on its own hosts from the existing image (`uvicorn
  app.sandbox.service:app`), not a separately built product. It imports nothing that needs the database.
- **gVisor is configured, not tested:** `CATAPHRACT_SANDBOX_RUNTIME=runsc` passes `--runtime runsc`; hosted CI runners
  have no gVisor, so CI exercises the same runner with Docker's default runtime.
- **Test code runs as the service's user, not root** (`--user uid:gid`, POSIX hosts), so files it writes stay deletable.
- **Verification is not a new remediation-job mode:** it is its own record, linked to the finding; a verification
  started for a web finding is the existing live retest.

Not verified yet: a gVisor node pool; the real-Docker runner test on GitHub (new CI step); this machine could not run
Docker (WSL reports `HCS_E_SERVICE_NOT_AVAILABLE`, the Windows virtual machine service is unavailable).

### Phase F: release pipeline, built 2026-12-08 (branch `phase4-f`, not merged; not released)

| Item | Where | Verified by |
|---|---|---|
| Release workflow: version and tag agreement, hash-locked build tools without build isolation, `twine check --strict`, install from the lock plus smoke test, CycloneDX SBOM, `SHA256SUMS`, build-provenance attestation, Sigstore signatures, PyPI trusted publishing behind a protected environment, TestPyPI rehearsal by hand, GitHub release; every action pinned to a commit | `.github/workflows/release.yml` | the build job rehearsed locally: both sdists and wheels built, strict check passes, clean install from the lock with `pip check`, CLI smoke test, SBOM generated (26 components) |
| Universal hash-locked CLI dependencies, used by the CLI CI job on every OS and Python; locked release tools | `cli/requirements.lock`, `cli/release-tools.lock`, `.github/workflows/ci.yml` | clean install from the lock with `pip check` on Windows / Python 3.10 |
| User guide with a security model summary (on the docs site); engine package README | `docs/cli.md`, `frontend/site/build.py`, `packages/engine/README.md` | site tests |
| Release checklist: publishing decision, trusted publishers and environments, TestPyPI rehearsal, staging validation with real GitHub, GitLab and a gVisor runner, release and post-release steps | `CLI_RELEASE_CHECKLIST.md` | n/a (instructions) |

Not done, because they need a person with access: the PyPI and TestPyPI trusted publishers, the GitHub environments, the
decision on public PyPI (which publishes the engine's source) versus a private index, staging validation with real
GitHub, GitLab and gVisor, the first tag, and the design-partner beta. The release workflow has not run on GitHub yet.
