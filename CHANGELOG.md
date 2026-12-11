# Changelog

## 2026-12-11: Incomplete checks are no longer shown as clean results

### Fixed
- Monitors marked earlier Nuclei and browser findings as fixed when that tool had failed or had not run. They now stay
  open until the tool finishes without reporting them.
- Discovery marked assets as gone, and dropped their risks, when crt.sh or DNS did not answer.
- Retesting a Nuclei or browser finding reported it as fixed, because the retest never ran that tool. It is now refused
  with an explanation.
- A dependency scan that could not read a manifest closed that manifest's findings as fixed.
- The CI gate counted findings as no longer found when their check had not finished.
- Nuclei matches reported before a timeout were thrown away.

### Added
- Checks that failed or stopped early are listed as "Not completed", with the reason, on scan, dependency, image and
  discovery pages, in HTML and SARIF reports, in agent reports, and in the CI gate and its pull-request comment.

## 2026-12-11: Safer production defaults

### Changed
- **Active scans need a verified domain by default in production.** It was on only with open sign-up or billing, so a
  closed instance accepted any target. If you run a private instance where every user is trusted, set
  `CATAPHRACT_REQUIRE_VERIFIED_TARGETS=0`; startup then logs a warning.
- `CATAPHRACT_REQUIRE_VERIFIED_TARGETS` and `CATAPHRACT_EMAIL_VERIFICATION` accept only 0 or 1. Before, a value such as
  `true` silently turned them off.
- Compose gives each role only the credentials it uses: workers no longer hold payment, GitHub sign-in or metrics
  secrets, and API nodes no longer hold Anthropic credentials or the sandbox token.

### Added
- Configuration warnings are logged at startup, not only by `app.checkconfig`.
- `docs/OPERATIONS.md`: which node holds which credentials, and a private beta profile.

## 2026-12-11: Limits on scans and containers

### Added
- A time limit for every scan, `CATAPHRACT_MAX_SCAN_MINUTES` (120). A scan over it ends as failed ("Timed out"), keeps what
  it found and marks the checks that did not finish. Reports say when a scan is incomplete and why.
- Memory, CPU and process limits for every service in `docker-compose.yml`, adjustable in `.env`.

### Fixed
- Stopping a scan while Nuclei runs now ends the Nuclei process.

## 2026-12-11: Recovering jobs when a worker is lost

### Fixed
- **Jobs no longer stay "running" forever after a worker dies.** The queue gave up on the task but closed the job itself
  for only four of twelve kinds, so a monitor, cloud account, domain, repository or agent target could be blocked from
  ever running again. `backend/app/jobs.py` now declares, for every task kind, whether it is safe to run again and how it
  is closed; a test fails when a new kind has no rule. Agent runs, attack-path validations and AI reasoning were stuck
  after a single loss, because their second attempt refused to start.
- Credits of a job we lost are returned, once. A lost monitor run alerts its channels.
- A worker that was replaced can no longer finish, or overwrite, the task another worker now has; each claim has its own
  identity. It stops sending requests when it finds out.
- Jobs already stuck by older releases are closed within five minutes of a worker starting, and web retests whose web node
  restarted get their verdict.
- Cancelling a queued attack-path validation ends it.

### Added
- Workers drain when stopped: no new work, the scheduler lease is given up, running tasks get `CATAPHRACT_DRAIN_SECONDS`
  (300) to finish, and the rest is handed back without using up an attempt. `stop_grace_period` in compose is 330 s.

## 2026-12-08: Phase 4F, CLI release pipeline

### Added
- `.github/workflows/release.yml`: on a `cli-v<version>` tag it builds `cataphract` and `cataphract-engine` with only
  hash-locked tools, checks them strictly, installs them from the lock and smoke-tests them, writes a CycloneDX SBOM and
  `SHA256SUMS`, attests build provenance, signs every file with Sigstore, publishes to PyPI with trusted publishing (no
  token) behind a protected environment, and creates the GitHub release. It can also be run by hand to rehearse on
  TestPyPI. Every action is pinned to a commit.
- `cli/requirements.lock`: a universal hash-locked lock of the CLI's dependencies for every platform; the CLI CI job now
  installs from it with `--require-hashes` on Windows, macOS and Linux. `cli/release-tools.lock` pins the build tools.
- `docs/cli.md` (the developer CLI guide with a security model summary, also on the docs site) and
  `CLI_RELEASE_CHECKLIST.md` (one-time PyPI and GitHub setup, TestPyPI rehearsal, staging validation with real GitHub
  and GitLab, release steps).
- `packages/engine/README.md`, so the engine's package page is not empty.

## 2026-12-07: Phase 4E, sandbox runner and verification

### Added
- **Sandbox runner** (`app.sandbox.service`): a separate service for hosts of its own that runs projects' tests in
  throwaway containers (no network for test code, not root, resource limits, gVisor via `CATAPHRACT_SANDBOX_RUNTIME=runsc`).
  Workers use it when `CATAPHRACT_SANDBOX_URL` and `CATAPHRACT_SANDBOX_TOKEN` are set, and never need Docker. See
  `docs/OPERATIONS.md`.
- **`cataphract verify <finding>`** (exit 0 fixed, 1 still reproducible, 8 inconclusive) and
  `POST /api/v1/findings/{id}/verifications`. Code and dependency findings are re-analysed from the code as it is now
  (and the fix's regression test runs on the runner); web findings get the existing live retest. A `fixed` verdict
  closes the finding. Migration 10 extends `finding_verifications`.

### Changed (behaviour)
- **Only test runs on the sandbox runner count for the low risk tier.** Docker on the worker shares the worker's
  kernel and network, so it no longer makes a fix low risk; without a runner every fix needs an approval.
  `/api/v1/meta` reports `sandbox: true` only when a runner is configured.
- Test code in containers runs as the service's user instead of root (POSIX hosts).

## 2026-12-07: Phase 4D, investigation and hybrid remediation

### Changed (behaviour)
- **Every fix now has a risk tier, decided by the server**, and the tier decides what may happen:
  - low: may be applied automatically, but only under the `autonomous` repository policy;
  - medium: a person with the approve role must approve it;
  - high: guidance only. No patch is kept, nothing can be approved, applied or published.
  Classes that change who may do what (authentication, sessions, authorization, cryptography, CORS, CSRF), secrets
  (fixed by rotation), infrastructure network or IAM changes, protected paths and anything without a traced root cause
  are high. A patch that touches auth, CI, migrations or other manifests, deletes functions or changes file modes is
  raised to high afterwards. Low needs a deterministic playbook, a small diff and a passing test run in the isolated
  sandbox, so without a sandbox every fix needs an approval.
- **Autonomous mode publishes only low-risk fixes.** Before, it opened a draft pull request for any fix whose
  regression test passed, including authentication and access-control changes. Medium-risk fixes now wait for an
  approval like in assisted mode. This only makes autonomous mode stricter.
- **Console approvals follow the same tier check:** high-risk jobs show "Recommendation only" and the approve call is
  refused (403).

### Added
- `cataphract investigate <finding>`: root cause, data flow, entry point, related locations, recommended fix and tier.
  Changes nothing.
- `cataphract fix <finding>`: the server writes, tests and reviews a patch in an isolated copy (the project's clone, or
  an uploaded full snapshot for CLI projects) and assigns the tier.
  - `--dry-run` shows the diff; `--approve` asks for an approval (the server can refuse); `--no-apply` lets the server
    deliver it (pull request or branch).
  - The CLI applies a patch only with a server-issued grant and only on the commit it was made for. It keeps the
    original files and the patch under `.git/cataphract/applied/`, and `fix <finding> --revert` undoes it.
- Remediation for code and dependency findings (it used to accept web-scan findings only), including a deterministic
  playbook that bumps an exact `requirements*.txt` pin to the advisory's fixed version.
- `/api/v1`: investigations, remediations, the review diff, approve, apply grants and application reports.
  `remediation_approvals` and `apply_grants` (migration 9) record who approved, through which credential, and every
  patch handed to a CLI. Tiers are stored on the finding index.
- Org setting `cli_approvals: console_only` makes CLI approvals return 403.

### Security
- The CLI applies patches itself, never through `git apply`: git consults the repository's `.gitattributes`, whose
  filter drivers run commands, and Git for Windows 2.53 crashes when told to ignore them (`--attr-source`). Paths are
  validated (inside the repository, outside `.git`, no symlinks, no mode changes, renames or binary hunks), every hunk
  must match exactly, and nothing is written unless every file matches.
- Fix branches are named from sanitised finding data (dependency fingerprints contain characters git rejects).

### Fixed
- Patches made where the test sandbox runs (Docker) were rejected: Python inside the container wrote `__pycache__`
  into the job's copy (`docker run` does not inherit the host's `PYTHONDONTWRITEBYTECODE`), the `.pyc` files entered
  the diff, and the review refused the change. The variable is now set inside the container, and bytecode, pytest
  caches and the JUnit report are excluded from every job diff and commit.
- A generated regression test that could not run at all (for example, a dependency missing from the sandbox) was
  recorded as "does not prove the fix" and the patch was rolled back. It is now inconclusive: the fix is not rolled
  back, but it still cannot be low risk. Test errors are recorded separately from failures.
- Files a test run creates (a SQLite database the app opens, reports) entered the patch and made the review reject the
  fix. They are now removed after every test run, so only the Engineer's change can become the patch.
- A generated regression test that fails both before and after the patch (for example, because the app needs a
  database the test does not set up) no longer rolls the fix back. The security review's re-trace decides whether the
  weakness is gone; the fix is marked unproven, so it stays medium risk and needs an approval.
- An approved job's summary now says it was approved, instead of still saying it awaits approval.

## 2026-12-07: Phase 4C, one engine and local scanning

### Added
- `cataphract scan --local` (with `--staged`, `--changed` or `--full`): rules, secrets and IaC on the developer's
  machine. No server, no sign-in, nothing uploaded. JSON and SARIF output.
- `cataphract hook install | uninstall`: a git pre-commit hook running `scan --staged --local`. It never overwrites a
  hook it did not install and defers to hook managers (`core.hooksPath`).
- `packages/engine` (`cataphract-engine`): the static-analysis engine shared by the server and the CLI (`cataphract[local]`).
  `/api/v1/meta` reports the server's engine version.

### Security
- **Fixed: AWS access keys were only partly masked.** The signature captured just the `AKIA`/`ASIA` prefix, so code and
  secret findings kept the key's other 16 characters, every AWS key got the same hash (several keys in one file
  reported once; the git-history scan missed a deleted key while any AWS key remained), and the web check's evidence
  showed only `****` for the key. Keys are now masked to their last four characters. Migration 8 masks what was stored
  before. AWS secret findings get new fingerprints, so their next complete analysis closes the old index entries and
  opens new ones.
- Git-history secret scanning no longer runs text-conversion drivers (`--no-textconv`).

### Changed
- The engine modules moved from `backend/app/codeintel/{sast,secrets_scan,iac,code_findings}.py` and
  `backend/app/checks/signatures.py` to `packages/engine`. The old import paths remain as aliases of the same modules.
- A line marked `cataphract:allow` is now also ignored by the server's secret scan (it already ignored
  `cataphract: ignore`, `gitleaks:allow` and `nosec`), so the old pre-commit checker's marker keeps working.
- `integrations/cli/cataphract_check.py` detects secrets with the shared engine instead of its own signature list.
  Its dependency check is unchanged.
- The Docker image copies `packages/engine/src`; CI installs the engine and tests it on every OS and Python version
  in the CLI matrix.

## 2026-12-07: Phase 4B, scanning and findings from the CLI

### Added
- `cataphract project init` links a checkout to the organization's matching repository (any remote URL form), or
  creates a CLI project (admin), records upload consent (`none`, `changed` or `full`) and writes `.cataphract.toml`.
  `project status` shows consent, policy, the last analysis and open findings.
- `cataphract scan --changed | --staged | --full` uploads only what the scope and the project's consent allow, waits for
  the analysis and exits 1 on new findings at or above `--fail-on`. `--format json|sarif`, `--output`, `--no-wait`.
- `cataphract findings`, `finding <id>` (unique prefixes accepted) and `report --format table|json|sarif`.
- A finding index: every code, dependency and web finding has a stable ID and an open/fixed lifecycle. Existing
  analyses and scans are indexed by migration 7; new ones as they finish (the console's Analyze button included).
- `/api/v1`: projects, consent, snapshots, analyses, findings and project reports. Organization API keys can read and
  scan (CI gating) but cannot create projects or change consent.
- Code analysis of CLI uploads (and of a connected repository's branch requested from the CLI) runs on workers through
  the task queue (`code_analysis`), not on web nodes.

### Security
- Source upload needs consent recorded server-side by an admin; a repository file cannot grant or widen it. Untracked
  files (an untracked `.env`) are never uploaded.
- Snapshot intake: 50 MB compressed / 300 MB uncompressed / 20,000 files / 1.5 MB per file; the archive must match the
  SHA-256 sent with it and its manifest exactly; links, devices, absolute paths, `..` and `.git/` entries are refused;
  decompression ratio is capped. Snapshots are encrypted at rest with the master key, deleted when their analysis
  finishes, and removed by the retention sweep after 7 days at the latest.
- The CLI never lets git run repository-controlled commands: it overrides fsmonitor, hooks, pagers and external diffs,
  and never asks git to read working-tree files (so `.gitattributes` clean filters cannot run).

### Changed
- `deploy/Caddyfile`: request bodies stay limited to 10 MB except CLI snapshot uploads (51 MB).
- Plan gating of code findings moved to `app/services/findings_service.py` (shared by the console and `/api/v1`);
  behaviour is unchanged.

## 2026-12-06: Phase 4A, CLI sign-in and the CLI API

### Added
- `cataphract` CLI (`cli/`): `auth login` signs in through the browser (OAuth 2.0 device authorization grant), so SSO
  and MFA apply; `auth status`; `auth logout` revokes the device on the server. Tokens live in the OS credential store,
  are bound to the server that issued them, and are never sent to a server named only by a repository's
  `.cataphract.toml`.
- `/api/v1`: the versioned API for the CLI (`meta`, device authorization, token refresh and revocation, `whoami`).
- Console: an approval page for CLI sign-ins (`#/device`) and Settings → CLI devices, where users and admins can sign
  devices out.
- Secret scanning recognises Cataphract's own credentials (org API keys and CLI tokens).

### Security
- CLI tokens are personal and scoped (`read`, `scan`, `remediate`, `approve`). They are narrowed to the user's live role
  on every request, work only on `/api/v1`, and stop working when the member is removed or disabled, changes or
  resets their password, or the org starts enforcing SSO. A refresh token presented twice signs the device out.
- Organization API keys can never approve fixes (also enforced in the remediation service, not only by the key
  allow-list).

### Changed
- Remediation start, approval and discard checks moved from the HTTP handlers into
  `app/services/remediation_service.py`; behaviour is unchanged. Audit entries for these actions record which
  credential acted (`console`, `cli` or `api_key`).

## 2026-12-03: stabilization fixes (audit P0-1, P0-2, P1-1, P1-2)

### Security
- Authenticated scans no longer send the customer's session to other sites. Custom headers, caller-supplied headers
  (including test-identity headers) and the cookie jar are sent only to the scanned origin, also when the target
  redirects elsewhere (SSO, outbound links, open redirects). An `http`→`https` upgrade on the same host is still allowed.

### Fixed
- Attack simulation no longer confirms access-control flaws that do not exist. Each confirmation now needs a contrast
  that proves access should have been refused:
  - public routes that answer everyone alike are never "unauthenticated access";
  - a user's own dashboard is never "privilege escalation" (an administrator baseline is required, and only
    unambiguous admin paths count);
  - IDOR is tested only between non-administrative identities, on objects with ownership evidence. A new
    per-identity recon step learns which object links each identity is shown.
- Probes refuse off-origin URLs. When the simulation can't test something, it says why in a new **Not tested** card.
  It also reports when the request budget was spent, instead of skipping silently.
- Confirming an existing indicator (e.g. `A01-IDOR`) no longer duplicates it in the results, reports and exports.
- "Verify fix" no longer replays redacted identities, and it refuses attack-simulation findings instead of wrongly
  reporting them fixed.

## 2026-12-03: advanced attack simulation engine

### Added
- Attack simulation: a context-aware layer on the web scan (`backend/app/simulation/`). It builds an
  application model (routes, object resources, roles, auth mechanisms, trust boundaries), derives
  prioritised attack hypotheses through an extensible agent layer, and confirms or refutes each with
  deterministic, read-only, origin-pinned probes.
- New evidence-backed findings `SIM-UNAUTH-ACCESS`, `SIM-IDOR-CONFIRMED`, `SIM-PRIV-ESC-VERTICAL`;
  confirmed probes upgrade existing indicators (e.g. potential `A01-IDOR`) instead of duplicating.
- Multi-identity web authorization testing via `config.identities` (redacted in stored config).
- Attack-path ranking and probe-recipe regression replay; a new chains rule for confirmed access
  control; an **Attack simulation** console tab and HTML report section.
- Capabilities: `web.attack_surface_map` (Free, passive model) and `web.attack_simulation`
  (Professional, active probes). Vulnerable+hardened test lab `testlab/sim_lab.py`.

## 2026-12-03: post-merge audit fixes

### Security
- Admin-created accounts can no longer be added to, or linked through SSO into, other organizations (cross-tenant takeover).
- Platform-admin e-mail addresses can no longer be self-registered or created by customer admins.
- Active scans require a verified domain when sign-up is open or billing is on (`CATAPHRACT_REQUIRE_VERIFIED_TARGETS`).
- The headless browser is pinned to the validated target IP (DNS rebinding).
- Request bodies over 8 MB (1 MB for webhooks) are refused before parsing; Caddy bounds chunked bodies.
- HTML reports are served sandboxed; only http(s) references become links.

### Added
- Password change: `POST /api/auth/password` and Settings → Your account.

### Changed
- Repository analysis counts toward the per-organization scan-starts limit.
- Indexes on scans, audit log, sessions and memberships.

## 2026-12-03: security engine upgrade

### Added
- **Control effectiveness testing.** JWT verification testing on authenticated scans (signature, alg none, RS256→HS256
  confusion, kid injection, expiry/issuer/audience); rate-limit bypass with spoofed client-IP headers and path variants;
  401/403 bypass; CSRF token enforcement; input-filter/WAF bypass; a per-defence state in the new **Controls** tab.
- **Time-based blind SQL injection** in the scanner (MySQL/MariaDB, PostgreSQL, SQL Server), with a zero-delay
  control and a repeat.
- **Attack-chain correlation** with evidenced and hypothesis steps, chain-aware prioritization, **Attack chains** tab.
- **Reproduction pass, confidence score and reproduction steps** for findings.
- **Code security scan**: SAST rules for misused security controls and LLM integration mistakes, route-structure rules
  (missing auth, missing ownership check), taint and Semgrep findings, secrets (working tree; git history on
  Professional), baselines, SARIF, custom rules.
- **Dependency scanning** for Maven, Gradle lockfiles and NuGet.
- Capabilities `web.control_validation`, `web.attack_chains`, `web.sast` (Free) and `web.sast_deep` (Professional).

### Changed
- Attack-path validation's correlated paths use the shared chain rules.
- Console navigation grouped into sections; findings table shows a 0-100 confidence score.
- HTML reports include chains, controls, verification and reproduction steps.

### Fixed
- Findings links in new views no longer navigate away from the scan.
- PRODUCT_CATALOG capability table regenerated from code (it predated the earlier free-tier change).
