# Remediation

Cataphract traces a runtime finding to its **root cause in your source code**, prepares a fix with a regression test,
verifies it, and delivers it only after a person approves. After you deploy, a [retest](web-and-api-security.md#retesting-a-finding)
proves it on the live system.

| Level | Plan | What you get |
|---|---|---|
| Recommendations (`web.remediation_suggest`) | Free | Per-finding fix guidance and framework-specific playbooks |
| Source correlation (`web.source_correlation`) | Professional | Findings mapped to routes, parameters and taint paths in a connected repository |
| Assisted remediation (`web.remediation_assisted`) | Professional | The agent pipeline produces a verified patch and waits for approval (10 credits per job) |
| AI-assisted remediation (`web.remediation_ai`) | Professional | LLM agents for cases the deterministic playbooks don't cover (opt-in per organization) |
| Autonomous remediation (`web.remediation_autonomous`) | Enterprise | Per-repository policy can publish proven fixes as **draft** pull requests without waiting. Never merged |

## Connecting a repository

| Provider | How |
|---|---|
| GitHub | Install the operator's GitHub App on the repositories you choose (**Repositories → Install / configure GitHub App**). Cataphract requests 1-hour tokens scoped to **one repository** and only the permissions an operation needs, and never stores them |
| GitLab | A project access token (role Developer, scopes `api` and `write_repository`, with an expiry), encrypted at rest. Self-hosted GitLab URLs go through the SSRF policy |
| Local git | Self-hosted instances only, when the operator enables it |

`POST /api/repos` adds a repository. Give it `targets`: the URLs it serves, so findings on those hosts suggest this
repository. `POST /api/repos/{id}/analyze` clones the chosen branch and builds the code-intelligence inventory: routes,
an AST index, the module dependency graph and Semgrep results.

**Infrastructure as code** (every plan including Free, `web.iac_scan`): the same analysis checks the repository's Terraform,
CloudFormation (YAML or JSON), Kubernetes manifests, Dockerfiles and docker-compose files. Nothing is applied or run.

| Where | Finds |
|---|---|
| Terraform, CloudFormation | Public S3 buckets and disabled Block Public Access; security groups open to the internet on admin, database or all ports (and on ports set by variables); public or unencrypted databases; unencrypted EBS; IAM policies allowing `*` on `*` (inline JSON, heredocs, `jsonencode` and policy documents); IMDSv1; hard-coded credentials |
| Kubernetes | Privileged containers, dangerous capabilities, root users, privilege escalation, host network/PID/IPC, hostPath mounts, unpinned images, missing resource limits, secrets written into env |
| Dockerfile | Running as root, unpinned base images, `ADD` from a URL, `curl … | sh`, secrets in `ENV`/`ARG` |
| docker-compose | Privileged services, host networking, literal secrets in `environment` |

Each issue shows the file, line, resource and the fix, on the repository page under **Infrastructure as code**. The
checks mirror the live AWS checks in [Cloud security](cloud-security.md), so a misconfiguration is caught before
it's deployed as well as after.

**Access review:** `GET /api/repos/{id}/access` reads the permissions actually granted, live from GitHub or GitLab,
next to what Cataphract needs per operation, and flags any excess.

## Repository policy

`PUT /api/repos/{id}/policy` (admin), enforced server-side and audited:

| Field | Meaning |
|---|---|
| `run_min_role` | Minimum role to start fix jobs on this repository |
| `approve_min_role` | Minimum role to approve them |
| `allow_llm` | Whether LLM agents may work on this repository (the organization must also opt in under Settings) |
| `delivery` | After approval: `pull_request` (pull/merge request), `branch_only` (push a branch only) or `patch_only` (nothing pushed; download `GET /api/remediation/jobs/{id}/patch.diff`) |
| `mode` | `suggestion`, `assisted` or `autonomous` (Enterprise). In autonomous mode with `pull_request` delivery, a **draft** pull request opens without waiting only when the regression test proved the fix (failed before, passed after); otherwise the job waits for a human as usual |
| `protected_paths` | Globs agents may never modify. Defaults: `.github/workflows/**`, `**/migrations/**`. A patch touching one is discarded |

## The fix pipeline

`POST /api/remediation/jobs` with `scan_id`, `finding_id`, `repo_id` (and optionally `branch`). Each job runs in an
isolated git worktree:

1. **Codebase Explorer**: ranked context (never the whole repository), the vulnerable file's imports and importers.
2. **Vulnerability Analyst**: route → parameter → taint path → sink, and a classification (below).
3. **Test Engineer**: writes a regression test and runs the existing suite as a baseline.
4. **Remediation Engineer**: applies an AST playbook, or the LLM engineer with a sandboxed edit tool.
5. **Test Engineer**: the regression test must **fail before and pass after**; the unit and integration suites must
   pass; lint and type checks count only issues the patch **introduces** (pre-existing debt never blocks a fix).
6. **Security Reviewer**: independent re-trace, Semgrep and diff heuristics.
7. **Regression Analyst**: test diff, removed routes or functions, new type errors, and the blast radius (every file
   that transitively depends on the change), ending in a ship or roll-back recommendation.

The job ends **ready** with the patch, the test evidence and the reports. An approver then calls
`POST /api/remediation/jobs/{id}/approve` (`{"draft": true}` by default) to deliver per the policy, or
`.../discard`. Cataphract never merges and never deploys.

### Honest classification

Cataphract never invents a source location. Each finding gets one of:

| Class | Meaning |
|---|---|
| `confirmed_source` | Traced to a sink with a data-flow path |
| `static_potential` | Matching code found by static analysis or the LLM, with citations checked against the files, but no traced data flow |
| `runtime_only` | Observable at runtime, no source evidence found |
| `unmappable` | Not tied to code (TLS, server banners and similar) |

### LLM assistance

Off by default per organization (Settings → `llm_enabled`) and per repository (`allow_llm`). When on, agents use
Claude, or [another model the operator configured](OPERATIONS.md#ai-provider), through a tool loop that is confined to the worktree, limited to files implicated by the root cause (tests, CI
config and lockfiles are protected), with no network or shell tools and a token budget per job. Only retrieved snippets
are sent, never the whole repository.

### Coverage today

The deterministic tracer and playbooks cover Python (FastAPI, Flask, Django) for SQL injection, XSS and open redirects,
including SQL that passes through your own database helper (a `query(sql, params)` function wrapping the driver): the
tracer follows the call into the helper, and the fix binds the value at the call site when the helper forwards its
parameters to the driver.
Other languages and vulnerability classes rely on Semgrep rules and the LLM engineer, with human review. Repository
tests run only in a Docker sandbox, or on the host when the operator explicitly allows it, because they execute your
code.

## Closing the loop

After a fix is merged and deployed, **retest** the finding with the job ID
(`POST /api/scans/{scan}/findings/{finding}/retest` with `job_id`). A `fixed` verdict links the patch to proof on the
live system and counts toward the posture score's "verified fixes".
