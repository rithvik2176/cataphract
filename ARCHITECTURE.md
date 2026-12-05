# Cataphract architecture

One security engine with three divisions (Web, Cloud, AI) on shared foundations. This document describes the system as built. Planned parts are marked (planned).

```
               Browser SPA (frontend/, vanilla JS)          Marketing site + pricing (planned, M7)
                              │  same-origin REST, session cookie + CSRF header
┌─────────────────────────────▼──────────────────────────────────────────────────────────────┐
│ FastAPI app (backend/app/main.py)                                                          │
│  guard middleware: session → principal · CSRF · per-org rate limit · security headers       │
│                                                                                            │
│  Commercial core ──────────────────────────────────────────────────────────────────────┐   │
│   catalog.py      plans · capabilities (code) · limits · credits · trial · add-ons      │   │
│   entitlements.py subscription state · require() · limits · credits ledger · trial      │   │
│   scan_gate.py    one gate for every scan (manual or scheduled)                         │   │
│   assets.py       unified asset inventory + web scan profiles                           │   │
│   billing.py      payment providers → verified, idempotent subscription changes         │   │
│  ───────────────────────────────────────────────────────────────────────────────────────┘   │
│  Divisions                                                                                 │
│   Web:   orchestrator.py + checks/ (OWASP 2025) · apisec/ · checks/graphql.py · asm/       │
│          pentest/ (attack-path validation)                                                 │
│   AI:    aisec/ (LLM Top 10, indirect injection, canaries)                                 │
│   Cloud: (planned, M2: AWS read-only posture + IAM graph)                                  │
│  Shared intelligence                                                                       │
│   intel/ (OSV · KEV · EPSS · prioritization · SBOM) · risk.py (CVSS 3.1, grade)            │
│   codeintel/ (inventory, Python AST + Tree-sitter index, taint, dependency graph)          │
│   codeintel/sast.py · secrets_scan.py · code_findings.py (code security scan, SARIF)       │
│   chains.py (attack-chain correlation) · controls.py (control effectiveness states)        │
│   validation.py (replay, confidence score, reproduction steps, chain-aware priority)       │
│   remediation/ (6 agents, worktrees, sandboxed tests, approval, PR)                        │
│   monitoring/ (scheduler, diffing, alerts) · report.py (HTML/JSON/SARIF)                   │
│  Platform: store.py (orgs, users, roles, sessions, credentials, audit) · sso.py            │
│            api_admin.py (platform operators)                                               │
└──────────────┬───────────────────────────────────────┬─────────────────────────────────────┘
               │ db.py (SQLite | PostgreSQL)           │ taskqueue.py (DB-backed queue, leases)
               ▼                                       ▼
        PostgreSQL / SQLite                     worker.py (CATAPHRACT_ROLE=worker):
                                                scans · remediation · monitor runs · pentests
                                                · dependency scans · ASM discovery
```

## Deployment roles

| `CATAPHRACT_ROLE` | Runs |
|---|---|
| `all` (default) | API, scheduler and in-process execution. Single node. |
| `api` | API only. Work is queued in `tasks`. |
| `worker` | Claims tasks with leases and heartbeats. One worker holds the `scheduler` lease, and it also sweeps expired trials and lapsed subscriptions. |

Redis is not used. The database-backed queue already gives durable job coordination, and adding Redis would add a dependency without a clear technical benefit. The one place Redis (or a database table) is justified is cross-node rate limiting (weakness W2, Milestone 8).

## Request authorization layers

1. **Authentication:** the session cookie maps to a principal (user, org, role) in the middleware. SSO-enforced orgs reject password sessions, except for the owner's break-glass login.
2. **Role:** `security.require(request, role)` enforces owner > admin > member > viewer.
3. **Tenancy:** every query is scoped by `org_id`. Cross-tenant reads return 404.
4. **Entitlement:** `entitlements.require(org, capability)`, `check_limit`, `check_scan_quota` and `spend`. Errors are HTTP 402 with the reason and the cheapest tier that unlocks the feature, or 501 for an unimplemented capability.
5. **Scope:** `net.validate_url` and the asset attestation. The SSRF guard runs on every outbound request.
6. **Platform admin:** `/api/admin/*` requires an e-mail listed in `CATAPHRACT_PLATFORM_ADMINS`. Everyone else gets 404.

## Entitlement model

```
catalog (effective = latest valid admin save, else defaults)
   divisions[web|cloud|ai][free|essential|professional|enterprise] → {price, capabilities[], limits{}}
   platform[tier] → platform capabilities · seats[tier] · bundles · credit_costs · trial · addons
subscription (per org)  plan key (bundle | "division:tier" | "trial" | "free") + per-division tiers + status
   status: free · trialing · active · past_due · canceled   (effective state computed at read time:
           expired trials, ended cancellations and past_due beyond the 3-day grace read as free)
entitlements(org) = for each division: tier → capabilities + limits (+ bundle overrides + admin overrides)
                    platform capabilities from the highest tier held · seats
```

- **Credits:** each `credit_usage` row is `(org, period, used, bonus)`. Spending is one conditional `UPDATE … WHERE used + cost <= allowance + bonus`, so it is atomic on both databases. Every movement is written to `credit_ledger`. The period is the calendar month (UTC), or the trial as a whole.
- **Every scan passes `scan_gate.plan_scan`:**
  1. Classify the scan: AI (`llm`), API (`api`) or web profile.
  2. Require the capability for that depth.
  3. Apply depth limits: API identities, AI probes, and Basic restricted to passive modules.
  4. Apply the division's monthly quota and concurrency limit.

  Then `assets.resolve_for_scan` checks the asset limit, `entitlements.spend` charges credits, and the scan starts with metadata `{asset_id, division, profile, credits}`, which is persisted in the `scans.asset_id` and `scans.division` columns. Scheduled runs repeat the whole gate at run time.

## Data model

Tables added in Phase 3 Milestone 1 sit alongside the Phase 2 tables in `store.py`, `taskqueue.py`, `intel/` and `pentest/`.

| Table | Purpose |
|---|---|
| `catalog` | Versioned catalog documents (`version`, `doc`, `saved_by`, `saved`, `note`). |
| `subscriptions` | One row per org: plan, status, per-division tiers, trial window, provider references, period end, cancel-at-period-end flag, and metadata (admin limit overrides, extra capabilities, last provider event time). |
| `trial_claims` | Hashed claims (`org:`, `email:`, `ip:`) for trial abuse prevention. |
| `credit_usage` and `credit_ledger` | Credit balance per period, plus an append-only movement log. |
| `assets` | Unified inventory: division, kind, target, origin, business importance, attestation. Archived, never deleted. |
| `asset_registrations` | Per-month registration counter, the churn guard. |
| `scans.asset_id` and `scans.division` | Link each scan to its asset and division. |
| `billing_events.provider` and `.outcome` | Idempotency plus an audit trail of webhook handling. |

**Schema changes** are versioned (`backend/app/migrations.py`, recorded in `schema_migrations`). Version 1, the
baseline, is the idempotent `init()` code above, frozen as it was when versioning started. Every later change is a new
numbered entry in `MIGRATIONS`: append-only, idempotent (`add_column`, `CREATE ... IF NOT EXISTS`) because SQLite and
PostgreSQL differ in which DDL is transactional, and additive so the previous release still runs against the upgraded
schema. Do not add columns or tables in an `init()` function any more. All schema work runs under a PostgreSQL advisory
lock; see `docs/OPERATIONS.md` "Schema migrations".

| Migration | Adds |
|---|---|
| 2 | `users.email_verified` (default 1, so existing accounts count as verified) and `email_verifications` (hashed single-use tokens) |
| 3 | Indexes on `audit.ts`, `scans.created` and `alert_deliveries.ts` for the retention sweep |

## Safety boundaries for testing

- Targets require an authorization attestation, which is audited. ASM requires proof of domain ownership.
- Active payloads are non-destructive: inert XSS markers, error and boolean SQLi checks, no stacked or time-based write queries. The time-based oracle is used only in attack-path validation, which is opt-in.
- Attack-path validation stays on the scanned origin. It uses GET or an exact replay of the proven request, never DELETE, and reads metadata rather than data rows.
- High-impact steps need an explicit per-run opt-in and the Enterprise capability:
  - session token forgery with harvested keys;
  - read-only OS commands (`id`, `whoami`, `uname`) through proven command injection;
  - cloud credential requests through proven SSRF, with the values masked and never stored.
- Cloud metadata and link-local addresses are always blocked for scanner traffic. Private ranges are blocked unless `CATAPHRACT_ALLOW_PRIVATE` is set (development only).
- Remediation never merges or deploys. Every branch or PR requires approval by a role set in repository policy.

## Frontend

The frontend is a vanilla-JS SPA with no build step, so it has no supply chain to audit at build time. Fonts and assets are self-hosted, and the CSP is strict (`script-src 'self'`). The current visual system is "Intaglio" (`DESIGN.md`, light-only). Phase 3 asks for dark-first; Milestone 7 will add a dark theme as the default within the same identity (ink, seal and serial semantics), instead of replacing the identity.
