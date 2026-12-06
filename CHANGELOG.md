# Changelog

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
