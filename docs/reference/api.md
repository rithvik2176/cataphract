# API reference

> Generated from the application by `docs/generate_reference.py`. Do not edit by hand.

Base URL: your Cataphract address, for example `https://cataphract.example.com`. All request and response bodies are JSON unless stated otherwise.

**Authentication.** Browser sessions use the `cataphract_session` cookie set by `POST /api/auth/login`; every state-changing request with a session must also send the header `X-Cataphract-CSRF: 1`. Pipelines use an organization API key, `Authorization: Bearer ctph_<id>_<secret>`, which works only on the endpoints marked **API key** below. See [Integrations](../integrations.md). The `cataphract` CLI signs in through the device flow below and sends personal tokens, `Authorization: Bearer ctpa_<id>_<secret>`, which work only on `/api/v1` endpoints and only within the scopes approved for that device.

**Roles.** `viewer` < `member` < `admin` < `owner`. "`member` or above" means viewers get 403.

**Plan gates.** Endpoints marked with a capability return **402** when the organization's plan doesn't include it (the message names the tier that does) and **501** if the capability isn't implemented on this instance. Self-hosted instances with billing off have every implemented capability.

**Errors** are `{"detail": "..."}` with the usual status codes: 400 invalid input, 401 not signed in, 403 not allowed, 404 not found (also used for other organizations' objects), 409 conflict, 422 schema error, 429 rate limited (with `Retry-After`).

## Contents

- [Accounts, organizations and members](#accounts-organizations-and-members)
- [Single sign-on (OIDC)](#single-sign-on-oidc)
- [Scans, findings and reports](#scans-findings-and-reports)
- [Assets, posture, graph and compliance](#assets-posture-graph-and-compliance)
- [Attack surface management](#attack-surface-management)
- [Cloud security (AWS)](#cloud-security-aws)
- [Autonomous agent runs](#autonomous-agent-runs)
- [Attack-path validation](#attack-path-validation)
- [Threat intelligence and dependencies](#threat-intelligence-and-dependencies)
- [Repositories](#repositories)
- [Remediation](#remediation)
- [Monitoring and alerts](#monitoring-and-alerts)
- [API keys and the CI/CD gate](#api-keys-and-the-cicd-gate)
- [CLI API (v1) and CLI devices](#cli-api-v1-and-cli-devices)
- [Ticketing](#ticketing)
- [Agency, branding and executive reports](#agency-branding-and-executive-reports)
- [Plans, credits and billing](#plans-credits-and-billing)
- [Platform administration](#platform-administration)

## Accounts, organizations and members

Sign-up, sign-in, organization switching, members and roles, organization settings and the audit log.

### `GET /api/auth/state`

Access: public

### `POST /api/auth/register`

Access: public

Query parameters: `background`

| Body field | Type | Default |
|---|---|---|
| `email` | `str` | **required** |
| `password` | `str` | **required** |
| `name` | `str` | `''` |
| `org_name` | `str` | `''` |

### `POST /api/auth/verify-email/confirm`

Access: public

| Body field | Type | Default |
|---|---|---|
| `token` | `str` | **required** |

### `POST /api/auth/verify-email/resend`

Same answer whether or not the address has an unverified account.

Access: public

Query parameters: `background`

| Body field | Type | Default |
|---|---|---|
| `email` | `str` | **required** |

### `POST /api/auth/login`

Access: public

| Body field | Type | Default |
|---|---|---|
| `email` | `str` | **required** |
| `password` | `str` | **required** |
| `otp` | `str` | `''` |

### `POST /api/auth/logout`

Access: public

### `POST /api/auth/password`

Change the signed-in user's password. Every other session of the user is signed out; this one is replaced.

Access: `viewer` or above

| Body field | Type | Default |
|---|---|---|
| `current_password` | `str` | **required** |
| `new_password` | `str` | **required** |

### `POST /api/auth/password-reset/request`

E-mail a single-use reset link. The answer is the same whether or not the account exists.

Access: public

Query parameters: `background`

| Body field | Type | Default |
|---|---|---|
| `email` | `str` | **required** |

### `POST /api/auth/password-reset/confirm`

Access: public

| Body field | Type | Default |
|---|---|---|
| `token` | `str` | **required** |
| `new_password` | `str` | **required** |

### `POST /api/org/members/{user_id}/reset-link`

Admin fallback when the server cannot send e-mail: a single-use link to hand to the member.

Access: `admin` or above

### `POST /api/auth/mfa/setup`

Start enrolment: returns a new secret to add to an authenticator app. Nothing changes until /enable.

Access: public

| Body field | Type | Default |
|---|---|---|
| `password` | `str` | **required** |

### `POST /api/auth/mfa/enable`

Access: public

| Body field | Type | Default |
|---|---|---|
| `code` | `str` | **required** |

### `POST /api/auth/mfa/disable`

Access: public

| Body field | Type | Default |
|---|---|---|
| `password` | `str` | **required** |
| `code` | `str` | **required** |

### `POST /api/auth/switch-org`

Access: `viewer` or above

| Body field | Type | Default |
|---|---|---|
| `org_id` | `str` | **required** |

### `GET /api/org/members`

Access: `viewer` or above

### `POST /api/org/members`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `email` | `str` | **required** |
| `role` | `str` | `'member'` |
| `password` | `str` | `''` |

### `PUT /api/org/members/{user_id}`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `role` | `str` | **required** |

### `DELETE /api/org/members/{user_id}`

Access: `admin` or above

### `PUT /api/org/settings`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `llm_enabled` | `bool` | `False` |

### `GET /api/org/audit`

Access: `admin` or above

## Single sign-on (OIDC)

Per-organization OIDC configuration and the sign-in flow.

### `POST /api/auth/sso/start`

Access: public

| Body field | Type | Default |
|---|---|---|
| `email` | `str` | **required** |

### `GET /api/org/sso`

Access: `admin` or above

### `PUT /api/org/sso`

Access: `admin` or above · Plan: `platform.sso`

| Body field | Type | Default |
|---|---|---|
| `enabled` | `bool` | `False` |
| `issuer` | `str` | `''` |
| `client_id` | `str` | `''` |
| `client_secret` | `Optional[str]` | `None` |
| `domains` | `List[str]` | `[]` |
| `default_role` | `str` | `'viewer'` |
| `enforce` | `bool` | `False` |

### `GET /auth/sso/callback`

Access: public

Query parameters: `code` (default ``), `state` (default ``), `error` (default ``)

## Scans, findings and reports

Start and manage web, API and AI-application scans; retest findings; download reports.

### `GET /metrics`

Access: public

### `GET /canary/{token}`

Public poisoned page for indirect prompt-injection tests (see aisec/canary.py).

Access: public

Query parameters: `d` (default ``)

### `GET /healthz`

Access: public

### `GET /readyz`

Access: public

### `POST /api/validate`

Access: `member` or above

| Body field | Type | Default |
|---|---|---|
| `target` | `str` | **required** |

### `GET /api/checks`

Access: public

### `POST /api/scans`

Access: `member` or above · **API key** allowed · Success: 201

| Body field | Type | Default |
|---|---|---|
| `target` | `str` | **required** |
| `authorized` | `bool` | `False` |
| `config` | `ScanConfig` | `ScanConfig(max_depth=2, max_pages=40, max_requests=2000, ...` |
| `config.max_depth` | `int` | `2` |
| `config.max_pages` | `int` | `40` |
| `config.max_requests` | `int` | `2000` |
| `config.concurrency` | `int` | `5` |
| `config.delay_ms` | `int` | `30` |
| `config.timeout_s` | `float` | `12` |
| `config.max_injection_points` | `int` | `40` |
| `config.modules` | `List[str]` | `['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', ...` |
| `config.submit_forms` | `bool` | `False` |
| `config.respect_robots` | `bool` | `False` |
| `config.check_vuln_db` | `bool` | `True` |
| `config.custom_headers` | `Dict[str, str]` | `{}` |
| `config.identities` | `List[ApiIdentity]` | `[]` |
| `config.identities[].name` | `str` | **required** |
| `config.identities[].role` | `str` | `'user'` |
| `config.identities[].headers` | `Dict[str, str]` | `{}` |
| `config.identities[].login` | `Optional[LoginRecipe]` | `None` |
| `config.identities[].login[].mode` | `str` | `'form'` |
| `config.identities[].login[].url` | `str` | **required** |
| `config.identities[].login[].username` | `str` | **required** |
| `config.identities[].login[].password` | `str` | **required** |
| `config.identities[].login[].username_field` | `Optional[str]` | `None` |
| `config.identities[].login[].password_field` | `Optional[str]` | `None` |
| `config.identities[].login[].extra_fields` | `Dict[str, str]` | `{}` |
| `config.identities[].login[].check_text` | `str` | **required** |
| `config.identities[].login[].check_url` | `Optional[str]` | `None` |
| `config.identities[].login[].logged_out_text` | `Optional[str]` | `None` |
| `config.identities[].login[].token_path` | `Optional[str]` | `None` |
| `config.identities[].login[].token_header` | `str` | `'Authorization'` |
| `config.identities[].login[].token_prefix` | `str` | `'Bearer '` |
| `config.role_rules` | `List[RoleRule]` | `[]` |
| `config.role_rules[].path` | `str` | **required** |
| `config.role_rules[].roles` | `List[str]` | **required** |
| `config.login` | `Optional[LoginRecipe]` | `None` |
| `config.login[].mode` | `str` | `'form'` |
| `config.login[].url` | `str` | **required** |
| `config.login[].username` | `str` | **required** |
| `config.login[].password` | `str` | **required** |
| `config.login[].username_field` | `Optional[str]` | `None` |
| `config.login[].password_field` | `Optional[str]` | `None` |
| `config.login[].extra_fields` | `Dict[str, str]` | `{}` |
| `config.login[].check_text` | `str` | **required** |
| `config.login[].check_url` | `Optional[str]` | `None` |
| `config.login[].logged_out_text` | `Optional[str]` | `None` |
| `config.login[].token_path` | `Optional[str]` | `None` |
| `config.login[].token_header` | `str` | `'Authorization'` |
| `config.login[].token_prefix` | `str` | `'Bearer '` |
| `config.api` | `Optional[ApiOptions]` | `None` |
| `config.api[].spec_url` | `Optional[str]` | `None` |
| `config.api[].spec_text` | `Optional[str]` | `None` |
| `config.api[].identities` | `List[ApiIdentity]` | `[]` |
| `config.api[].identities[].name` | `str` | **required** |
| `config.api[].identities[].role` | `str` | `'user'` |
| `config.api[].identities[].headers` | `Dict[str, str]` | `{}` |
| `config.api[].identities[].login` | `Optional[LoginRecipe]` | `None` |
| `config.api[].identities[].login[].mode` | `str` | `'form'` |
| `config.api[].identities[].login[].url` | `str` | **required** |
| `config.api[].identities[].login[].username` | `str` | **required** |
| `config.api[].identities[].login[].password` | `str` | **required** |
| `config.api[].identities[].login[].username_field` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].password_field` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].extra_fields` | `Dict[str, str]` | `{}` |
| `config.api[].identities[].login[].check_text` | `str` | **required** |
| `config.api[].identities[].login[].check_url` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].logged_out_text` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].token_path` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].token_header` | `str` | `'Authorization'` |
| `config.api[].identities[].login[].token_prefix` | `str` | `'Bearer '` |
| `config.api[].allow_write_tests` | `bool` | `False` |
| `config.llm` | `Optional[LlmOptions]` | `None` |
| `config.llm[].method` | `str` | `'POST'` |
| `config.llm[].body_template` | `str` | `'{"message": "{{prompt}}"}'` |
| `config.llm[].response_path` | `str` | `'reply'` |
| `config.llm[].headers` | `Dict[str, str]` | `{}` |
| `config.llm[].system_prompt_canary` | `Optional[str]` | `None` |
| `config.llm[].render_url` | `Optional[str]` | `None` |
| `config.llm[].document_template` | `Optional[str]` | `None` |
| `config.llm[].document_url` | `Optional[str]` | `None` |
| `config.llm[].url_ingestion` | `bool` | `False` |
| `config.llm[].max_probes` | `int` | `40` |
| `profile` | `Optional[str]` | `None` |

### `POST /api/scans/{scan_id}/findings/{finding_id}/retest`

Re-run the check that produced a finding against the live target and record fixed / still reproducible.

Access: `member` or above · Success: 202

| Body field | Type | Default |
|---|---|---|
| `headers` | `Dict[str, str]` | `{}` |
| `job_id` | `Optional[str]` | `None` |

### `GET /api/findings/{fingerprint}/verifications`

Access: `viewer` or above

### `GET /api/scans`

Access: `viewer` or above · **API key** allowed

### `GET /api/scans/{scan_id}`

Access: `viewer` or above · **API key** allowed

Query parameters: `since` (default `0`)

### `POST /api/scans/{scan_id}/cancel`

Access: `member` or above

### `DELETE /api/scans/{scan_id}`

Access: `admin` or above

### `GET /api/scans/{scan_id}/report.{fmt}`

Access: `viewer` or above · **API key** allowed

Query parameters: `download` (default `0`)

### `POST /api/contact`

Public contact form. Stored for platform admins (no outbound e-mail is triggered by visitors); rate-limited per IP by the guard middleware and capped per IP per day here.

Access: public · Success: 201

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | **required** |
| `email` | `str` | **required** |
| `company` | `str` | `''` |
| `topic` | `str` | `'Other'` |
| `message` | `str` | **required** |

## Assets, posture, graph and compliance

The asset inventory, the posture score, the unified attack graph, compliance evidence and scan profiles.

### `GET /api/assets`

Access: `viewer` or above

Query parameters: `division` (default `None`), `archived` (default `False`)

### `POST /api/assets`

Access: `member` or above · Success: 201

| Body field | Type | Default |
|---|---|---|
| `kind` | `str` | **required** |
| `name` | `str` | `''` |
| `target` | `str` | **required** |
| `business_importance` | `str` | `'medium'` |
| `authorized` | `bool` | `False` |

### `GET /api/assets/{asset_id}`

Access: `viewer` or above

### `PUT /api/assets/{asset_id}`

Access: `member` or above

| Body field | Type | Default |
|---|---|---|
| `name` | `Optional[str]` | `None` |
| `business_importance` | `Optional[str]` | `None` |

### `DELETE /api/assets/{asset_id}`

Access: `admin` or above

### `GET /api/graph`

Unified graph of assets, weaknesses, cloud resources and attack paths. Cross-domain links need platform.cross_domain_paths (Professional and above).

Access: `viewer` or above

### `GET /api/posture`

Organization security posture (see posture.py for the documented formula).

Access: `viewer` or above

### `GET /api/compliance/{framework}`

Technical evidence mapped to a framework's controls (Professional+). Evidence, not certification.

Access: `viewer` or above · Plan: `platform.compliance`

Query parameters: `fmt` (default `json`)

### `GET /api/scan-profiles`

What each web scan profile tests and whether the org's plan includes it (for the New scan form).

Access: `viewer` or above

## Attack surface management

Verified domains, subdomain and service discovery.

### `GET /api/asm/domains`

Access: `viewer` or above

### `POST /api/asm/domains`

Access: `admin` or above · Plan: `web.asm_discovery` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `domain` | `str` | **required** |

### `POST /api/asm/domains/{did}/verify`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `dev_attestation` | `bool` | `False` |

### `PUT /api/asm/domains/{did}`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `interval_hours` | `Optional[int]` | `None` |
| `use_ct` | `Optional[bool]` | `None` |
| `use_wordlist` | `Optional[bool]` | `None` |
| `ports` | `Optional[List[int]]` | `None` |
| `seeds` | `Optional[List[str]]` | `None` |
| `channel_ids` | `Optional[List[str]]` | `None` |
| `alert_min_severity` | `Optional[str]` | `None` |
| `alert_new_hosts` | `Optional[bool]` | `None` |
| `max_hosts` | `Optional[int]` | `None` |

### `DELETE /api/asm/domains/{did}`

Access: `admin` or above

### `POST /api/asm/domains/{did}/discover`

Access: `member` or above

### `GET /api/asm/domains/{did}`

Access: `viewer` or above

Query parameters: `include_gone` (default `0`)

## Cloud security (AWS)

Read-only AWS account connections, assessments and schedules.

### `GET /api/cloud/setup`

Everything the customer needs to create the read-only role: external ID, trust policy, CloudFormation.

Access: `viewer` or above

### `GET /api/cloud/accounts`

Access: `viewer` or above

### `POST /api/cloud/accounts`

Access: `admin` or above · Plan: `cloud.posture_basic` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | `''` |
| `role_arn` | `str` | **required** |
| `regions` | `List[str]` | `['us-east-1']` |
| `business_importance` | `str` | `'high'` |
| `authorized` | `bool` | `False` |

### `PUT /api/cloud/accounts/{asset_id}`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `name` | `Optional[str]` | `None` |
| `regions` | `Optional[List[str]]` | `None` |

### `PUT /api/cloud/accounts/{asset_id}/schedule`

Access: `admin` or above · Plan: `cloud.scheduled_monitoring`

| Body field | Type | Default |
|---|---|---|
| `interval_minutes` | `Optional[int]` | `None` |
| `channel_ids` | `List[str]` | `[]` |
| `min_severity` | `str` | `'high'` |

### `POST /api/cloud/accounts/{asset_id}/assess`

Access: `member` or above · Plan: `cloud.posture_basic` · Success: 202

### `GET /api/cloud/assessments`

Access: `viewer` or above

Query parameters: `asset_id` (default `None`)

### `GET /api/cloud/assessments/{aid}`

Access: `viewer` or above

### `GET /api/cloud/assessments/{aid}/changeset.sh`

Every proposed fix of an assessment as one reviewable shell script. Nothing in it has been run, and every command is commented out: an engineer uncomments what they accept after review (Cataphract never changes cloud resources).

Access: `viewer` or above

## Autonomous agent runs

Multi-agent assessments with budgets and human approvals.

### `GET /api/agents`

Access: `viewer` or above

### `POST /api/agent-runs`

Access: `member` or above · Plan: `web.autonomous_pentest`, `web.pentest_high_impact` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `target` | `str` | **required** |
| `authorized` | `bool` | `False` |
| `headers` | `Dict[str, str]` | `{}` |
| `identities` | `List[IdentityIn]` | `[]` |
| `identities[].name` | `str` | **required** |
| `identities[].role` | `str` | `'user'` |
| `identities[].headers` | `Dict[str, str]` | `{}` |
| `api_spec_url` | `Optional[str]` | `None` |
| `workflows` | `List[Dict]` | `[]` |
| `allow_writes` | `bool` | `False` |
| `allow_token_forgery` | `bool` | `False` |
| `allow_command_execution` | `bool` | `False` |
| `allow_cloud_credential_access` | `bool` | `False` |
| `max_minutes` | `int` | `30` |
| `max_requests` | `int` | `3000` |

### `GET /api/agent-runs`

Access: `viewer` or above

### `GET /api/agent-runs/{run_id}`

Access: `viewer` or above

### `POST /api/agent-runs/{run_id}/cancel`

Access: `member` or above

### `POST /api/agent-runs/{run_id}/approvals/{approval_id}`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `approve` | `bool` | **required** |

## Attack-path validation

Chaining a scan's proven findings into evidence-backed attack paths.

### `POST /api/scans/{scan_id}/pentest`

Access: `admin` or above · Plan: `web.autonomous_pentest`, `web.pentest_high_impact` · Success: 202

| Body field | Type | Default |
|---|---|---|
| `authorized` | `bool` | `False` |
| `max_requests` | `int` | `1500` |
| `headers` | `Dict[str, str]` | `{}` |
| `allow_token_forgery` | `bool` | `False` |
| `allow_command_execution` | `bool` | `False` |
| `allow_cloud_credential_access` | `bool` | `False` |

### `GET /api/scans/{scan_id}/pentests`

Access: `viewer` or above

### `GET /api/pentests/{pid}`

Access: `viewer` or above

### `POST /api/pentests/{pid}/cancel`

Access: `admin` or above

## Threat intelligence and dependencies

KEV/EPSS/OSV feeds, CVE lookup and repository dependency scans.

### `GET /api/intel/status`

Access: `viewer` or above

### `POST /api/intel/refresh`

Access: `admin` or above

### `GET /api/intel/overview`

Access: `viewer` or above

Query parameters: `limit` (default `100`)

### `GET /api/intel/cve/{cve}`

Access: `viewer` or above

### `POST /api/repos/{repo_id}/dependencies`

Access: `member` or above · Plan: `web.dependency_scan` · Success: 202

### `GET /api/repos/{repo_id}/dependencies`

Access: `viewer` or above

### `GET /api/intel/dependency-scans/{sid}`

Access: `viewer` or above

### `POST /api/intel/image-scans`

Access: `member` or above · Plan: `web.container_scan`

| Body field | Type | Default |
|---|---|---|
| `image` | `str` | **required** |

### `GET /api/intel/image-scans`

Access: `viewer` or above

### `GET /api/intel/image-scans/{sid}`

Access: `viewer` or above

### `GET /api/intel/dependency-scans/{sid}/sbom.json`

CycloneDX 1.5 JSON: every package found (with its licence, for scans that recorded licences), plus the vulnerabilities affecting each. Older scans without licence data list the vulnerable packages only.

Access: `viewer` or above

## Repositories

GitHub/GitLab/local repositories, branches, access review and remediation policy.

### `GET /api/integrations`

Access: `viewer` or above

### `POST /api/integrations/github/start`

Access: `admin` or above

### `POST /api/integrations/github/complete`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `installation_id` | `int` | **required** |
| `state` | `str` | **required** |
| `code` | `Optional[str]` | `None` |

### `GET /api/integrations/{integration_id}/repos`

Access: `admin` or above

### `DELETE /api/integrations/{integration_id}`

Access: `admin` or above

### `POST /api/repos`

Access: `admin` or above · Plan: `web.dependency_scan` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `provider` | `str` | **required** |
| `integration_id` | `Optional[str]` | `None` |
| `full_name` | `Optional[str]` | `None` |
| `base_url` | `Optional[str]` | `None` |
| `project` | `Optional[str]` | `None` |
| `token` | `Optional[str]` | `None` |
| `path` | `Optional[str]` | `None` |
| `targets` | `List[str]` | `[]` |

### `GET /api/repos`

Access: `viewer` or above

### `GET /api/repos/{repo_id}`

Access: `viewer` or above

### `GET /api/repos/{repo_id}/access`

Granted provider permissions (read live from GitHub/GitLab) and the repository's policy.

Access: `viewer` or above

### `PUT /api/repos/{repo_id}/policy`

Access: `admin` or above · Plan: `web.remediation_autonomous`

| Body field | Type | Default |
|---|---|---|
| `run_min_role` | `Optional[str]` | `None` |
| `approve_min_role` | `Optional[str]` | `None` |
| `allow_llm` | `Optional[bool]` | `None` |
| `delivery` | `Optional[str]` | `None` |
| `mode` | `Optional[str]` | `None` |
| `protected_paths` | `Optional[List[str]]` | `None` |

### `GET /api/repos/{repo_id}/branches`

Access: `viewer` or above

### `PUT /api/repos/{repo_id}`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `branch` | `Optional[str]` | `None` |
| `targets` | `Optional[List[str]]` | `None` |

### `DELETE /api/repos/{repo_id}`

Access: `admin` or above

### `POST /api/repos/{repo_id}/analyze`

Clone/fetch the selected branch and build the code-intelligence inventory.

Access: `member` or above

### `GET /api/code-rules`

Access: `viewer` or above

### `PUT /api/code-rules`

Access: `admin` or above · Plan: `web.sast_deep`

| Body field | Type | Default |
|---|---|---|
| `rules` | `List[app.api_repos.CodeRule]` | `[]` |
| `rules[].id` | `str` | **required** |
| `rules[].title` | `str` | **required** |
| `rules[].pattern` | `str` | **required** |
| `rules[].extensions` | `List[str]` | `[]` |
| `rules[].severity` | `str` | `'medium'` |
| `rules[].cwe` | `str` | `'CWE-710'` |
| `rules[].message` | `str` | `''` |
| `rules[].fix` | `str` | `''` |

### `GET /api/repos/{repo_id}/code-findings`

Access: `viewer` or above

### `GET /api/repos/{repo_id}/code-findings.sarif`

Access: public

## Remediation

Fix jobs: analysis, verified patches, approval and delivery.

### `GET /api/remediation/agents`

Access: `viewer` or above

### `POST /api/remediation/jobs`

Access: `member` or above · Plan: `web.remediation_assisted` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `scan_id` | `str` | **required** |
| `finding_id` | `str` | **required** |
| `repo_id` | `str` | **required** |
| `branch` | `Optional[str]` | `None` |

### `GET /api/remediation/jobs`

Access: `viewer` or above

### `GET /api/remediation/jobs/{job_id}`

Access: `viewer` or above

### `POST /api/remediation/jobs/{job_id}/approve`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `draft` | `bool` | `True` |

### `GET /api/remediation/jobs/{job_id}/patch.diff`

The verified patch as a unified diff (how patch-only repositories receive fixes).

Access: `viewer` or above

### `POST /api/remediation/jobs/{job_id}/discard`

Access: `member` or above

### `GET /api/remediation/suggest`

Repositories associated with the finding's host (pre-selects the repo in the UI).

Access: `viewer` or above

Query parameters: `url`

## Monitoring and alerts

Scheduled re-scans, finding lifecycle and alert channels.

### `GET /api/monitoring/overview`

Access: `viewer` or above

### `POST /api/monitoring/monitors`

Access: `admin` or above · Success: 201

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | **required** |
| `target` | `str` | **required** |
| `interval_minutes` | `int` | `1440` |
| `alert_min_severity` | `str` | `'high'` |
| `channel_ids` | `List[str]` | `[]` |
| `config` | `ScanConfig` | `ScanConfig(max_depth=2, max_pages=40, max_requests=2000, ...` |
| `config.max_depth` | `int` | `2` |
| `config.max_pages` | `int` | `40` |
| `config.max_requests` | `int` | `2000` |
| `config.concurrency` | `int` | `5` |
| `config.delay_ms` | `int` | `30` |
| `config.timeout_s` | `float` | `12` |
| `config.max_injection_points` | `int` | `40` |
| `config.modules` | `List[str]` | `['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', ...` |
| `config.submit_forms` | `bool` | `False` |
| `config.respect_robots` | `bool` | `False` |
| `config.check_vuln_db` | `bool` | `True` |
| `config.custom_headers` | `Dict[str, str]` | `{}` |
| `config.identities` | `List[ApiIdentity]` | `[]` |
| `config.identities[].name` | `str` | **required** |
| `config.identities[].role` | `str` | `'user'` |
| `config.identities[].headers` | `Dict[str, str]` | `{}` |
| `config.identities[].login` | `Optional[LoginRecipe]` | `None` |
| `config.identities[].login[].mode` | `str` | `'form'` |
| `config.identities[].login[].url` | `str` | **required** |
| `config.identities[].login[].username` | `str` | **required** |
| `config.identities[].login[].password` | `str` | **required** |
| `config.identities[].login[].username_field` | `Optional[str]` | `None` |
| `config.identities[].login[].password_field` | `Optional[str]` | `None` |
| `config.identities[].login[].extra_fields` | `Dict[str, str]` | `{}` |
| `config.identities[].login[].check_text` | `str` | **required** |
| `config.identities[].login[].check_url` | `Optional[str]` | `None` |
| `config.identities[].login[].logged_out_text` | `Optional[str]` | `None` |
| `config.identities[].login[].token_path` | `Optional[str]` | `None` |
| `config.identities[].login[].token_header` | `str` | `'Authorization'` |
| `config.identities[].login[].token_prefix` | `str` | `'Bearer '` |
| `config.role_rules` | `List[RoleRule]` | `[]` |
| `config.role_rules[].path` | `str` | **required** |
| `config.role_rules[].roles` | `List[str]` | **required** |
| `config.login` | `Optional[LoginRecipe]` | `None` |
| `config.login[].mode` | `str` | `'form'` |
| `config.login[].url` | `str` | **required** |
| `config.login[].username` | `str` | **required** |
| `config.login[].password` | `str` | **required** |
| `config.login[].username_field` | `Optional[str]` | `None` |
| `config.login[].password_field` | `Optional[str]` | `None` |
| `config.login[].extra_fields` | `Dict[str, str]` | `{}` |
| `config.login[].check_text` | `str` | **required** |
| `config.login[].check_url` | `Optional[str]` | `None` |
| `config.login[].logged_out_text` | `Optional[str]` | `None` |
| `config.login[].token_path` | `Optional[str]` | `None` |
| `config.login[].token_header` | `str` | `'Authorization'` |
| `config.login[].token_prefix` | `str` | `'Bearer '` |
| `config.api` | `Optional[ApiOptions]` | `None` |
| `config.api[].spec_url` | `Optional[str]` | `None` |
| `config.api[].spec_text` | `Optional[str]` | `None` |
| `config.api[].identities` | `List[ApiIdentity]` | `[]` |
| `config.api[].identities[].name` | `str` | **required** |
| `config.api[].identities[].role` | `str` | `'user'` |
| `config.api[].identities[].headers` | `Dict[str, str]` | `{}` |
| `config.api[].identities[].login` | `Optional[LoginRecipe]` | `None` |
| `config.api[].identities[].login[].mode` | `str` | `'form'` |
| `config.api[].identities[].login[].url` | `str` | **required** |
| `config.api[].identities[].login[].username` | `str` | **required** |
| `config.api[].identities[].login[].password` | `str` | **required** |
| `config.api[].identities[].login[].username_field` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].password_field` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].extra_fields` | `Dict[str, str]` | `{}` |
| `config.api[].identities[].login[].check_text` | `str` | **required** |
| `config.api[].identities[].login[].check_url` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].logged_out_text` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].token_path` | `Optional[str]` | `None` |
| `config.api[].identities[].login[].token_header` | `str` | `'Authorization'` |
| `config.api[].identities[].login[].token_prefix` | `str` | `'Bearer '` |
| `config.api[].allow_write_tests` | `bool` | `False` |
| `config.llm` | `Optional[LlmOptions]` | `None` |
| `config.llm[].method` | `str` | `'POST'` |
| `config.llm[].body_template` | `str` | `'{"message": "{{prompt}}"}'` |
| `config.llm[].response_path` | `str` | `'reply'` |
| `config.llm[].headers` | `Dict[str, str]` | `{}` |
| `config.llm[].system_prompt_canary` | `Optional[str]` | `None` |
| `config.llm[].render_url` | `Optional[str]` | `None` |
| `config.llm[].document_template` | `Optional[str]` | `None` |
| `config.llm[].document_url` | `Optional[str]` | `None` |
| `config.llm[].url_ingestion` | `bool` | `False` |
| `config.llm[].max_probes` | `int` | `40` |
| `authorized` | `bool` | `False` |
| `run_now` | `bool` | `True` |

### `GET /api/monitoring/monitors/{mid}`

Access: `viewer` or above

### `PUT /api/monitoring/monitors/{mid}`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `name` | `Optional[str]` | `None` |
| `enabled` | `Optional[bool]` | `None` |
| `interval_minutes` | `Optional[int]` | `None` |
| `alert_min_severity` | `Optional[str]` | `None` |
| `channel_ids` | `Optional[List[str]]` | `None` |

### `DELETE /api/monitoring/monitors/{mid}`

Access: `admin` or above

### `POST /api/monitoring/monitors/{mid}/run`

Access: `member` or above

### `GET /api/monitoring/monitors/{mid}/runs/{run_id}`

Access: `viewer` or above

### `POST /api/monitoring/monitors/{mid}/findings/{fp}/accept`

Access: `admin` or above

| Body field | Type | Default |
|---|---|---|
| `reason` | `str` | **required** |
| `days` | `int` | `90` |

### `POST /api/monitoring/monitors/{mid}/findings/{fp}/reopen`

Access: `admin` or above

### `GET /api/monitoring/channels`

Access: `viewer` or above

### `POST /api/monitoring/channels`

Access: `admin` or above · Success: 201

| Body field | Type | Default |
|---|---|---|
| `kind` | `str` | **required** |
| `name` | `str` | **required** |
| `url` | `str` | **required** |
| `min_severity` | `str` | `'high'` |
| `events` | `List[str]` | `['new', 'regressed', 'failed']` |

### `DELETE /api/monitoring/channels/{cid}`

Access: `admin` or above

### `POST /api/monitoring/channels/{cid}/test`

Access: `admin` or above

### `GET /api/monitoring/deliveries`

Access: `viewer` or above

## API keys and the CI/CD gate

Organization keys for pipelines and the pass/fail gate.

### `GET /api/org/api-keys`

Access: `admin` or above

### `POST /api/org/api-keys`

Access: `admin` or above · Plan: `platform.cicd` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | **required** |

### `DELETE /api/org/api-keys/{kid}`

Access: `admin` or above

### `GET /api/ci/scans/{scan_id}/gate`

Access: `viewer` or above · **API key** allowed

Query parameters: `fail_on` (default `high`)

## CLI API (v1) and CLI devices

The versioned API the `cataphract` CLI uses: device sign-in (RFC 8628), token refresh and revocation, and console management of signed-in CLI devices.

### `GET /api/v1/meta`

Access: public · **API key** allowed

### `POST /api/v1/auth/device`

Access: public

| Body field | Type | Default |
|---|---|---|
| `client` | `str` | `'cataphract-cli'` |
| `version` | `str` | `''` |
| `hostname` | `str` | `''` |
| `os` | `str` | `''` |

### `POST /api/v1/auth/token`

Access: public

| Body field | Type | Default |
|---|---|---|
| `grant_type` | `str` | **required** |
| `device_code` | `Optional[str]` | `None` |
| `refresh_token` | `Optional[str]` | `None` |

### `GET /api/v1/auth/device/{user_code}`

Access: signed-in console session

### `POST /api/v1/auth/device/{user_code}/approve`

Access: signed-in console session

| Body field | Type | Default |
|---|---|---|
| `scopes` | `List[str]` | `['read']` |

### `POST /api/v1/auth/device/{user_code}/deny`

Access: signed-in console session

### `GET /api/v1/auth/whoami`

Access: `viewer` or above · **API key** allowed

### `POST /api/v1/auth/revoke`

Access: `viewer` or above

| Body field | Type | Default |
|---|---|---|
| `all_devices` | `bool` | `False` |

### `POST /api/v1/projects`

Link this checkout to the organization's matching repository, or create a CLI project (admin).

Access: `member` or above; CLI devices need the `scan` scope · Success: 201

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | **required** |
| `remote` | `str` | `''` |
| `default_branch` | `str` | `'main'` |
| `consent` | `str` | `'changed'` |
| `link` | `Optional[str]` | `None` |

### `GET /api/v1/projects`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

### `GET /api/v1/projects/{project_id}`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

### `PUT /api/v1/projects/{project_id}/consent`

Access: `member` or above; CLI devices need the `scan` scope

| Body field | Type | Default |
|---|---|---|
| `mode` | `str` | **required** |

### `GET /api/v1/consent-text`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

### `POST /api/v1/projects/{project_id}/snapshots`

Body: the tar.gz itself (see snapshots.py for the format and every check applied).

Access: `member` or above; CLI devices need the `scan` scope · **API key** allowed · Success: 201

Query parameters: `scope` (default `changed`), `base_commit` (default ``), `head_commit` (default ``), `branch` (default ``)

### `POST /api/v1/projects/{project_id}/analyses`

Access: `member` or above; CLI devices need the `scan` scope · Plan: `web.sast` · **API key** allowed · Success: 202

| Body field | Type | Default |
|---|---|---|
| `snapshot_id` | `Optional[str]` | `None` |
| `ref` | `Optional[str]` | `None` |
| `changed_files` | `Optional[List[str]]` | `None` |

### `GET /api/v1/analyses/{analysis_id}`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

### `GET /api/v1/findings`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

Query parameters: `project` (default `None`), `status` (default `open`), `severity` (default `None`), `source` (default `None`), `limit` (default `50`), `cursor` (default `None`), `exploitability` (default `None`), `sort` (default `severity`)

### `GET /api/v1/findings/{finding_id}`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

### `GET /api/v1/findings/{finding_id}/assessment`

The latest assessment: reachability with its witness, exploitability with the decision-table row, confidence, assumptions, missing information and a cited explanation.

Access: `viewer` or above; CLI devices need the `read` scope

### `GET /api/v1/findings/{finding_id}/assessment/history`

Access: `viewer` or above; CLI devices need the `read` scope

### `GET /api/v1/findings/{finding_id}/evidence`

Access: `viewer` or above; CLI devices need the `read` scope

### `POST /api/v1/findings/{finding_id}/reasoning`

Opt-in AI reasoning about a finding's assessment (SI-S7). It never changes the assessment.

Access: `member` or above; CLI devices need the `scan` scope · Success: 202

| Body field | Type | Default |
|---|---|---|
| `tasks` | `List[str]` | `['explain', 'missing']` |

### `GET /api/v1/findings/{finding_id}/reasoning`

Access: `viewer` or above; CLI devices need the `read` scope

### `POST /api/v1/findings/{finding_id}/reasoning/{reasoning_id}/accept`

Owner/admin: accept one AI sanitizer proposal. It changes nothing until the next analysis re-runs the engine.

Access: signed-in console session (`admin` or above)

| Body field | Type | Default |
|---|---|---|
| `function` | `str` | **required** |

### `GET /api/v1/model/sanitizers`

Access: `viewer` or above; CLI devices need the `read` scope

Query parameters: `include_revoked` (default `False`)

### `DELETE /api/v1/model/sanitizers/{extension_id}`

Access: signed-in console session (`admin` or above)

### `GET /api/v1/projects/{project_id}/attack-graph`

Access: `viewer` or above; CLI devices need the `read` scope

### `GET /api/v1/attack-paths/{path_id}`

Access: `viewer` or above; CLI devices need the `read` scope

### `GET /api/v1/assets/{asset_id}/repositories`

Access: `viewer` or above; CLI devices need the `read` scope

### `PUT /api/v1/assets/{asset_id}/repositories`

Owner/admin: link a web asset to the repositories that serve it, so its runtime findings correlate with code.

Access: signed-in console session (`admin` or above)

| Body field | Type | Default |
|---|---|---|
| `repositories` | `List[str]` | **required** |

### `GET /api/v1/projects/{project_id}/report`

The findings of one analysis (default: the project's open code findings) as JSON or SARIF 2.1.0.

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

Query parameters: `format` (default `json`), `analysis` (default `None`)

### `POST /api/v1/findings/{finding_id}/investigations`

Access: public · Success: 202

| Body field | Type | Default |
|---|---|---|
| `snapshot_id` | `Optional[str]` | `None` |

### `POST /api/v1/findings/{finding_id}/remediations`

Access: public · Success: 202

| Body field | Type | Default |
|---|---|---|
| `snapshot_id` | `Optional[str]` | `None` |

### `GET /api/v1/remediations/{job_id}`

Access: `viewer` or above; CLI devices need the `read` scope

### `GET /api/v1/investigations/{job_id}`

Access: `viewer` or above; CLI devices need the `read` scope

### `GET /api/v1/remediations/{job_id}/patch`

The diff, for review. Reading it is not applying it: application goes through apply-grant (design 9.4).

Access: `viewer` or above; CLI devices need the `read` scope

### `POST /api/v1/remediations/{job_id}/approve`

Access: `admin` or above; CLI devices need the `approve` scope

| Body field | Type | Default |
|---|---|---|
| `base_commit` | `Optional[str]` | `None` |
| `publish` | `bool` | `False` |

### `POST /api/v1/remediations/{job_id}/apply-grant`

Access: `member` or above; CLI devices need the `remediate` scope

### `POST /api/v1/remediations/{job_id}/applied`

Access: `member` or above; CLI devices need the `remediate` scope

| Body field | Type | Default |
|---|---|---|
| `grant_id` | `str` | **required** |
| `result` | `str` | **required** |
| `head_commit` | `Optional[str]` | `None` |

### `POST /api/v1/remediations/{job_id}/discard`

Access: `member` or above; CLI devices need the `remediate` scope

### `POST /api/v1/findings/{finding_id}/verifications`

Code and dependency findings: re-analysis of the uploaded code (and the fix's regression test on the sandbox runner). Web findings: a live retest. Async: both start their work on the running event loop.

Access: `member` or above; CLI devices need the `remediate` scope · Success: 202

| Body field | Type | Default |
|---|---|---|
| `snapshot_id` | `Optional[str]` | `None` |

### `GET /api/v1/verifications/{verification_id}`

Access: `viewer` or above; CLI devices need the `read` scope · **API key** allowed

### `GET /api/me/cli-devices`

Access: signed-in console session

### `DELETE /api/me/cli-devices/{device_id}`

Access: signed-in console session

### `GET /api/org/cli-devices`

Access: signed-in console session (`admin` or above)

### `DELETE /api/org/cli-devices/{device_id}`

Access: signed-in console session (`admin` or above)

## Ticketing

GitHub Issues, Jira and Linear.

### `GET /api/ticketing/integrations`

Access: `viewer` or above

### `POST /api/ticketing/integrations`

Access: `admin` or above · Plan: `platform.ticketing` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `provider` | `str` | **required** |
| `name` | `str` | `''` |
| `config` | `Dict[str, str]` | `{}` |
| `token` | `str` | **required** |

### `DELETE /api/ticketing/integrations/{iid}`

Access: `admin` or above

### `POST /api/tickets`

Access: `member` or above · Plan: `platform.ticketing` · Success: 201

| Body field | Type | Default |
|---|---|---|
| `integration_id` | `str` | **required** |
| `scan_id` | `str` | **required** |
| `finding_id` | `str` | **required** |

### `GET /api/findings/{fingerprint}/tickets`

Access: `viewer` or above

## Agency, branding and executive reports

Client organizations, white-label branding and the management summary.

### `GET /api/agency/clients`

Access: `admin` or above · Plan: `platform.agency`

### `POST /api/agency/clients`

Access: `admin` or above · Success: 201

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | **required** |

### `GET /api/org/branding`

Access: `viewer` or above

### `PUT /api/org/branding`

Access: `admin` or above · Plan: `platform.white_label`

| Body field | Type | Default |
|---|---|---|
| `name` | `str` | **required** |
| `color` | `str` | `''` |
| `footer` | `str` | `''` |

### `GET /api/reports/executive`

Access: `viewer` or above · Plan: `platform.executive_reports`

Query parameters: `fmt` (default `json`)

## Plans, credits and billing

The public catalog, the organization's plan and credits, trials, checkout and webhooks.

### `GET /api/catalog`

The pricing page's data: plans, limits, credit weights, add-ons and each capability's real implementation status.

Access: public

### `GET /api/org/billing`

Access: `viewer` or above · **API key** allowed

### `GET /api/org/credits`

Access: `viewer` or above

### `POST /api/org/billing/trial`

Access: `owner` or above

### `POST /api/org/billing/checkout`

Access: `owner` or above

| Body field | Type | Default |
|---|---|---|
| `plan` | `str` | **required** |

### `POST /api/org/billing/portal`

Access: `owner` or above

### `POST /api/billing/stripe/webhook`

Access: public; provider signature required

### `POST /api/org/billing/razorpay/subscribe`

Access: `owner` or above

| Body field | Type | Default |
|---|---|---|
| `plan` | `str` | **required** |

### `POST /api/org/billing/addons/{addon_key}/buy`

Access: `owner` or above

### `POST /api/org/billing/cancel`

Cancel at the end of the paid cycle. Data is never deleted; the org moves to Free when the provider confirms.

Access: `owner` or above

### `GET /api/org/billing/payments`

Access: `admin` or above

### `POST /api/billing/razorpay/webhook`

Access: public; provider signature required

## Platform administration

Operator-only endpoints for accounts listed in CATAPHRACT_PLATFORM_ADMINS.

### `GET /api/admin/whoami`

Access: platform admin

### `GET /api/admin/overview`

Access: platform admin

### `GET /api/admin/orgs`

Access: platform admin

Query parameters: `q` (default ``), `limit` (default `100`)

### `GET /api/admin/orgs/{org_id}`

Access: platform admin

### `PUT /api/admin/orgs/{org_id}/subscription`

Manual (invoice / enterprise contract) subscription. Provider-managed subscriptions should change through the payment provider; this is the operator override, and it is audited.

Access: platform admin

| Body field | Type | Default |
|---|---|---|
| `plan` | `str` | **required** |
| `status` | `str` | `'active'` |
| `period_end` | `Optional[float]` | `None` |
| `seats` | `Optional[int]` | `None` |
| `limit_overrides` | `Dict[str, Dict[str, Optional[float]]]` | `{}` |
| `extra_capabilities` | `List[str]` | `[]` |
| `note` | `str` | `''` |

### `POST /api/admin/orgs/{org_id}/credits`

Access: platform admin

| Body field | Type | Default |
|---|---|---|
| `amount` | `int` | **required** |
| `reason` | `str` | **required** |

### `GET /api/admin/catalog`

Access: platform admin

### `PUT /api/admin/catalog`

Access: platform admin

| Body field | Type | Default |
|---|---|---|
| `doc` | `Dict` | **required** |
| `note` | `str` | `''` |

### `GET /api/admin/jobs`

Access: platform admin

Query parameters: `status` (default `failed`), `limit` (default `100`)

### `GET /api/admin/contact-requests`

Access: platform admin

Query parameters: `limit` (default `100`)

### `GET /api/admin/billing-events`

Access: platform admin

Query parameters: `limit` (default `100`)
