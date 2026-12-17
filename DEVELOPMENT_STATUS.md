# Cataphract: development status

Last updated: 2026-12-11. Phases 1–4 and M2 (security intelligence) are complete in code and merged to `main`; section 31 covers the release-readiness fixes. **Nothing is deployed, and no integration that needs a third-party account has been run against the real service** (section 13). Sections 1–30 are a dated record: where an older one disagrees with a later one, the later one is right.

This file records what exists and how complete it is. Status labels:

- **Implemented:** backend, API, persistence, authorization, tests and a UI, verified against the local labs in `testlab/`.
- **Partial:** works, but a named piece is missing.
- **Planned:** not started.
- **Mocked:** only ever exercised against a mock or fake (in tests, never in production paths).
- **External:** implemented, but it needs third-party credentials and has never been run against the real service here.

## 1. Audit of the code base at the start of Phase 3

### Architecture as found

| Layer | What exists |
|---|---|
| Backend | Python 3.10 and FastAPI. 15.7k lines in `backend/app`, organized as one module per capability: `checks/` (OWASP 2025), `apisec/`, `aisec/`, `pentest/`, `asm/`, `intel/`, `codeintel/`, `remediation/`, `repos/`, `monitoring/`. |
| Frontend | A vanilla-JS single-page app in `frontend/`, with no build step and no framework. It uses the "Intaglio" design system (`DESIGN.md`), which is light-only, with self-hosted fonts. |
| Persistence | `db.py` is a dual adapter for SQLite (default) and PostgreSQL (`CATAPHRACT_DATABASE_URL`). All SQL is written in a single portable dialect. Scans are JSON documents in `scans`. Everything else is relational (`store.py`). |
| Jobs | `taskqueue.py` is a database-backed queue with leases, heartbeats and a reaper. `CATAPHRACT_ROLE` is one of `all`, `api` or `worker`. The scheduler holds a leader lease. |
| Authentication and authorization | Scrypt password hashes. Server-side sessions with hashed tokens. CSRF protection uses a custom header plus an Origin check. Four roles: owner, admin, member, viewer. Org-enforced OIDC single sign-on. Login throttling and an audit log. |
| Secrets | Fernet, with a master key from the environment or a generated key file. Stored repository tokens, alert URLs and monitor credentials are encrypted. |
| SSRF guard | `net.SafeClient` pins DNS, blocks private, link-local and metadata ranges (metadata is blocked even with `ALLOW_PRIVATE`), and re-validates every redirect. |
| Integrations | GitHub App (installation tokens), GitLab (project tokens), Stripe (checkout, portal and webhook), SMTP, Slack, generic signed webhooks, OSV, CISA KEV, FIRST EPSS, and Anthropic (opt-in LLM remediation). |
| Deployment | `Dockerfile`, `docker-compose.yml` (app, worker, PostgreSQL, Caddy), and GitHub Actions CI. |

### Capability inventory against the Phase 3 specification

| Spec area | Status | Notes |
|---|---|---|
| Foundational web checks (SQLi, XSS, CSRF, SSRF, auth, access control, misconfiguration, exposure, traversal, headers, components) | Implemented | `checks/a01`–`a10`. Safe, non-destructive payloads. |
| Insecure file upload testing | Implemented (M2) | `checks/upload.py`, opt-in (it writes files): inert HTML, SVG and PHP uploads, confirmed by fetching them back. |
| Scan profiles: Basic, Advanced, Authenticated | Implemented (M1) | `assets.PROFILES`. Basic runs only the passive modules. |
| Autonomous profile | Implemented (M3) | The nine-agent workflow (`agents/`) runs on a shared crawl, with traces, budgets, approvals and the analyst/report. |
| API security (OpenAPI import, BOLA, BFLA, mass assignment, rate limiting, data exposure) | Implemented | `apisec/` covers the OWASP API Top 10 with multi-identity testing. |
| GraphQL testing | Implemented | `checks/graphql.py`. |
| API schema drift detection | Implemented (M2) | `apisec/drift.py`: compared per asset with the previous scan. |
| Browser-based testing (Playwright) | Implemented (M2) | `browser.py`: XSS proven by execution, rendered routes and XHR, tokens in web storage, origin-pinned. |
| Business-logic and multi-step workflow testing | Implemented (M3) | `agents/logic.py`: customer workflows tested for step skipping and value tampering, behind an approval gate. |
| Attack-surface discovery (subdomains, DNS, TLS, ports, forgotten hosts) | Implemented | `asm/`, with domain verification by DNS TXT or a file. |
| Third-party scanners | Partial (M2) | Nuclei is integrated (`tools/nuclei.py`) and verified only with a stand-in binary: **Nuclei itself was not installed or run here**. ZAP, Trivy, Checkov and Prowler are not integrated; the built-in cloud checks cover Prowler's core ground. |
| AWS cloud security | Implemented (M2), External | `backend/app/cloud/`: STS AssumeRole with a per-org external ID, a hard read-only guard, 20 posture checks, IAM analysis and an attack-path graph. Verified against moto, in unit tests and through the UI against a moto server. **Not yet run against a real AWS account.** Scheduled cloud monitoring is still planned. |
| AI security (LLM Top 10, prompt injection, leakage, insecure output, excessive agency, indirect injection) | Implemented | `aisec/`, including poisoned documents and URL-ingestion canaries. |
| Dedicated RAG-leakage and cross-user context tests | Partial | Indirect injection covers the retrieval path. There are no dedicated cross-user tests yet. |
| Remediation engine (explorer, analyst, engineer, tester, reviewer, regression analyst) | Implemented | Six agents. Isolated worktrees. Regression tests must fail before the fix and pass after. Human approval is required. Delivery as a patch, branch or PR. |
| Root Cause Analyst as a separate agent | Partial | Its work is folded into the Analyst. |
| Fix verification by rescanning the live target | Implemented (M4) | `verify.py`: retest re-runs the finding's check family on the live target. |
| Continuous monitoring (scheduled scans, new, fixed and regressed findings, alerts) | Implemented | `monitoring/`. |
| Notifications: Email, Slack, webhook | Implemented | |
| Notifications: Discord, Microsoft Teams | Implemented (M5) | Allow-listed webhook hosts; Discord mentions are disabled. |
| Vulnerability intelligence (OSV, KEV, EPSS, prioritization, SBOM) | Implemented | |
| NVD integration | Implemented (M5), opt-in | `intel/nvd.py`: CVEs suspected from version banners. They are never findings or scored. |
| Unified security posture score per division | Implemented (M5) | `posture.py`: overall plus web, API, cloud, AI and identity scores, a documented formula, daily trend. |
| Cross-domain attack-path graph | Implemented (M3) | `graph.py`: links only on IP or host equality; inferred edges are labelled. |
| Multi-organization management (create, switch, invite, roles, audit) | Implemented | |
| Agency mode and white-label reports | Implemented | `agency.py`, `api_agency.py`, `frontend/agency.js`. Each client is a fully separate org; branding is validated and HTML-escaped. |
| Ticketing (GitHub Issues, Jira, Linear) | Implemented (M8), External | `ticketing.py`: create tickets and sync status inbound. Tested with mocked APIs. |
| Executive reports | Implemented | `/api/reports/executive` (JSON or HTML download), built only from the org's own results, with a no-certification footer. |
| Compliance evidence center | Implemented (M8) | `compliance.py`: SOC 2, ISO 27001, PCI DSS, GDPR, ASVS and the OWASP Top 10. Evidence, not certification. |
| CI/CD gates and organization API keys | Implemented (M8) | `api_keys.py`, the CI gate, SARIF, a GitHub Action and a GitLab template. The HTTP flow was verified live; the shell/jq glue was not run here. |
| Marketing website and pricing page | Implemented (M7) | `frontend/site/`: nine pages. Pricing and plan tables render from `/api/catalog`. |
| Admin dashboard | Implemented (M7) | The *Platform admin* view covers overview, integrations, orgs, subscription overrides, credit grants, catalog editor, failed work, payment events and contact requests. |
| Capability-based entitlements | Implemented (M1) | See below. |
| Usage credits | Implemented (M1) | |
| 14-day Professional trial | Implemented (M1) | The backend is complete. The UI only shows the trial through the billing summary. |
| Stripe | External | Signature verification, idempotency, delayed events and the lifecycle are unit-tested with signed synthetic events. It has never been run against a real Stripe account. |
| Razorpay | External (M6) | Subscriptions, add-on payment links, verified webhooks and payment history are implemented and unit-tested with signed synthetic events and a mocked API. **Not yet run against a Razorpay test-mode account.** |
| Invoices and payment history UI | Implemented (M6) | `billing_payments`: Razorpay charges, failures and refunds, plus Stripe `invoice.paid` with hosted-invoice links, shown on Plan & usage. |
| Redis | Not adopted | The database-backed queue covers job coordination. Redis would only be added for a shared rate-limit store; see weakness W2. |
| Object storage for artifacts | Planned | Reports are rendered on demand from the database. |

### Mocked or simulated paths

- LLM remediation is exercised against a mock in tests, because no API key is set locally. The production path calls the real Anthropic API.
- Stripe and webhook tests use `httpx.MockTransport` and synthetic signed events.
- The labs in `testlab/` are deliberately vulnerable local apps used as scan targets for validation. They are not part of the product.
- No production path returns mock scan results.

### Security weaknesses found in the existing implementation

| ID | Weakness | Status |
|---|---|---|
| W1 | Plan gates were scattered across endpoints. Feature flags were coarse (`api_scans`, `llm_scans`), and Free allowed 20 full active scans a month on any target. | **Fixed in M1.** There is now one entitlement service, one scan gate, assets and profiles. |
| W2 | Rate limiters were in-process, so with several web nodes every limit was multiplied by the node count. | **Fixed in M8.** A shared, atomic database counter is used in multi-node mode. |
| W3 | Scheduled monitor runs did not re-check the organization's plan, so a downgraded org kept being scanned. | **Fixed in M1.** Each run is gated, metered and skipped with an alert when not allowed. |
| W4 | No platform-operator role existed. Plan changes needed database edits. | **Fixed in M1.** Admins come from `CATAPHRACT_PLATFORM_ADMINS` in the environment and cannot be granted from inside the app. |
| W5 | The test suite wrote to the developer's `data/scans.db`. | **Fixed in M8.** `tests/conftest.py` uses a temporary data directory, and `data/` is verified untouched. |
| W8 | `security.client_ip` ignored the reverse proxy, so behind Caddy every per-IP limit (login, registration, trial, contact) was global and one client could lock out everyone. The proxy-aware variant trusted the spoofable left-most `X-Forwarded-For` entry. | **Fixed in M8.** One implementation uses the right-most trusted hop, and compose trusts exactly one hop. |
| W6 | Webhook events applied state changes in arrival order, so a delayed event could roll a subscription back. | **Fixed in M1** with an event-timestamp guard. |
| W7 | Scans were not tied to registered assets, so the plan's asset limits could not be enforced. | **Fixed in M1** with the asset inventory and churn guard. |

## 2. Milestone 1: what was built

- **`app/catalog.py`:** the single source of truth for capabilities, which are code with real `implemented` flags. It also holds the editable configuration:
  - tiers per division;
  - limits, bundles, credit weights, trial and add-ons;
  - versioned saves with validation, including monotonic depth (a higher tier never loses a capability);
  - a public view for the pricing page.
- **`app/entitlements.py`:**
  - subscription state machine (free, trialing, active, past_due, canceled, with a 3-day grace period);
  - capability and limit checks that return 402 with the cheapest tier that unlocks the feature;
  - monthly scan quotas per division;
  - usage credits with atomic conditional spending, refunds, grants and a ledger;
  - the 14-day trial: one per org and per normalized email, at most 3 per network per month, a fixed credit allowance, then a downgrade that keeps all data;
  - dashboard notices.
- **`app/assets.py`:** the unified asset inventory (website, API, AI app, cloud account), with plan limits, a churn guard, archive-never-delete, per-asset scan history and the web scan profiles.
- **`app/scan_gate.py`:** one gate for every scan, whether manual or scheduled. It checks capability, depth limits (API identities, AI probes), the monthly quota and concurrency per division.
- **Gates applied** to scans, attack-path validation (plus the high-impact opt-ins), remediation (assisted, plus AI), monitors (capability, minimum interval and per-run gating), ASM, dependency scans, repositories, SSO and seats.
- **`app/billing.py`:** now payments only. Stripe events map onto catalog plans, with idempotency, a delayed-event guard, upgrades, downgrades, cancel-at-period-end and past_due. The Phase 2 `team` and `enterprise` metadata maps to the Business and Enterprise Unified plans.
- **API endpoints:**
  - `GET /api/catalog` (public);
  - `GET /api/org/credits`;
  - `POST /api/org/billing/trial`;
  - `/api/assets` CRUD and `GET /api/scan-profiles`;
  - `/api/admin/*`: overview, orgs, subscription override, credit grants, catalog editor, failed jobs, billing events.
- **Tests:** `tests/test_entitlements.py` (17) and a rewritten `tests/test_billing.py` (9). The full suite passes: **116 tests, on SQLite and on PostgreSQL**.

## 3. Configuration added in M1

| Variable | Purpose |
|---|---|
| `CATAPHRACT_BILLING=1` | Enables plans, limits and credits. When unset, the instance is self-hosted with every implemented capability. |
| `CATAPHRACT_PLATFORM_ADMINS` | Comma-separated e-mails allowed into `/api/admin`. |
| `CATAPHRACT_STRIPE_PRICES` | JSON map from plan key to Stripe price ID, e.g. `{"business":"price_…","web:professional":"price_…"}`. `CATAPHRACT_STRIPE_PRICE_TEAM` and `_ENTERPRISE` still work, mapped to `business` and `enterprise_unified`. |

## 4. Known limitations (current)

- **Cloud division (AWS):**
  - Posture checks, IAM analysis and attack paths are implemented.
  - Not covered yet: GuardDuty, AWS Config, Lambda, EKS, organizations, SCPs.
  - Policy evaluation ignores conditions (affected edges are flagged as conditional) and does not expand NotAction/NotResource.
  - Scheduled cloud monitoring is not implemented (`cloud.scheduled_monitoring` reports `implemented: false`).
- **Frontend:** the dashboard still shows the Phase 2 plan card. A new Plan & usage view (credits, trial, scan profiles, assets) is part of M7, and so is the dark-first theme.
- **Credit packs:** purchases are recorded as current-period bonus credits and expire with the period.
- **ASM domains:** they count against the web division's asset limit, shared with websites and APIs.

## 5. Milestone 2 progress: AWS Cloud Security division

**Connection** (`cloud/aws.py`):
- The customer deploys a CloudFormation role with the AWS-managed `SecurityAudit` and `ViewOnlyAccess` policies. The role trusts `CATAPHRACT_AWS_PRINCIPAL_ARN` and requires the org's HMAC-derived external ID.
- Each assessment calls `sts:AssumeRole` for 1-hour credentials, held only in memory.
- The account ID returned by `GetCallerIdentity` must match the role ARN.

**Read-only guard:**
- A botocore `before-call` hook refuses every operation that isn't a Describe/Get/List-style read.
- It also refuses reads of secret material: `s3:GetObject`, `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt` and others.
- Tests prove that `CreateBucket`, `RevokeSecurityGroupIngress`, `GetObject` and `GetSecretValue` are blocked.

**Checks** (`cloud/checks.py`), each citing the API evidence and a proposed fix (never applied):
- *Posture:*
  - IAM: root MFA, root keys, console users without MFA, keys older than 90 days, password policy;
  - S3: public buckets via ACL or policy (honouring Block Public Access), missing Block Public Access;
  - EC2: security groups open to the world (all ports, admin ports, database ports), IMDSv1 (high when the instance is internet-facing with a role), EBS volume encryption, EBS default encryption;
  - RDS: public instances, unencrypted instances;
  - CloudTrail: multi-region and logging, log file validation;
  - KMS: key rotation.
- *IAM analysis* (Professional):
  - administrator principals;
  - privilege-escalation primitives (10 IAM actions, plus PassRole combinations);
  - roles anyone can assume;
  - cross-account trust without an external ID;
  - attached wildcard policies.

**Attack paths** (`cloud/graph.py`, Professional), each step carrying its evidence. Footholds the assessment did not observe are labelled *inferred*.
- Internet → exposed instance → instance role → S3 or RDS, or full account admin.
- Internet → public bucket.
- Any AWS account → publicly assumable role → data or admin.
- Internet → public database.

**Service and API:**
- Assessments run in-process or on workers (`cloud_assessment` task) and are persisted in `cloud_assessments`, with new and fixed findings diffed against the previous run.
- Services or regions the role can't read are recorded as **coverage gaps**, shown as "unknown, not secure".
- `/api/cloud/{setup, accounts, accounts/{id}/assess, assessments}`.
- Assessments are gated (`cloud.posture_basic`), with depth set by plan (`iam`, `attack_paths`), plus the cloud quota, concurrency and 5 credits each.

**UI:** a Cloud security page (setup template, connect form, accounts) and an assessment view (KPIs, attack paths with step evidence, findings with proposed fixes, coverage gaps).

**Tests:** `tests/test_cloud.py` has 7 tests: guard, input validation, posture, IAM, attack paths, service persistence and diff, tier and tenant API. The suite is **123 tests, passing on SQLite and PostgreSQL**.


## 6. Milestone 2 completed

- **Insecure file upload** (`checks/upload.py`):
  - Runs only with `submit_forms`, because it writes files.
  - Uploads inert `.html`, `.svg` and `.php` files (the PHP file is declared as `image/png`), then finds where they are served.
  - Confirms stored-XSS vectors (HTML or SVG served inline from the origin) and executed uploads: the PHP tag is gone from the response but the marker remains.
  - Every finding names the test files left on the server.
  - Verified live against the lab: one critical, two medium.
- **API schema drift** (`apisec/drift.py`): compares each scan with the previous one for the same API asset and reports:
  - authentication removed from an operation;
  - new operations without authentication;
  - removed GET operations that still answer, probed without guessing IDs;
  - a change summary.

  Verified live against `api_lab`: a removed endpoint was confirmed still live, and a dropped authentication requirement was flagged.
- **Scheduled cloud monitoring:**
  - Per-account interval, bounded by the plan.
  - A scheduler tick that applies the same gates and credits as a manual run.
  - Skipped runs are audited and alerted.
  - Alerts go to existing channels for new findings at or above the minimum severity.
  - Interval selector on the UI.
- **Nuclei** (`tools/nuclei.py`):
  - Uses the operator-installed binary (`CATAPHRACT_NUCLEI_BIN`).
  - Tag allow-list, with intrusive, DoS, fuzz, brute-force, OAST and default-login templates excluded.
  - `-no-interactsh`, no redirects, no update checks, bounded rate.
  - Matches outside the scanned host are dropped; results are *potential* signature matches.
  - The capability reports `implemented` only where Nuclei is installed.
  - **Not verified against a real Nuclei binary.**
- **Browser-based testing** (`browser.py`, Professional and above, Playwright with Chromium):
  - Proves XSS by execution: the inert payload's only action is a call back into Cataphract.
  - Fragment vectors are reported as DOM XSS; query vectors as XSS executed in the browser.
  - Discovers JavaScript-rendered routes and XHR endpoints, and flags session tokens kept in web storage.
  - Every off-origin request is aborted, and the session header is attached only to same-origin requests.
  - Verified live: 10 pages rendered, 74 third-party requests blocked, 1 executed XSS.
  - No false positive on the lab's `innerHTML = location.hash` sink, because browsers URL-encode the fragment.
- **Tests:** 134, passing on SQLite and PostgreSQL.

## 7. Milestone 3: autonomous intelligence (complete)

- **Agent runtime** (`agents/runtime.py`):
  - Persisted runs, with one trace row per step (agent, tool, input, output summary, status, attempts, timing).
  - Retries with backoff, per-tool timeouts, a wall-clock budget, and cancellation that also stops the child scans.
  - Admin approval checkpoints: requests time out after 1 hour and the gated work is skipped.
  - Runs interrupted by a restart are marked failed at startup.
- **The workflow** (`agents/workflow.py`):
  - The planner records why each agent ran or was skipped, based on recon evidence and customer input.
  - One shared crawl and finding set serve the mapping, authentication, injection, business-logic and configuration agents. Each module's execution is attributed to its agent through orchestrator hooks.
  - The API agent runs when a spec is found or supplied, using encrypted identities.
  - Exploitation validation reuses the attack-path engine. High-impact steps run only after approval and only with the Enterprise capability.
  - The analyst deduplicates across engines and ranks findings by evidence: *validated* (re-exploited) > *confirmed* > *indicator* > *third-party signature*.
  - The report states what was **not** tested.
- **Business-logic agent:** described in the table above. It is tested against a vulnerable and a hardened shop app.
- **API:** `/api/agent-runs` (start, list, detail with trace, cancel, approve or reject). The UI page is **Autonomous**.
- **Unified graph** (`graph.py`, `GET /api/graph`, the **Attack graph** page):
  - Nodes are assets, weaknesses, EC2 instances, cloud accounts and attack paths. Every edge carries evidence or is marked inferred with a reason.
  - Cross-domain chains such as *SSRF in a web app → its EC2 instance (IP match) → metadata (inferred unless proven) → instance role → S3* require `platform.cross_domain_paths` (Professional and above).
  - Node risk (0–100) is the worst open finding, weighted by evidence, plus a capped breadth term, so repeated scans or duplicates can't inflate it.
- **Live verification** (UI-started run against the vulnerable lab):
  - 17 traced steps, 363 requests, 42 deduplicated findings.
  - 7 attack paths (3 proven); 7 findings validated by re-exploitation.
  - Correct "not tested" statements.
  - The run exposed a recon budget bug, now fixed with a regression test.
- **Tests:** 144, passing.

**Not verified:** the graph's cross-domain chain against a real AWS account (unit-tested with recorded data shapes). An approval-gated run with write tests is waiting for a human decision in the dev instance.

## 8. Milestone 4: remediation (complete)

- **Live fix verification** (`verify.py`):
  - `POST /api/scans/{id}/findings/{fid}/retest` re-runs only the finding's OWASP module on the original target, with the original settings and an optional test session.
  - It is gated and metered like a scan, and the plan's depth applies: Free cannot retest an active check.
  - Verdicts are matched by the finding's stable fingerprint:
    - **fixed:** the module completed and the finding is gone;
    - **still reproducible:** the finding appears again;
    - **inconclusive:** the scan did not complete, the module was partial, or the target was unreachable. An incomplete scan is never counted as fixed.
  - Each verification is its own record, linked to the finding, the retest scan and optionally the remediation job. The original evidence is untouched.
  - A *fixed* verdict closes the finding in every monitor that tracks it. Retests interrupted by a restart are re-watched.
  - The UI shows a *Fix verification* section in the finding drawer and on published remediation jobs.
  - Verified live: an SQL injection retest against the still-vulnerable lab returned *still reproducible*.
- **Remediation modes** (repository policy, in the UI's policy card):
  - **Suggestion:** guidance only; fix jobs are refused.
  - **Assisted** (the default): a human approves each fix.
  - **Autonomous** (Enterprise, owner-only, pull-request delivery):
    - opens a **draft** pull request only when the regression test fails before and passes after the patch, and the security review approved it;
    - otherwise the job waits for a human;
    - nothing is ever merged or deployed.
- **Cloud remediation change set:** `GET /api/cloud/assessments/{id}/changeset.sh` returns every proposed fix in one review script.
  - Every command is commented out (tested), the download is audited, and the script is tenant-scoped.
  - A *Download proposed changes* button sits on the assessment page.
- **Not separated:** the Root Cause Analyst remains part of the existing Analyst agent (root-cause classification: confirmed source, likely, unknown). The remediation pipeline already traces it as its own step.
- **Tests:** 153, passing on SQLite and PostgreSQL.

## 9. Milestone 5: monitoring and intelligence (complete)

- **Discord and Microsoft Teams channels** (`monitoring/alerts.py`):
  - Host allow-lists: `discord.com/api/webhooks/…`; `*.webhook.office.com`, `*.logic.azure.com` and Power Platform Workflows.
  - Portable Markdown messages. Teams gets a legacy text card or an Adaptive Card, depending on the URL.
  - Discord messages set `allowed_mentions: none`, so a finding title from a scanned site can never ping `@everyone`.
  - Delivery, retries, SSRF re-validation and the delivery log are shared with the other channels.
- **Event coverage:** alerts already existed for monitoring (new, regressed, fixed, failed, exploited), attack-surface discovery (new hosts, risks such as expiring certificates) and cloud (new findings, failed or skipped scheduled runs, since M2).
- **Security posture score** (`posture.py`, `GET /api/posture`, the *Posture* page):
  - Overall score, plus web, API, cloud, AI and identity.
  - Only the latest assessment per asset counts, findings deduplicate by fingerprint, and the per-asset exponential saturates. Re-scanning cannot move the score (tested).
  - Weights cover severity, threat-intel tier, proven attack path, confidence, public exposure and business importance. They can be configured in the catalog's optional `posture` section.
  - Findings verified fixed or risk-accepted are excluded.
  - History is recorded daily by the scheduler, with a 90-day trend on the page.
  - An org with no assessed assets shows no score, not a perfect one.
  - Live: overall 43 for the lab org.
- **NVD suspected exposures** (`intel/nvd.py`), opt-in with `CATAPHRACT_NVD=1`:
  - `Server` and `X-Powered-By` banners map to CPEs, which are looked up with the NVD 2.0 `virtualMatchString` and cached for 24 hours.
  - Results are shown on the scan overview as **unverified**. They are never findings and never scored.
  - Unit-tested with recorded NVD responses. **Not run against the live NVD API here.**
- **Tests:** 168, passing.

## 10. Milestone 6: commercialization (complete; payment providers not sandbox-verified)

- **Razorpay** (`billing_razorpay.py`):
  - Subscriptions are created server-side from catalog plan keys (`CATAPHRACT_RAZORPAY_PLANS`). The customer authorizes on Razorpay's hosted page (`short_url`), so the app never handles card data and its CSP stays closed.
  - Webhook (`POST /api/billing/razorpay/webhook`):
    - HMAC-SHA256 `X-Razorpay-Signature` over the raw body;
    - applied exactly once per `X-Razorpay-Event-Id`;
    - delayed events can't roll state back (the guard is shared with Stripe).
  - Lifecycle:
    - `subscription.activated`, `charged` and `resumed` make the plan active, including upgrades and downgrades by plan key;
    - `pending` moves it to past_due, with a grace period;
    - `halted`, `cancelled` and `completed` move it to Free, and data is kept.
  - Cancellation goes through Razorpay's cycle-end cancel. Stripe uses its customer portal.
- **Add-ons:**
  - Fixed-price add-ons (credit packs) are sold through Razorpay Payment Links.
  - Credits are granted only by a verified `payment_link.paid` for at least the catalog price. Underpayment is refused (tested).
  - Range-priced, human-delivered assessments are quoted, not self-serve.
- **Payment history:**
  - Razorpay captures, failed attempts and refunds (as negative amounts), plus Stripe `invoice.paid` with its hosted invoice URL.
  - Visible to admins and owners on Plan & usage.
- **UI:** Razorpay plan buttons, credit-pack purchase, cancel, and payment history. Rendered with no console errors on a billing-on instance.
- **Monthly usage reset:** credit periods are calendar months (UTC). There's no job to run; the new period starts at zero.
- **Tests:** 175, passing. They cover successful payment, failed payment, duplicate webhook, delayed webhook, upgrade, downgrade, cancellation, trial expiry, the Free downgrade, entitlement updates and credit reset per period.
- **Still required before claiming payments work:** a recorded run in Razorpay test mode and Stripe test mode, with real webhook deliveries to a public URL.

## 11. Milestone 7: marketing and customer experience

- **Public site** (`frontend/site/`, generated by `build.py`):
  - Pages: Home, Web, Cloud, AI, How it works (including the safety model), Pricing, Docs, About, Contact.
  - Served at clean URLs from the same origin under the same strict CSP, with no inline scripts (tested).
  - Uses the Intaglio identity, set louder for persuasion.
  - Every internal link resolves (tested). No horizontal scroll at 390px, and the nav becomes a scrollable row on small screens.
- **Pricing page:**
  - Rendered from `/api/catalog`, with a monthly/annual toggle (15% off).
  - Tier cards per division state the promise for each depth: discover, assess, investigate and fix, operate.
  - Also: bundles, a comparison table, credit costs, add-ons, trial terms and an FAQ.
  - Capabilities whose `implemented` flag is false appear as "Not available yet" and are never listed as included. On this instance that's Nuclei, which isn't installed.
- **Login and signup:** `/?login=1` and `/?signup=1` open the console's auth screen in the right mode.
- **Contact:** the public form is validated and capped at 5 messages per IP per day (tested). Messages are listed for platform admins only.
- **Admin dashboard UI:** platform admins only; the API returns 404 to everyone else. It covers overview, integration status (including Razorpay, AWS, Nuclei, browser testing and NVD), searchable orgs, per-org subscription override and credit grants with confirmations, the catalog JSON editor (validated, versioned, change note required), failed work, payment events and contact requests.
- **Night impression (dark) theme:**
  - The default for the console, with a remembered toggle.
  - Applied by `theme.js` before first paint, without an inline script.
  - Defined as explicit overrides, not an inversion (see `DESIGN.md`).
- **Fix found while reviewing:** SVG text no longer falls back to a serif font.
- **Agency mode, white-label and executive reports** were built after M8; see section 14.

## 12. Milestone 8: integrations and hardening

- **API keys and the CI/CD gate:**
  - Hashed `ctph_` bearer keys (Enterprise) that work only on an allow-list: start scans, read scans and reports, call the gate.
  - CSRF is exempt only for bearer requests. Keys stop working when the plan loses CI/CD, and can be revoked.
  - The gate fails on unfinished or failed scans and on findings at or above the threshold.
  - **SARIF 2.1.0 export.** It was promised on the docs page but missing; it's implemented now.
  - `integrations/github-action/action.yml` and `integrations/gitlab/cataphract.gitlab-ci.yml`.
  - Verified live: a scan started with a key, the gate failed with 9 blocking findings, the allow-list returned 403 and a bad key returned 401.
- **Ticketing:**
  - GitHub Issues, Jira Cloud and Linear.
  - Tokens are encrypted, and the Jira site URL is checked against the SSRF policy on every call.
  - One open ticket per finding per tracker. Status syncs inbound every 15 minutes.
  - A ticket marked done does not make a finding fixed; only a retest does.
- **Compliance evidence:**
  - Controls are marked issues found, tested with no open issues, or not assessed. A control is never shown as passing without a test that ran.
  - Check-level refinements (secrets, SRI) keep findings out of controls they don't belong to. Found by reviewing real output: leaked AWS keys appeared under PCI 4.2.1, and serialized cookies under 6.4.3.
  - HTML evidence export, with the disclaimer on every view.
- **Hardening:**
  - W2, W5 and W8, listed above.
  - The production start check now requires HTTPS for the Razorpay and NVD APIs, and a Razorpay webhook secret.
  - Security review: every route either calls an auth check or is intentionally public, and every unscoped SQL statement in Phase 3 modules works on a server-generated ID after a tenant-checked load.
- **Operations:** `docs/OPERATIONS.md` covers deploy, backup and restore (the master key is critical), scaling, egress, monitoring and incidents. It includes a development load-test baseline.
- **Tests:** 191, passing.

## 13. External integrations: what has been verified

| Integration | Verified against | Not yet verified |
|---|---|---|
| AWS Cloud division | moto (unit tests and a UI run against a moto server) | A real AWS account |
| GitHub App, GitLab (repositories, pull requests) | Local git repositories, mocked APIs | Real GitHub and GitLab accounts |
| Stripe | Signed synthetic events, mocked API | Stripe test mode with real webhook delivery |
| Razorpay | Signed synthetic events, mocked API | Razorpay test mode with real webhook delivery |
| Nuclei | A stand-in binary | The real Nuclei binary |
| NVD | Recorded responses | The live NVD API |
| GitHub Issues, Jira, Linear | Mocked APIs | Real workspaces |
| GitHub Action, GitLab CI | The HTTP flow (Python), against the live dev server | The shell/jq steps in a real runner |
| Slack, Discord, Teams, signed webhooks | Format, delivery and allow-list unit tests | Real webhooks |
| Single sign-on (OIDC) | Tokens signed by the tests | A real identity provider |
| E-mail (SMTP) | A local test server | A real e-mail provider |
| KEV, EPSS, OSV, deps.dev, crt.sh, container registries | Mocked | A recorded validation run |
| Error reporting (Sentry) | Unit tests of the scrubbing | A real project |
| Sandbox runner | Real Docker in CI, default runtime | gVisor |
| Playwright browser testing | Real headless Chromium against local apps | n/a |
| LLM remediation and AI reasoning | Mocked | Real Anthropic API (no key set locally) |

## 14. Agency mode, white-label and executive reports

- **Agency mode** (`platform.agency`, Enterprise):
  - An agency creates client organizations. Each is a normal organization with its own assets, scans, members and its own subscription, so tenant isolation is unchanged.
  - The creating user becomes the client's owner, so the existing org switcher moves between clients.
  - The Clients page summarizes each client's posture, open criticals, assets, plan and last scan, and shows only clients the user can open.
  - A client organization can't create clients of its own, and each agency has a cap of 200 clients.
- **White-label** (`platform.white_label`, Enterprise):
  - Brand name, accent colour (validated as `#rrggbb`) and footer go on scan HTML reports and executive summaries. All three are HTML-escaped.
  - Client organizations inherit their agency's branding only while the agency still holds the capability.
- **Executive reports** (`platform.executive_reports`, Professional and Enterprise):
  - They cover posture and lenses, trend, confirmed critical and high risks from the latest assessment of each asset, attack paths, remediation progress, and recommended next actions derived from the org's real state.
  - They download as HTML from the Posture page, and every report carries a footer saying it is not a certification.
- **Verified live:** on the dev server, the Clients page and branding form render with no console errors. The HTML download returns 200 as an attachment; the JSON report showed 25 risks and 3 recommendations.
- **Tests:** 193, passing.

## 15. Production rollout tooling

- **Images:** the `Dockerfile` has two targets.
  - `api` is the default: web nodes, no browser.
  - `worker` adds headless Chromium (Playwright, `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright`). It can also include a Nuclei binary, pinned by version and verified by SHA-256, with templates baked in at build time.
  - Compose builds each service from its own target and gives workers `shm_size: 256m`.
- **Restore drill:** `deploy/restore_drill.py` (see `docs/OPERATIONS.md`).
  - Run against the development PostgreSQL: PASS (44 tables, 4,171 rows, the encrypted secret decrypts, the app initialises on the copy).
  - With a wrong master key: FAIL, with exit code 1.
- **Not verified here:**
  - the image build itself. Docker Desktop is installed, but its engine didn't start in this session;
  - a load test on production hardware.

  Both need a running Docker host. The development load-test baseline is in `docs/OPERATIONS.md`.

## 16. Pre-deployment rehearsal (2026-11-30)

Everything that can be checked without Docker or real third-party accounts:

- **Agency flows, live:**
  - create a client; it is listed with the owner role;
  - an invalid colour is rejected (400), and HTML in a brand name is escaped on scan and executive reports;
  - switching into a client works, and the client inherits the agency brand;
  - a client creating its own client is refused (400).
- **Billing on, as a new customer:**
  - Free orgs get 402s that name the required tier (executive reports, agency, white-label). Free credits: 13.
  - The 14-day Professional trial unlocks executive reports but not agency (Enterprise). A second trial is refused (409).
  - Checkout without payment keys returns "not configured" instead of a fake success, and unconfigured webhooks return 404.
  - The pricing page renders ₹ prices and the trial from the live catalog, with no console errors.
- **Production mode on PostgreSQL** (one API node and one worker, behind a simulated single proxy hop):
  - It refuses to start with dev flags, without a master key, or with an http public URL.
  - With a valid configuration, `/readyz` is ready (database, scheduler, secrets). The worker holds the scheduler lease.
  - Session cookies are Secure, HttpOnly and SameSite.
  - Scans of localhost and the cloud metadata address are blocked by the SSRF guard.
  - The per-account login lockout triggers after 8 failures. The per-IP limit (40 per 15 minutes) follows the real client: other IPs are unaffected, and a spoofed left-most `X-Forwarded-For` doesn't escape it.
  - The queued-scan path wasn't exercised here: production mode correctly blocks local targets, and scanning third-party sites needs authorization. The queue was verified earlier in the PostgreSQL distributed-mode run.
- **Fixed:**
  - The app now sends HSTS itself in production over https, in case it's deployed behind a proxy other than the bundled Caddy. Tested.
  - Marketing site accessibility:
    - tertiary text moves from the `dim` grey (3.6:1) to `muted` (5.0:1 or better);
    - skipped heading levels fixed on the home and pricing pages;
    - the sign-in caption goes from 10.5px to 12px.

  The design-hook "flat type hierarchy" findings were false positives: the detector couldn't resolve the served stylesheet path. The eyebrow labels and band text are recorded as sanctioned exceptions in `.impeccable/config.json`.

## 17. Developer documentation (2026-11-30)

- **Guides:** `docs/README.md` indexes eleven guides covering every feature. They were written from the code and cross-checked against it (UI labels, request fields, behaviour), and every internal link and anchor resolves.
- **Generated reference:** `docs/reference/api.md` (every endpoint with access rules, plan gates and request fields) and `docs/reference/plans.md` (tiers, limits, bundles, credits) come from the app via `docs/generate_reference.py`. CI fails if they fall behind the code (`--check`).
- **Gaps found while writing the docs, now fixed:**
  - **The plan history limit was advertised but not enforced.** The pricing page promises an "N-day history" (`history_days`), but nothing used it. It is now a visibility window on scans and cloud assessments: older results are hidden and return 402, are not deleted, and reappear on upgrade. Self-hosted is unlimited. Tested.
  - **The GitLab template told users to include it from a URL that returns 404.** It now says to copy the file and include it locally.
  - **The README was stale:** Razorpay was listed as "planned", and the image note predated the api/worker targets.
- **CI:** builds the `worker` image too, and checks that Chromium launches inside it.
- **Tests:** 196, passing.

## 18. Plan-limit audit (2026-11-30)

Every limit in the catalog was traced to the code that enforces it, including the side doors (scheduled runs, retests, SSO, agency):

- **Enforced:**
  - assets, scans per month, concurrent scans, the minimum monitor interval, AI probes per assessment, API identities and repositories;
  - credits, including scheduled monitor runs, scheduled cloud assessments, retests, remediation jobs, attack-path validation and agent runs, all with refunds on failed starts;
  - seats on manual member adds;
  - the history window (section 17).
- **Fixed:** single sign-on created members without checking seats, so an organization could exceed its plan's seat count through SSO. Provisioning a new member is now refused with a clear message when the organization is full, and the refusal is audited. Nothing is created in that case, and existing members still sign in. Tested.

## 19. Docker images and the full stack, verified (2026-11-30)

Run on Docker 29.9 (Docker Desktop, linux/amd64):

- **`api` image (1.49 GB):** builds.
  - Production mode refuses to start without a master key or with an http URL.
  - With a valid configuration under the compose lockdown (read-only root filesystem, all capabilities dropped, no-new-privileges), it runs as uid 10001.
  - `/readyz` is ready, pages and assets serve, HSTS and CSP are set, and Docker's health check reports healthy.
- **`worker` image (3.01 GB):** the first build **failed**, because Playwright's bundled Node.js needs `libatomic1`, which `python:3.12-slim` lacks.
  - **Fixed in the Dockerfile.** With the fix it builds, and headless Chromium 159 launches and runs JavaScript as the non-root user under the same lockdown.
- **Full compose stack** (Caddy, API, worker, PostgreSQL 16) with `CATAPHRACT_DOMAIN=localhost` (Caddy's internal CA):
  - all services healthy;
  - HTTPS, http→https redirect (308), HSTS, the server header removed, and `/healthz` and `/readyz` blocked from outside (404);
  - sign-up and sign-in through Caddy, with Secure and HttpOnly cookies;
  - local targets refused by the SSRF guard;
  - the app sees the real client address (the Docker gateway), not Caddy's;
  - the worker is connected to PostgreSQL and holds the scheduler lease.
- **Backup and restore:** the `OPERATIONS.md` commands (`pg_dump -Fc` in the db container, `pg_restore` into a new database) produced an identical copy (51 tables; same users, orgs and audit rows).
- **Not verified here:** a scan executed by the containerised worker. Production mode correctly refuses local targets, and scanning third-party sites needs authorization. Do this on staging against your own site.

## 20. Beyond the OWASP lists; documentation on the site (2026-11-30)

- **Vulnerability classes** (`taxonomy.py`): 17 framework-neutral classes. Each CWE used by a check belongs to exactly one class, and a test enforces this. Cloud and tool findings are classed by check ID.
  - Every finding gets `vuln_class`, and scan summaries get `by_class`. OWASP Top 10, API Top 10 and LLM Top 10 remain mappings on each finding.
  - Console: the overview groups findings by class (with an OWASP toggle), the findings list filters and labels by class, and the "OWASP coverage" page is now **Coverage** ("What Cataphract tests").
- **New checks**, each verified against `testlab/vuln_lab.py` and a hardened control that must stay silent:
  - **NoSQL injection.** Operator injection uses a `[$eq]`/`[$ne]` differential and requires both variants to be stable on repeat, so dynamic pages don't trigger it. Document-database errors are also detected. CWE-943.
  - **XXE.** Joined internal entities prove DTD expansion. No external entities are ever sent. CWE-611.
  - **JWTs signed with a guessable secret.** An offline HMAC check against well-known default secrets; nothing is sent and no forged token is used. CWE-1391.
  - **Email and domain security.** Passive DNS checks of SPF, DMARC, CAA and DNSSEC on the registrable domain; IPs and test names are skipped.
- **End-to-end:** an Advanced scan of the lab through the API confirmed the JWT secret (critical), the NoSQL error and the XXE, and reported the NoSQL operator injection as potential. All 67 findings were classified.
- **Copy:** the marketing site, console, docs, PRODUCT.md and README lead with what is tested, with OWASP as one mapping.
- **Docs on the site:** `/docs` and `/docs/<guide>` are rendered from `docs/*.md` by `frontend/site/build.py` (Python-Markdown), with a sidebar, an "on this page" list and prose styles.
  - Every internal link is rewritten and checked, and the build refuses links to unpublished files.
  - The route accepts only `[a-z0-9-]` names; traversal attempts fall through to the console page.
  - A test fails if the published pages are stale.
- **Fixed:** a race where Settings cards that finished loading after you navigated away crashed on missing forms.
- **Tests:** 208, passing. All 108 console and site captures (both themes, desktop and phone) and all 15 docs pages are clean.

## 21. Test repository for the repository features (2026-11-30)

`testrepos/acme-shop` is its own git repository; `testrepos/` is git-ignored, so it isn't in Cataphract's repo. It's a small FastAPI shop with planted flaws: two SQL injections through a `query()` helper, reflected XSS, an open redirect, a hardcoded secret and vulnerable pinned dependencies. Safe code paths act as negative controls, and its own test suite passes. Running it end to end through the API found four real gaps, now fixed and tested:

- **Boolean SQL injection missed on template-heavy pages.** Fixed cut-offs couldn't separate "rows" from "no rows" when the template dominates or the input is echoed, and a 200→404 status flip was ignored. Now: the echoed payload is replaced with the original value (any case, HTML-escaped forms too), the true condition must reproduce the baseline and the false one must depart from it, or the false condition flips the status. Both must be stable on repeat. Tested on a vulnerable template-heavy app and a safe one that echoes input.
- **The tracer didn't follow database helpers.** Calls named like driver methods (`query`, `execute`, `fetchall`...) were treated as clean before checking whether they were the project's own functions. Project helpers are now followed into, and their results are still treated as clean.
- **No fix for SQL built at the call site of a helper.** New playbook `python-sqli-parameterize-helper` binds the value at the call site. It applies only when the helper forwards its first and second parameters as SQL and bound parameters straight into the driver, and the call passes exactly one argument. It refuses otherwise; tested.
- **Routes sharing a helper collapsed into one trace.** Hits were de-duplicated by sink line, so only the first route reaching `query()` got a trace and the others ended with "no fix". They're now de-duplicated per (sink, route).
- **Also fixed:**
  - a relative local-repository path now resolves inside the configured repository root (escape attempts are still refused; tested);
  - vulnerable-dependency findings are always classed as components, whatever CWE their advisory carries.
- **Result:** all four planted web flaws end in a *ready* fix job with a regression test that fails before the patch and passes after. Tests: 217, passing.

## 22. Licence risk and infrastructure-as-code scanning (2026-11-30)

- **Licence risk** (`intel/licenses.py`, `web.license_risk`, Essential and above).
  - Every dependency scan records each package's licence and a category: permissive, public domain, weak, strong or network copyleft, non-commercial, or unknown.
  - It flags what needs a decision, explains why, and lists the most restrictive first.
  - SPDX `OR` takes the most permissive choice and `AND` the strictest.
  - **Sources:** licences in lockfiles first (npm, Composer), then deps.dev (npm, PyPI, Go, Cargo, Maven, NuGet), cached for 30 days. The feed URL is operator-set, with an https check in production, and `CATAPHRACT_LICENSES=0` disables lookups.
  - The CycloneDX SBOM now lists every package with its licence, not only the vulnerable ones.
  - **Verified against the live deps.dev API** for npm, scoped npm, PyPI, Go and Cargo, including dual licences and "non-standard".
- **IaC scanning** (`codeintel/iac.py`, `web.iac_scan`, Essential and above).
  - Covers Terraform, CloudFormation (YAML with short-form tags, or JSON), Kubernetes, Dockerfiles and docker-compose. No new dependencies: it uses a small Terraform block parser and PyYAML.
  - **Terraform constructs handled:** heredoc and `jsonencode` policies, `dynamic` blocks, standalone rules and policy documents.
  - Results appear on the repository page as a full-width **Infrastructure as code** card, with file, line, resource and fix.
  - Each finding classifies into the vulnerability taxonomy (CWE-732 was added to access control).
  - Cataphract's own Dockerfile and compose files scan clean.
- **Both are enforced server-side:** results are withheld for plans without the capability.
- **Found and fixed:** the dependency scanner silently skipped every package whose name starts with "http" (`httpx`, `httpcore`, `httplib2`). It treated those lines as URL requirements, so the packages were never checked for advisories.
- **End to end on testrepos/acme-shop** (now with a Dockerfile, a Kubernetes manifest and Terraform): all 12 planted IaC issues found, a variable-supplied password correctly not flagged, and all 7 packages with licences and a complete SBOM.
- **Tests:** 247, passing.

## 23. Free tier, container images, trust badge, PR comments, pre-commit CLI (2026-12-01)

- **Free tier upgraded** (catalog only; every limit is still enforced server-side).
  - Added to Free: Advanced scans as an opt-in, dependency scanning, licence risk, IaC, container images and weekly scheduled scans.
  - Limits: 10 web scans and 10 credits a month (about one Advanced scan), 30-day history, 1 repository, 2 seats.
  - Free scans still default to Basic; paid plans default to their deepest profile.
  - Essential keeps API testing, attack surface discovery and Nuclei.
- **Container image scanning** (`intel/images.py`, `web.container_scan`, the **Containers** page).
  - Pulls public images over the Registry v2 API with no Docker daemon, applying layers in order with whiteouts.
  - Reads dpkg (by source package), apk (by origin), Python `site-packages` and npm `node_modules`, and matches against OSV with KEV/EPSS.
  - RPM images are reported as "not assessed", never as clean.
  - **Safety:** registry, token-server and redirect hosts pass the SSRF policy; downloads are capped (`CATAPHRACT_IMAGE_MAX_MB`); nothing in the image is run.
  - **Verified live:** alpine:3.18.0, debian:12.0-slim, python:3.9.0-slim and node:16-alpine3.15 all scanned; a Red Hat image was reported as not assessed and a private ghcr image was refused.
- **Public trust page and badge** (`trust.py`, Settings → Trust page & badge, every plan).
  - `/trust/<token>` and `/trust/<token>/badge.svg`. "Verified" needs the latest full scan (retests excluded) within 30 days, with no critical/high finding open, confirmed or unconfirmed; fixes proven by retest count as closed.
  - The page never shows findings. It's opt-in, admin-only and audited, and unpublishing revokes the link.
  - The first version counted only confirmed findings; the live check showed a badge saying "verified" over two unconfirmed high findings, so the rule was tightened.
- **Pull-request comments** (GitHub Action + gate API).
  - The gate now returns `new` and `resolved` against the previous full scan of the same asset, plus a ready `comment_markdown`.
  - The action posts one comment per PR and edits it on re-runs.
  - Finding text is HTML-entity-encoded and Markdown-escaped, and @mentions are broken, so a scanned site can't inject links or ping anyone (tested).
- **Pre-commit hook / CLI** (`integrations/cli/cataphract_check.py`, standard library only).
  - Checks staged files for secrets (masked in output, with a `cataphract:allow` escape) and lockfiles against OSV.
  - `install-hook` won't replace an existing hook without `--force`.
  - **Verified in a real git repo:** blocked a commit with an AWS key and vulnerable requests/flask, then allowed the fixed commit.
- **Found and fixed:**
  - **Upgrade targets could be commit hashes:** OSV's PyPI advisories include GIT ranges, so dependency scanning could suggest "upgrade to <commit hash>". GIT ranges are now skipped (tested).
  - **Image scans never started:** the start endpoint ran outside the event loop (sync handler), so scans were queued and never ran. It's async now; caught in the live UI test.
  - **Unsafe image references were accepted:** `../etc/passwd` parsed as a registry. Registry names must now be valid hostnames.
  - **The CLI crashed on Windows consoles:** its ✓/✗ symbols can't be printed in the cp1252 encoding, so it falls back to plain text.
- **Tests:** 271, passing (24 new).

## 24. Security engine upgrade: control effectiveness, chains, code security (2026-12-03)

Integrated into the existing scan pipeline, catalog and console; no separate product or dashboard.

- **Control effectiveness testing** (`web.control_validation`, Free on the Advanced profile). **Implemented**, tested against in-process vulnerable and hardened apps (`tests/test_control_effectiveness.py`).
  - JWT verification on authenticated scans (`checks/jwt_validation.py`): corrupted and stripped signatures, alg none, RS256→HS256 confusion with the published JWKS, kid injection, expired session, and exp/iss/aud when the offline check recovered the key. Identity claims are never changed.
  - Rate-limit bypass with six spoofed client-IP headers and path variants, each spoofed request bracketed by plain requests that must stay limited.
  - 401/403 bypass (X-Original-URL/X-Rewrite-URL, path normalisation, spoofed loopback client).
  - CSRF token enforcement (valid vs missing vs forged token; needs `submit_forms`).
  - Input-filter/WAF bypass of a blocked XSS marker (parameter pollution, case and whitespace variants).
  - Time-based blind SQL injection (MySQL/MariaDB, PostgreSQL, SQL Server payloads), sequential, at most six inputs, zero-delay control and repeat.
  - CORS: unanchored suffix-matched origin added.
  - `controls.py` turns findings plus the checks' own records into one state per defence (bypassed / absent / weak / present / correct / tested / not testable).
- **Attack-chain correlation** (`chains.py`, `web.attack_chains`, Free). **Implemented.** 18 rules; steps are findings (with their status) or explicit hypotheses; hypothesis chains are capped at high; members get a priority boost (`validation.chain_priority`). Attack-path validation's correlated paths now use the same rules (one rule set).
- **False-positive reduction** (`validation.py`). **Implemented.** Indicator-based confirmed findings are replayed once at the end of a scan and downgraded if the indicator is gone; findings whose evidence followed a redirect are not replayed (a live run showed a false downgrade otherwise). Confidence score 0-100, verification label, reproduction steps with a placeholder-masked curl.
- **Code security scan** (`codeintel/sast.py`, `secrets_scan.py`, `code_findings.py`; `web.sast` Free, `web.sast_deep` Professional). **Implemented.**
  - 52 rules focused on misused security controls (JWT, auth middleware, roles from the client, CORS with credentials, rate-limit keys, crypto, sessions, uploads, mass assignment, injection) and LLM integration mistakes; two structural rules (route missing its siblings' auth; object loaded by URL id without an ownership check).
  - Python taint findings, Semgrep results and IaC merged into one list with fingerprints that survive line shifts; baseline diff (new/fixed); SARIF with regions and code flows (`GET /api/repos/{id}/code-findings.sarif`).
  - Secrets: working tree (Free) and git history, last 200 commits (Professional). Values are never stored.
  - Custom regex rules per organization (`GET/PUT /api/code-rules`, Professional).
  - Sanity runs: acme-shop, labapp, apilab and `testlab/` produce the expected findings (including api_lab's deliberate BOLA and unauthenticated routes); Cataphract's own backend gives 11 findings, mostly rule strings matching themselves.
- **Dependency scanning:** Maven `pom.xml`, `gradle.lockfile`, NuGet `packages.lock.json` and `.csproj`. **Implemented** (parsers tested; OSV ecosystems Maven and NuGet).
- **Catalog:** four new capabilities. Saved admin catalogs gain capabilities they never mentioned (`catalog.with_new_capabilities`); an admin's explicit choice is kept.
- **Console:** grouped navigation; scan **Controls** and **Attack chains** tabs; overview card; confidence column and chain marker; finding drawer sections for detection method, reproduction and chain membership; repository **Code security** card with filters, baseline and SARIF. Checked in the browser against a live scan of `vuln_lab`.
- **Reports:** HTML report gains attack chains, control effectiveness, verification and reproduction steps; methodology text updated (it previously said no time-based tests run).
- **Docs and site:** new `docs/code-security.md`; web, concepts, AI and dependency docs updated; reference regenerated; website Web & API page updated; PRODUCT_CATALOG table regenerated from code (it was stale) with a competitor free-tier comparison.
- **Live verification:** full engine scan of `vuln_lab` (Advanced, form submission on): 65 findings, 6/6 replayed findings reproduced, 14 controls assessed, 8 chains.
- **Not done / limits:** request smuggling and race-condition testing are not implemented (no raw-socket client; both risk side effects); business-logic testing remains the agent workflows from M3; DOM-XSS proof still needs browser testing; JS/TS taint needs Semgrep; structural route rules cover Express and Flask/FastAPI only.
- **Tests:** 293 passing (22 new).

## 25. Post-merge production readiness audit (2026-12-03)

Full report: `PRODUCTION_READINESS_AUDIT.md`. Fixed on branch `post-merge-audit-fixes`, each with a regression test (`tests/test_audit_hardening.py`, `tests/test_browser.py`):
- **Critical:** admin-created accounts could be carried into other organizations (cross-tenant takeover), so they are now tied to the creating organization (`users.created_by_org`), also for SSO linking. Platform-admin addresses can no longer be self-registered or created by customer admins. Active testing needs a verified domain (`CATAPHRACT_REQUIRE_VERIFIED_TARGETS`, on with open sign-up or billing).
- **High:** password change (`POST /api/auth/password`, Settings → Your account). The headless browser is pinned to the validated IP (DNS rebinding).
- **Medium/Low:** request-body limit (app and Caddy), repository analysis counted as an expensive start, indexes on hot tables, sandboxed HTML report CSP, http(s)-only reference links.
- **Open (see the report's roadmap):** e-mail verification and password reset, MFA, per-org scan fairness, lock file, versioned migrations, observability, key rotation, data deletion; no production deployment yet. *(Since done, see sections 27, 28 and 31: all except data deletion and deployment.)*

## 26. Advanced attack simulation engine (2026-12-03)

Branch `attack-simulation-engine` (cut from `post-merge-audit-fixes`). Design and roadmap:
`ATTACK_SIMULATION_DESIGN.md`. A context-aware layer on top of the web scan — not a separate product.

- **Package `backend/app/simulation/`:**
  - `model.py` — `ApplicationModel` built passively from the crawl, findings, controls and configured
    identities: route templates, object resources, roles, auth mechanisms, trust boundaries. Sends no requests.
  - `hypotheses.py` / `agents.py` — an extensible agent layer (recon, authz, API, code) proposes
    prioritised hypotheses from model facts; no agent generates free text.
  - `probes.py` — deterministic, read-only (GET/HEAD), origin-pinned probes through the scan's
    SafeClient; each returns confirmed/refuted/inconclusive with recorded request/response evidence.
  - `planner.py` — priority queue, bounded by a sub-budget of the scan's request allowance.
  - `paths.py` — ranks confirmed outcomes into attack paths (impact × evidence × exposure).
  - `regression.py` — replays confirmed probe recipes for security regression testing.
  - `engine.py` — orchestrates the above inside `_validate`; writes `extra["simulation"]`.
- **Findings:** `SIM-UNAUTH-ACCESS`, `SIM-IDOR-CONFIRMED`, `SIM-PRIV-ESC-VERTICAL`. A confirmed probe
  upgrades an existing indicator (e.g. potential `A01-IDOR`, not-assessable authorization matrix)
  rather than duplicating. Confirmed and hypothetical results stay distinct in data and UI.
- **Config/catalog:** `ScanConfig.identities` (≤5, redacted); capabilities `web.attack_surface_map`
  (Free, passive) and `web.attack_simulation` (Professional, active); gated via `scan.meta["features"]`.
- **Chains:** new `confirmed_access_control` rule; `SIM-IDOR-CONFIRMED` feeds mass-exfiltration.
- **Console/report:** **Attack simulation** tab (`frontend/assurance.js`, cache-bust `intaglio-51`),
  HTML report section 4c.
- **Docs/site:** `docs/attack-simulation.md`, added to the site nav.
- **Tests:** `testlab/sim_lab.py` (vulnerable + hardened twin), `tests/test_simulation_model.py`,
  `tests/test_simulation_engine.py` (agents, paths, regression, finding upgrade, no-false-positive).
  Full suite **312 passing** on SQLite.
- **Safety:** origin-pinned, read-only by default, bounded sub-budget under the scan throttle, audit
  logged, config redacted; developed and tested against the local labs only.
- **Not done / limits:** write-based role-tampering probes are designed but gated off (reuse
  `submit_forms`) and not yet implemented; per-identity crawling is not done (object sample URLs come
  from the single-identity crawl), so IDOR coverage depends on the crawl surfacing object URLs.

## 27. Post-upgrade stabilization fixes (2026-12-03)

Audit: `STABILIZATION_AUDIT.md` (of `main` at `7c6f19e`). Fixed on branch `stabilization-fixes`, each with a regression
test that fails without the fix (`tests/test_stabilization.py`, `tests/test_simulation_engine.py`):
- **P0-1, credentials across origins:** `net.SafeClient.credentialed()`. Custom headers, caller headers and the cookie
  jar go only to the scanned origin, on every hop. A same-host `http`→`https` upgrade is allowed; a downgrade, another
  port or another host is not.
- **P0-2, simulation false positives:** every confirmation needs a contrast.
  - Unauthenticated access: a signed-in identity is refused while anonymous is served.
  - IDOR: `simulation/recon.py` learns object ownership from the links each non-admin identity is shown; admins are
    never the attacker, and shared objects are never tested.
  - Vertical escalation: needs an administrator baseline; `_ADMIN_RX` is limited to unambiguous admin paths.
  - Probes refuse off-origin URLs.
  - The result carries `skipped` (`budget` / `no_identities`) and `notes` (what could not be tested), shown in the
    console's **Not tested** card.
  - `sim_lab` gained false-positive traps (public API, personal dashboard, shared catalogue, admin reading all orders).
    Its unauthenticated-access flaw is now "role check skipped without a session".
- **P1-1, duplicate on upgrade:** an in-place upgrade no longer calls `scan.on_finding`.
- **P1-2, false "fixed" on retest:** `verify.retest_config` drops stored identities and refuses `SIM-*` findings (400).
- **Still open from the audit:**
  - P1-3: identity input in the web-scan form, and a 402 when identities exceed the plan.
  - P1-4: control/simulation ordering.
  - P1-5: regression replay and the code agent are not wired up.
  - P1-6: password reset and MFA.
  - The P2/P3 items.

## 28. Full audit (2026-12-04) and production readiness sprint (2026-12-05)

- The full audit (PR #5) closed the remaining stabilization items and added password reset and MFA; see `FULL_AUDIT.md`.
- The production readiness sprint (branch `production-readiness`) added versioned migrations, configuration checks,
  structured logs, request IDs, metrics and error reporting, master key rotation, a network-less repository test
  sandbox, data retention, scheduled and verified backups, e-mail verification and hash-locked image dependencies.
  Details, verification and what remains: `PRODUCTION_READINESS_PLAN.md`. 372 tests pass on SQLite and PostgreSQL 16.
- The real-integration matrix in section 13 is unchanged: payments, the LLM, GitHub/GitLab and AWS are still verified
  only against mocks and local labs.

## 29. Phase 4: developer CLI (from 2026-12-06)

- Design approved with the recommended defaults: `PHASE4_CLI_DESIGN.md` (architecture assessment, threat model, API
  plan, hybrid remediation tiers, phased plan).
- Phase A (branch `phase4-cli`): CLI sign-in through the device authorization grant, personal scoped CLI tokens with
  refresh rotation and reuse detection, the `/api/v1` router, console approval page and device management, the
  `cataphract` CLI package (`cli/`) with `auth login|status|logout`, and remediation checks moved into
  `app/services/remediation_service.py`. 394 tests pass on SQLite and PostgreSQL 16, plus 26 CLI unit tests.
- Phase B (same branch): projects and consent (`app/projects.py`, migration 5), hardened snapshot intake with
  encryption at rest and retention (`app/snapshots.py`, migration 6), worker-side code analysis
  (`app/services/analysis_service.py`, task kind `code_analysis`), the finding index with backfill
  (`app/findings_index.py`, `app/services/findings_service.py`, migration 7), and CLI `project init|status`,
  `scan --staged|--changed|--full`, `findings`, `finding`, `report`. 425 tests pass on SQLite and PostgreSQL 16, plus
  35 CLI unit tests; checked live on Windows against a local server. Progress, deviations and what is unverified:
  `PHASE4_CLI_DESIGN.md` section 14.
- Phase C (same branch): the engine extracted to `packages/engine` (`cataphract_engine`; the server loads it from the
  repository, the CLI installs it as `cataphract[local]`), fingerprint parity tests, `scan --local`, the pre-commit
  hook, and the old checker's secrets rebuilt on the engine. Writing those tests found that AWS keys were only partly
  masked in stored findings; fixed, with migration 8 masking stored data.
- Phase D (branch `phase4-d`): risk tiers (`app/remediation/autonomy.py`), code and dependency finding investigation
  (`app/remediation/investigate_code.py`), snapshot-sourced remediation jobs, an investigate mode, approvals and apply
  grants (migration 9), tier checks on console approvals and autonomous publishing (fixes P4, P6), the console's tier
  display, and CLI `investigate` and `fix` with a strict patch applier (`cli/.../git/patch.py`).
- Phase E (branch `phase4-e`, on `phase4-d`): the sandbox runner service and client (`app/sandbox/`, fixes P7), low tier
  only from runner test runs, code and dependency verification (`app/services/verification_service.py`, migration 10,
  fixes P9) and `cataphract verify`. Not verified: a gVisor node pool.
- Phase F (branch `phase4-f`): the release workflow (hash-locked build, strict checks, SBOM, provenance attestation,
  Sigstore signatures, PyPI trusted publishing, GitHub release), the universal CLI lock used by CI, `docs/cli.md` and
  `CLI_RELEASE_CHECKLIST.md`. Rehearsed locally (build, `twine check --strict`, install from the lock, smoke test, SBOM).
- Not yet: the first release. That needs the PyPI trusted-publisher and GitHub environment setup, a decision on public
  versus private publishing, and staging validation with real GitHub and GitLab accounts (all in the checklist).

## 30. M2 security intelligence (2026-12-08 to 2026-12-10)

Design, acceptance numbers, deviations and known limits for every sprint: `M2_SECURITY_INTELLIGENCE_DESIGN.md`,
sections 6, 7 and 11. User documentation: `docs/security-intelligence.md`.

| Capability | Status | Where |
|---|---|---|
| Measurement corpus and benchmark gate | Implemented | `benchmarks/` (golden baseline in CI; external corpora nightly, not gating) |
| Python program model, reachability, dataflow v2 | Implemented | `packages/engine` (`ir`, `flow/`, `pyindex`) |
| Exploitability, confidence, per-finding assessments | Implemented | engine `exploit/`, `confidence/`, `assessment.py`; `services/assessment_service.py`; migrations 11–12 |
| Prioritizer v2, tiers, priority sort, SARIF properties | Implemented | `intel/priority.py` |
| Web-to-code correlation and attack graphs | Implemented | engine `graph_model/`; `services/graph_service.py`; migration 13 |
| JavaScript/TypeScript taint (Express, Koa, Next.js) | Implemented | engine `jsindex.py`, `models/javascript.json` (needs tree-sitter) |
| AI reasoning about assessments | Mocked | `services/reasoning_service.py`, migration 14. Tested only with a mocked model; never run against a real key |
| Accepted sanitizers (operator acceptance of AI proposals) | Implemented | engine `model_ext.py`; migration 15; `POST /findings/{id}/reasoning/{run}/accept`, `GET|DELETE /model/sanitizers` |
| Console views | Implemented | assessment, AI reasoning and acceptance in the repository's code-security card (`frontend/codescan.js`); code attack paths in the attack graph view |

- Engine agreement (Semgrep, rules, taint on the same weakness and line) is cited, verified `pattern_match` evidence
  (engine 0.1.3).
- Cross-file JavaScript/TypeScript data flow (engine 0.1.4): relative `require`/`import`, CommonJS and ES exports,
  re-exports, and route handlers imported from controller modules; up to two calls deep. Benchmark twin
  `js_sqli_layered` (route → controller → service).
- Engine 0.1.5: routers mounted with `app.use(prefix, middleware…, router)` (same file, imported or inline
  `require`, nested) give their routes the full path and the mount's and parent's middleware, so auth applied at
  mount time makes them `reachable_authenticated`; calls through object literals, classes, `new` instances and
  `this`, and handlers like `controller.show.bind(controller)`, are followed. Twin `js_sqli_class_mounted`.
  `python -m app.checkconfig` reports AI as configured for any credential the AI code accepts (key, token or CLI profile).
- Not done: the ≥ 90 % adjudication agreement check (needs a real model and a labelled set). `scan --local` applies accepted sanitizers only with
  `--org-sanitizers` (opt-in, because it contacts the server for their names).

## 31. Release-readiness fixes (from 2026-12-10)

An assessment after M2 listed what blocks a private beta. Fixed so far, each with regression tests:

| Change | Where |
|---|---|
| A job whose worker dies is picked up by another, then closed and refunded if it fails again; a worker finishes its job before stopping | `jobs.py`, `taskqueue.py`, `worker.py` |
| Scans have a time limit; every container has memory, CPU and process limits | `CATAPHRACT_MAX_SCAN_MINUTES`, `docker-compose.yml` |
| Production requires a verified domain by default; each role gets only the credentials it uses | `config.py`, `deploy.py`, `docker-compose.yml` |
| A check that failed or stopped early is reported as not completed, never as clean or fixed | `coverage.py` |
| Every route is tested with another organization's IDs on both databases; a new route is covered automatically | `tests/test_tenant_sweep.py` |
| A payment event takes effect exactly once, even when delivered twice at the same moment or cut off half way | `billing.py` `apply_once`, migration 16 |
| AWS external IDs are stored, so rotating the master key no longer breaks connected accounts | `cloud/aws.py`, migration 17 |
| Self-hosted GitLab is reached only at the address that was checked, by the API client and by git | `repos/providers.py`, `repos/gitops.py` |
| An organization can be deleted completely by the operator; finished runs of every kind follow a retention period | `delete_org.py`, `retention.py` |
| Reads from outside services are retried within limits, writes never; an unreachable service gives a clear message | `retry.py` |
| CI installs hashed, locked versions, the same ones the image ships, and every workflow action is pinned to a commit | `requirements-ci.lock`, `.github/workflows` |
| `cataphract[local]` traces JavaScript; without the parser a local scan says so instead of implying a clean result | `cli/pyproject.toml`, engine `local.py` |
| The CLI and engine share one version (0.1.6), checked in CI; release tags and PyPI environments are protected | `test_production_readiness.py`, repository rules |
| A backup is taken before every migration; an older release refuses a newer database; CI upgrades a populated database from the last release | `migrations.py`, `docker-compose.yml`, `deploy/upgrade_check.py` |
| Metrics and tested alert rules for the database, workers, queue age, stuck tasks, errors, backups, disk and schema | `observability.py`, `deploy/alerts/` |
| An optional restic service copies the backups off-host, encrypted, and reads a sample back; CI shows the copy restores, the wrong password reads nothing and a corrupt copy is rejected | `deploy/offsite.sh`, `docker-compose.yml` |
| The per-organization task cap holds under simultaneous claims on PostgreSQL (it didn't: one organization could fill every worker); a load script checks it in CI | `taskqueue.py`, `benchmarks/load/queue_fairness.py` |
| Compose separates edge, data and egress networks; a host egress filter blocks private ranges, the host and cloud metadata, checked from inside the containers in CI | `docker-compose.yml`, `deploy/egress-firewall.sh`, `deploy/net_check.py` |

- **Not verified:** container limits, per-role environments and the drain on running containers; a scan by the
  containerised worker end to end.
- **Open:** a staging deployment, runs against real third-party accounts, and the limits of access-control testing
  listed in `docs/attack-simulation.md`.
