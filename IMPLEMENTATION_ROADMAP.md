# Phase 3 implementation roadmap

Work proceeds milestone by milestone. A milestone is complete only when it has:

- a backend implementation with validated API contracts;
- persistence;
- authorization and entitlement checks;
- automated tests that pass on SQLite and PostgreSQL;
- documentation.

`DEVELOPMENT_STATUS.md` and `PRODUCT_CATALOG.md` are updated at the end of each milestone.

| # | Milestone | Status |
|---|---|---|
| 1 | Audit and foundation: docs, unified assets, central catalog and entitlements, credits, trial, admin API | **Done** (2026-11-29) |
| 2 | Core security divisions | **Done** (2026-11-29) |
| 3 | Autonomous intelligence | **Next** |
| 4 | Remediation | Planned (mostly exists) |
| 5 | Monitoring and intelligence | Planned (partly exists) |
| 6 | Commercialization (payments) | Planned |
| 7 | Marketing and customer experience | Planned |
| 8 | Integrations and final hardening | Planned |

## Milestone 2: core security divisions (next)

1. **AWS Cloud Security division** (`backend/app/cloud/`):
   - **Connection:** cross-account IAM role with an external ID. The customer creates the role from a generated CloudFormation or Terraform snippet using the AWS-managed `SecurityAudit` and `ViewOnlyAccess` policies. Cataphract holds only base credentials (environment or instance role) and calls `sts:AssumeRole` per assessment, so credentials last 1 hour and are never stored.
   - **Client:** SigV4-signed HTTPS with `httpx`, behind the SSRF guard with AWS endpoints allow-listed, or `boto3` if it proves more reliable. Tests use recorded responses or `moto`.
   - **Checks:**
     - IAM: users without MFA, old access keys, root keys, wildcard policies, risky trust policies (`Principal: *`, external accounts without an ExternalId condition);
     - S3: public access block, ACLs, public bucket policies, encryption;
     - EC2 security groups: `0.0.0.0/0` on admin or database ports;
     - EBS and RDS: encryption and public exposure;
     - CloudTrail: multi-region, log validation;
     - GuardDuty and Config: enabled;
     - KMS key rotation;
     - Lambda environment-variable secrets (names and patterns only).
   - **IAM graph:** principals, assumable roles, policies, resources and effective actions. Paths from internet-exposed compute or public principals to sensitive data stores. Every edge cites the policy statement that creates it.
   - **Remediation:** proposed policy and configuration patches (JSON or Terraform) for review. Nothing is ever applied automatically.
   - **Enabling it:** flip `implemented: True` for `cloud.*` only when the integration has run against a real test account or a moto-backed suite. Document which of the two.
2. **Insecure file upload testing:** a new web module that uploads benign polyglot files (no executable content). Checks content-type validation, extension allow-lists, whether uploads are served inline, and path handling.
3. **Browser-based testing (Playwright):** an optional worker capability, Professional and above:
   - DOM XSS sinks seen at runtime;
   - JavaScript-rendered route discovery feeding the crawler;
   - client-side auth flows (record or replay login with test accounts).

   It runs in a sandboxed container with network egress pinned to the target.
4. **Third-party scanners, only where they add coverage:** Nuclei with a curated template allow-list (exposures, misconfigurations, CVE templates with a non-intrusive tag) for Essential and above. ZAP is evaluated but not run blindly. Each tool runs behind the SSRF guard and has its output normalized into `Finding`.
5. **API schema drift:** store the imported spec hash and endpoint set per API asset, diff on each scan, and flag undocumented and removed endpoints.

## Milestone 3: autonomous intelligence

- **Agent framework:** shared scan state, an agent registry and execution traces, building on the `pentest/` engine. The nine agents are recon, mapping, authentication, API, injection, business logic, exploitation validation, analyst and reporting. They provide:
  - tool-invocation logging, budgets, timeouts, retries and cancellation;
  - confidence scores;
  - human approval checkpoints for high-impact steps.
- **Business-logic testing:**
  - workflow replay with step skipping;
  - price and quantity tampering on supplied flows;
  - IDOR across roles in multi-step sequences.

  Uses customer test accounts and synthetic data only.
- **Cross-domain attack-path graph:**
  - entity and edge tables (application, endpoint, finding, cloud resource, identity, AI app, data asset), each edge carrying evidence references or an explicit "inferred" label;
  - a graph API, plus regeneration after each rescan.

## Milestone 4: remediation

- A Root Cause Analyst as a distinct agent.
- **Fix verification by live rescan:** after a PR merges or a patch is deployed, re-run the original check against the asset. Preserve the original evidence and record the verification result in the finding's history.
- Remediation modes per repository policy: suggestion, assisted, and autonomous PR with configured authorization. Never merge.

## Milestone 5: monitoring and intelligence

- Discord and Microsoft Teams channels, each checked against an allow-listed webhook host.
- Event-type subscriptions per channel: new subdomain, DNS change, certificate expiry, new port or service, new vulnerability, new attack path, AI endpoint change.
- NVD feed with CPE-based technology matching that produces *suspected* exposures, kept distinct from verified findings.
- **Security posture score:**
  - per division and overall;
  - a documented, configurable formula built on severity × exploitability (KEV/EPSS) × exposure × business importance × confidence × remediation status;
  - measured on the latest assessment per asset, so it can't be inflated by running more scans;
  - history stored per day.

## Milestone 6: commercialization

- **Razorpay:**
  - subscriptions API (plans per catalog plan key);
  - checkout from the server;
  - webhook HMAC-SHA256 verification (`X-Razorpay-Signature`), idempotent on the event ID, reusing `billing.apply_change` and the delayed-event guard;
  - payment history and invoices from provider data;
  - refunds where the provider supports them.
- Credit-pack and add-on purchases (one-time orders).
- Monthly usage reset is already implicit, because credit periods are per month. Add a report for it.
- **Acceptance:** real sandbox transactions and webhook deliveries in the Razorpay test mode and the Stripe test mode. A provider is marked working only after that has been done and recorded.

## Milestone 7: marketing and customer experience

- **Marketing site:** Home, Web, Cloud, AI, Features, Pricing, Docs, About, Contact, Login, Signup.
  - Served as static pages from the same origin under the same CSP.
  - The pricing page renders from `GET /api/catalog` and hides or labels anything with `implemented: false`.
- **Dashboard:** posture, assets, credits, trial banner, scan profiles with credit costs before starting, and an assets page.
- **Admin dashboard UI** over `/api/admin`.
- Agency mode: a parent org manages client orgs, white-label reports, and executive reports.
- Dark-first theme within the Intaglio identity.

## Milestone 8: integrations and hardening

- Ticketing: GitHub Issues, Jira and Linear, with status sync.
- CI/CD:
  - org API keys (hashed, scoped);
  - a GitHub Action and a GitLab CI template;
  - severity gates;
  - SARIF upload.
- Compliance evidence center: map findings and controls to SOC 2, ISO 27001, PCI DSS, GDPR, ASVS and the OWASP Top 10. It is evidence only, not certification.
- **Hardening:**
  - shared rate limiting (W2);
  - test isolation (W5);
  - load test;
  - backup and restore runbook;
  - security review of every Phase 3 endpoint.

## Exact next step

Milestone 3: autonomous intelligence.

1. **Agent framework** (`backend/app/agents/`):
   - an agent registry and a shared assessment state (assets, endpoints, findings, evidence);
   - a run record with per-agent trace rows (tool, input, output summary, duration, status), budgets (requests, wall time, credits), retries, cancellation and confidence;
   - human approval checkpoints, stored as pending approvals that need an admin.
2. **The nine agents.** Each wraps existing engines rather than duplicating them:
   - recon (ASM, fingerprinting);
   - mapping (crawler, browser routes, API spec);
   - authentication (A07 and session checks);
   - API (apisec);
   - injection (A05);
   - business logic (new: workflow replay with step skipping, numeric tampering on supplied flows);
   - exploitation validation (pentest engine);
   - analyst (dedupe, confidence, correlation);
   - reporting.
3. **Unified attack-path graph** (`graph_entities` and `graph_edges` tables), built from web, API, cloud and AI findings, with evidence references or an explicit inferred label. Cross-domain links include:
   - web SSRF to a cloud instance with IMDSv1;
   - exposed secrets to a cloud principal;
   - an AI app's tools to a data store.
4. **Confidence and risk scoring** shared across all three divisions.
