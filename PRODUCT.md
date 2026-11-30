# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

A mixed team, and both halves use the same dashboard:

- **Application-security engineers** run scans, monitors, attack-surface discovery and attack-path validation. They triage findings, decide what is real and what matters first, and approve remediation.
- **Developers and engineering leads** own the affected code. They receive prioritized, explained findings and reviewed fix pull requests, and they need to act without deep security expertise.

The core job is to go from "something is exposed" to "it is fixed and verified", with evidence the team trusts at every step.

## Product Purpose

The product is a multi-tenant security platform for organizations' own, authorized web applications, APIs and AI applications. It:

- finds vulnerabilities across 17 classes organized by CWE: injection (SQL, NoSQL, command, template, XXE), XSS, access
  control, SSRF, authentication and JWTs, cryptography, secrets, misconfiguration, vulnerable components, business logic,
  AI/LLM, cloud IAM and network exposure, and email and domain security. The OWASP lists and compliance frameworks are
  mappings of these results, not the limit of what is tested;
- proves them;
- ranks them by real-world threat (CISA KEV, EPSS);
- chains them into demonstrated attack paths;
- monitors continuously;
- traces findings to source and opens reviewed, tested fix pull requests through an autonomous multi-agent remediation engine, with human approval.

Success means fewer, truer findings, and a short, auditable path from detection to merged fix.

## Positioning

The claim rests on two things together. Neither alone is enough.

1. **Proof, not noise.** A finding is either *proven* (canary-verified, demonstrated attack path, real file and line) or explicitly *potential*, *inferred* or *not assessable*. The product never fabricates evidence or source locations, never overstates confidence, and explains every prioritization point.
2. **Find-to-fix in one tool.** The same platform that proves the exposure traces its root cause in the codebase. It produces a patch with regression tests and an independent security review, then opens the pull request after a human approves.

## Operating Context

- Used during long working sessions:
  - triaging scan results and attack paths;
  - reviewing remediation jobs and diffs;
  - watching monitors and threat-intel alerts.
- Outputs travel beyond the dashboard:
  - HTML, PDF, JSON and CSV reports;
  - CycloneDX SBOMs;
  - signed webhooks, Slack and e-mail alerts;
  - GitHub and GitLab pull requests;
  - audit logs.
- Deployment is self-hosted (Docker Compose behind Caddy) or multi-tenant SaaS, with PostgreSQL and horizontally scaled workers.
- Roles are viewer < member < admin < owner. Intrusive actions are admin-only, opt-in and audited.

## Capabilities and Constraints

- **Scanning scope:** only targets the organization is authorized to test. Domains are ownership-verified for attack-surface work.
- **Safe probes:** probes are non-destructive by design. Attack-path validation is read-only and same-origin. Opt-ins exist for token forgery, OS command proof and cloud-credential requests. Harvested secrets are never stored unmasked.
- **Terminology the UI must keep:**
  - finding statuses: *confirmed / potential / not assessable / informational*;
  - attack-path statuses: *proven / inferred*;
  - priority tiers: *P1 fix now, P2 fix soon, P3 plan, P4 backlog*;
  - *KEV*, *EPSS*;
  - remediation classification: *confirmed source / static potential / runtime only / unmappable*.
- **Frontend:** a hand-written vanilla JS single-page app (`frontend/`), served by FastAPI. There is no build step and no framework.
- **Rename (done 2026-11-29):** the product is Cataphract everywhere: UI, docs, reports, alert and e-mail copy, the container image, identifiers and `CATAPHRACT_*` settings. Legacy `SENTINEL_*` settings, `_sentinel-challenge` verification records and `X-Sentinel-*` webhook headers remain accepted for existing deployments.

## Brand Commitments

- **Name:** **Cataphract** replaces "Sentinel" (user decision, 2026-11-29). "Praetorian" was considered and rejected because the name is already taken in this market.
- **Identity brief:** the user explicitly requested the following, which is binding for the visual-identity work:
  - a distinctive, professional logo;
  - a shield/guardian-inspired brand mark suitable for an enterprise cybersecurity platform;
  - a cohesive identity covering typography, colors and iconography;
  - it must communicate security, intelligence, authority and technical sophistication;
  - it must avoid generic cybersecurity clichés.
- **Voice:** precise, evidence-first and plain-spoken, already visible in the product copy. Claims are hedged exactly as much as the evidence warrants.

## Evidence on Hand

- Real product capabilities, validated against local labs in `testlab/`:
  - `vuln_lab`, `api_lab`, `llm_lab`, `chain_lab`, `graphql_lab`, `oidc_idp`, `intel_lab` and `smtp_sink`.
- Documentation of each capability: `README.md` and `docs/PHASE2_PLAN.md`.
- **Absent, and must not be fabricated:**
  - customers, logos and testimonials;
  - benchmarks against competitors;
  - certifications (SOC 2, ISO);
  - pricing beyond the plan limits in `backend/app/billing.py`;
  - uptime or scale claims;
  - claims of verification against real Stripe keys, a production Docker deployment, or live LLM calls.

## Product Principles

1. **Evidence over assertion.** Show the proof (request, response, canary, step) next to every claim, and label what is inferred.
2. **Priority is explained.** Rankings carry their reasons, and threat context (KEV, EPSS) is visible where decisions are made.
3. **Safe by default, powerful by consent.** Intrusive capability exists behind explicit opt-in, role checks and audit trails.
4. **One path from exposure to fix.** Every finding should lead naturally to its root cause, its fix and its verification.
5. **Serve both readers.** Security depth for AppSec, actionable clarity for developers, without a separate product for each.
