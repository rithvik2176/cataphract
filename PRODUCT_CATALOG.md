# Cataphract product catalog

The live source of truth is `backend/app/catalog.py`. The defaults are in `DEFAULT_CATALOG`, and the latest admin-saved version is stored in the `catalog` table. This file explains the defaults.

**All prices are initial pricing hypotheses in INR. They are not validated market prices.** Admins can change prices, tier contents, limits, credit weights, bundles, the trial and add-ons at runtime (`PUT /api/admin/catalog`) without a code change. Every save is validated:

- a higher tier must never lose a capability that a lower tier has;
- only known capabilities and limits are accepted;
- prices must not be negative.

## Positioning: depth, not volume

| Tier | Promise | What changes |
|---|---|---|
| Free | Discover common security issues. | Passive analysis only. No attack payloads. |
| Essential | Assess your application's foundational security. | Active testing, API checks, dependency checks, scheduled scans. |
| Professional | Autonomously investigate, validate and help fix complex vulnerabilities. | Authenticated testing, cross-user API authorization testing, attack-path validation, source correlation, verified remediation, continuous monitoring, indirect-injection and agent testing. |
| Enterprise | Continuously assess and manage security across your entire technology stack. | High-impact validation steps, extended AI red teaming, SSO, the highest budgets. |

## Capabilities and implementation status

Capabilities are defined in code. A capability with `implemented: false` is never granted, the API returns 501 for it, and the pricing page must label it as not yet available.

| Capability | Division | Implemented | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|---|---|
| `web.passive_scan`: Basic profile | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.remediation_suggest`: fix guidance and playbooks | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.active_scan`: Advanced profile | Web | ✅ | | ✅ | ✅ | ✅ |
| `web.api_basic`: OpenAPI import and the API Top 10 with one identity | Web | ✅ | | ✅ | ✅ | ✅ |
| `web.dependency_scan`: OSV, KEV, EPSS, SBOM | Web | ✅ | | ✅ | ✅ | ✅ |
| `web.nuclei`: curated Nuclei templates (only where installed) | Web | instance-dependent | | ✅ | ✅ | ✅ |
| `web.scheduled_scans` | Web | ✅ | | ✅ (weekly at most) | ✅ | ✅ |
| `web.browser_testing`: headless Chromium (XSS by execution, rendered routes, storage tokens) | Web | ✅ (with Playwright installed) | | | ✅ | ✅ |
| `web.asm_discovery` | Web | ✅ | | ✅ | ✅ | ✅ |
| `web.authenticated_scan` | Web | ✅ | | | ✅ | ✅ |
| `web.api_advanced`: cross-user BOLA, BFLA, mass assignment | Web | ✅ | | | ✅ | ✅ |
| `web.autonomous_pentest`: attack-path validation | Web | ✅ | | | ✅ | ✅ |
| `web.continuous_monitoring` (hourly or faster) | Web | ✅ | | | ✅ (60 min) | ✅ (15 min) |
| `web.source_correlation` | Web | ✅ | | | ✅ | ✅ |
| `web.remediation_assisted`: patch, regression test, approval, PR | Web | ✅ | | | ✅ | ✅ |
| `web.remediation_ai`: LLM-assisted patching | Web | ✅ | | | ✅ | ✅ |
| `web.pentest_high_impact`: token forgery, read-only OS commands, cloud credential requests | Web | ✅ | | | | ✅ |
| `web.remediation_autonomous`: draft PR automatically when the fix is proven | Web | ✅ | | | | ✅ |
| `ai.llm_testing`: LLM Top 10 probes | AI | ✅ | ✅ (15 probes) | ✅ (40) | ✅ (120) | ✅ (200) |
| `ai.indirect_injection`: RAG and URL ingestion | AI | ✅ | | | ✅ | ✅ |
| `ai.agent_security`: excessive agency, tool use | AI | ✅ | | | ✅ | ✅ |
| `ai.redteam_advanced` | AI | ✅ | | | | ✅ |
| `cloud.posture_basic`: read-only AWS configuration checks | Cloud | ✅ | ✅ | ✅ | ✅ | ✅ |
| `cloud.iam_analysis`: admin principals, privilege escalation, trust, wildcards | Cloud | ✅ | | | ✅ | ✅ |
| `cloud.attack_paths`: evidence-backed AWS attack paths | Cloud | ✅ | | | ✅ | ✅ |
| `cloud.scheduled_monitoring` | Cloud | ✅ | | | ✅ | ✅ |
| `platform.sso` | Platform | ✅ | | | | ✅ |
| `platform.cross_domain_paths`: unified Web/API/Cloud/AI attack graph | Platform | ✅ | | | ✅ | ✅ |
| `platform.executive_reports`: management summary (posture, top risks, attack paths, next actions) | Platform | ✅ | | | ✅ | ✅ |
| `platform.white_label`: your brand on scan and executive reports | Platform | ✅ | | | | ✅ |
| `platform.agency`: client organizations managed from one agency dashboard | Platform | ✅ | | | | ✅ |
| `platform.cicd`: API keys, CI gate, SARIF, GitHub Action, GitLab template | Platform | ✅ | | | | ✅ |

Platform capabilities follow the highest tier the organization holds in any division.

## Prices and limits per division (INR per month)

| Division | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| Web | ₹0: 1 asset, 3 scans, 7-day history | ₹1,999: 1 asset, 30 scans | ₹5,999: 3 assets, 150 scans | ₹17,999: 10 assets, 600 scans |
| Cloud (AWS) | ₹0: 1 account | ₹2,499: 1 account | ₹7,999: 3 accounts | ₹21,999: 10 accounts |
| AI | ₹0: 1 app, 2 scans | ₹2,999: 1 app, 20 scans | ₹9,999: 3 apps, 100 scans | ₹24,999: 10 apps, 400 scans |

Other limits per tier:

- concurrent scans;
- minimum scheduled interval;
- API identities per scan;
- AI probes per assessment;
- connected repositories (web: 0, 1, 5 and 25);
- monthly credits.

Seats: Free 1, Essential 3, Professional 10, Enterprise 50, taken from the highest tier the org holds.

The annual discount is 15%.

## Bundles

| Key | Name | ₹ per month | Web | Cloud | AI |
|---|---|---|---|---|---|
| `developer` | Developer | 3,999 | Essential | Essential (limited: 10 scans, 20 credits) | Essential (limited: 8 scans, 30 credits) |
| `business` | Business | 12,999 | Professional | Professional | Essential |
| `business_plus` | Business Plus | 29,999 | Enterprise | Professional | Professional |
| `enterprise_unified` | Enterprise Unified | Custom | Enterprise | Enterprise | Enterprise |

A single division can also be bought on its own with the plan key `division:tier`, for example `web:professional`. Enterprise Unified accepts per-org custom limits and extra platform capabilities, set by an operator (`PUT /api/admin/orgs/{id}/subscription`).

## Usage credits

Monthly allowance = the sum of `credits_monthly` across the org's division tiers. During a trial, a fixed `trial.credits` allowance covers the whole trial instead.

| Operation | Credits |
|---|---|
| Basic web scan | 1 |
| Advanced web scan | 5 |
| Authenticated web scan | 8 |
| API security scan | 5 |
| Attack-path validation run | 20 |
| AI application assessment (60 probes or fewer) | 3 |
| Extended AI red-team assessment (more than 60 probes) | 15 |
| Remediation agent run | 10 |
| Cloud posture assessment | 5 |

How credits behave:

- Credits are deducted atomically when an operation starts, and refunded if it cannot start.
- Scheduled runs also consume credits. When there aren't enough, the run is skipped and an alert is sent.
- Every movement is recorded in the ledger (`GET /api/org/credits`).
- Bonus credits come from packs or admin grants and apply to the current period.

## 14-day Professional trial

- Grants every division at Professional with a fixed 300-credit allowance. No card is required.
- Limited to one trial per organization and per normalized e-mail: case is ignored, `+tags` are stripped, and Gmail dots are ignored.
- At most 3 trials per network per month. Claims are stored as hashes only.
- When the trial expires, the org drops to Free automatically. All assets, scans and reports are kept.
- Shown in the billing summary: days left, credits left, and a notice in the last 3 days.

## Add-ons (indicative starting prices)

| Key | Add-on | ₹ | Billing |
|---|---|---|---|
| `web_pentest` | Web penetration test | 7,500–25,000 | one-time, human-delivered |
| `api_assessment` | API security assessment | 15,000–40,000 | one-time, human-delivered |
| `cloud_assessment` | Cloud security assessment | 15,000–50,000 | one-time, human-delivered |
| `ai_redteam` | AI red-team assessment | 20,000–60,000 | one-time, human-delivered |
| `human_pentest` | Human-verified penetration test | custom | custom |
| `credit_pack_500` | 500 usage credits | 2,499 | one-time |

Add-on checkout is planned for Milestone 6 (Razorpay).
