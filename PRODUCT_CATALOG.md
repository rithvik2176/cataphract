# Cataphract product catalog

The live source of truth is `backend/app/catalog.py`. The defaults are in `DEFAULT_CATALOG`, and the latest admin-saved version is stored in the `catalog` table. This file explains the defaults.

**All prices are initial pricing hypotheses in INR. They are not validated market prices.** Admins can change prices, tier contents, limits, credit weights, bundles, the trial and add-ons at runtime (`PUT /api/admin/catalog`) without a code change. Every save is validated:

- a higher tier must never lose a capability that a lower tier has;
- only known capabilities and limits are accepted;
- prices must not be negative.

## Positioning: depth, not volume

| Tier | Promise | What changes |
|---|---|---|
| Free | Find and prioritise real issues, the way competitors' free tiers do. | Basic scans plus Advanced as an opt-in (credits cover about one a month); control-effectiveness tests and attack-chain correlation on those scans; code security scan (SAST rules, taint findings, working-tree secrets, IaC, baselines, SARIF); dependency, licence and container scanning; weekly rescans. |
| Essential | Assess your application's foundational security. | Advanced by default, API checks with one identity, attack-surface discovery, Nuclei, more scans and credits. |
| Professional | Autonomously investigate, validate and help fix complex vulnerabilities. | Authenticated testing (including JWT verification testing), cross-user API authorization testing, browser testing, attack-path validation that proves chains, deep code analysis (taint traces, git-history secrets, custom rules), source correlation, verified remediation, continuous monitoring, indirect-injection and agent testing. |
| Enterprise | Continuously assess and manage security across your entire technology stack. | High-impact validation steps, autonomous remediation, extended AI red teaming, SSO, CI/CD keys, the highest budgets. |

## Capabilities and implementation status

Capabilities are defined in code. A capability with `implemented: false` is never granted, the API returns 501 for it, and the pricing page must label it as not yet available.

| Capability | Division | Implemented | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|---|---|
| `web.passive_scan`: Basic scan profile | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.active_scan`: Advanced scan profile | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.control_validation`: Security control effectiveness testing | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.attack_chains`: Attack-chain correlation | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.sast`: Code security scan (SAST and secrets) | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.sast_deep`: Deep code analysis | Web | ✅ |  |  | ✅ | ✅ |
| `web.authenticated_scan`: Authenticated testing | Web | ✅ |  |  | ✅ | ✅ |
| `web.api_basic`: API security testing | Web | ✅ |  | ✅ | ✅ | ✅ |
| `web.api_advanced`: Advanced API authorization testing | Web | ✅ |  |  | ✅ | ✅ |
| `web.autonomous_pentest`: Attack-path validation | Web | ✅ |  |  | ✅ | ✅ |
| `web.pentest_high_impact`: High-impact validation opt-ins | Web | ✅ |  |  |  | ✅ |
| `web.asm_discovery`: Attack surface discovery | Web | ✅ |  | ✅ | ✅ | ✅ |
| `web.license_risk`: Licence risk | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.iac_scan`: Infrastructure-as-code scanning | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.container_scan`: Container image scanning | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.dependency_scan`: Dependency vulnerability detection | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.nuclei`: Known-exposure template checks (Nuclei) | Web | instance-dependent |  | ✅ | ✅ | ✅ |
| `web.browser_testing`: Browser-based testing | Web | ✅ (with Playwright installed) |  |  | ✅ | ✅ |
| `web.scheduled_scans`: Scheduled scans | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.continuous_monitoring`: Continuous monitoring | Web | ✅ |  |  | ✅ | ✅ |
| `web.remediation_suggest`: Remediation recommendations | Web | ✅ | ✅ | ✅ | ✅ | ✅ |
| `web.source_correlation`: Source-code correlation | Web | ✅ |  |  | ✅ | ✅ |
| `web.remediation_assisted`: Assisted remediation | Web | ✅ |  |  | ✅ | ✅ |
| `web.remediation_autonomous`: Autonomous remediation mode | Web | ✅ |  |  |  | ✅ |
| `web.remediation_ai`: AI-assisted patch generation | Web | ✅ |  |  | ✅ | ✅ |
| `cloud.posture_basic`: Cloud configuration checks | Cloud | ✅ | ✅ | ✅ | ✅ | ✅ |
| `cloud.iam_analysis`: IAM analysis | Cloud | ✅ |  |  | ✅ | ✅ |
| `cloud.attack_paths`: Cloud attack-path analysis | Cloud | ✅ |  |  | ✅ | ✅ |
| `cloud.scheduled_monitoring`: Scheduled cloud monitoring | Cloud | ✅ |  |  | ✅ | ✅ |
| `ai.llm_testing`: LLM application testing | AI | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ai.indirect_injection`: Indirect prompt injection and RAG testing | AI | ✅ |  |  | ✅ | ✅ |
| `ai.agent_security`: AI agent and tool-use testing | AI | ✅ |  |  | ✅ | ✅ |
| `ai.redteam_advanced`: Extended AI red teaming | AI | ✅ |  |  |  | ✅ |
| `platform.sso`: Single sign-on (OIDC) | Platform | ✅ |  |  |  | ✅ |
| `platform.cross_domain_paths`: Cross-domain attack-path intelligence | Platform | ✅ |  |  | ✅ | ✅ |
| `platform.ticketing`: Ticketing integrations | Platform | ✅ |  |  | ✅ | ✅ |
| `platform.compliance`: Compliance evidence center | Platform | ✅ |  |  | ✅ | ✅ |
| `platform.white_label`: White-label reports | Platform | ✅ |  |  |  | ✅ |
| `platform.agency`: Agency mode | Platform | ✅ |  |  |  | ✅ |
| `platform.executive_reports`: Executive reports | Platform | ✅ |  |  | ✅ | ✅ |
| `platform.cicd`: CI/CD security gates | Platform | ✅ |  |  |  | ✅ |

Platform capabilities follow the highest tier the organization holds in any division.

## Free-tier parity with competitors (researched December 2026)

Competitors' current free offers, checked against their own pages where possible, and where Cataphract stands.
Claims that could not be confirmed are marked.

| Competitor free offer | What it gives free | Cataphract Free |
|---|---|---|
| Snyk Free | Monthly test caps: 200 Open Source, 100 Code, 300 IaC, 100 Container tests | Dependency (SCA), SAST, IaC and container scans, bounded by the plan's repositories and scan quota rather than per-test caps |
| Semgrep (Code + Supply Chain) | Free for organisations with up to 10 monthly contributors; Secrets not confirmed free | SAST with Cataphract's own rules (no third-party rule packs), Semgrep taint rules where installed, working-tree secrets |
| Aikido "Developer" | Free for 2 users: SCA with reachability, licences, SAST and secrets, CI gating (repo limits vary by source) | SCA with reachability heuristic, KEV/EPSS, licences, SAST, secrets, SARIF. CI gating keys stay Enterprise |
| SonarQube Community Build | Pattern-based security rules; taint analysis generally not included (one conflicting vendor page) | Pattern rules plus Python inter-procedural taint findings |
| Burp Suite Community | Manual proxy tools; no automated scanner | Automated active DAST on the Advanced profile |
| OWASP ZAP, Trivy, Nuclei, Dependency-Track, CodeQL (public repos) | Open-source / free tooling | Equivalent capabilities built in (DAST, image scanning, templates where the operator installs Nuclei, SBOM); CodeQL is not bundled |
| StackHawk | A free developer plan existed (2020); current availability could not be confirmed | n/a |

Depth that stays paid: authenticated scanning and JWT verification testing, multi-identity API authorization,
browser testing, attack-path validation that proves chains, step-by-step taint traces, git-history secrets, custom
rules, source correlation, assisted and autonomous remediation, continuous monitoring and high-impact opt-ins.

Sources: [Snyk pricing](https://snyk.io/pricing/), [Snyk: what counts as a test](https://docs.snyk.io/working-with-snyk/what-counts-as-a-test),
[Semgrep usage and billing](https://semgrep.dev/docs/usage-and-billing), [Aikido pricing](https://www.aikido.dev/pricing?currency=eur),
[Aikido llms.txt](https://aikido.dev/llms.txt), [SonarQube Community Build](https://www.sonarsource.com/products/sonarqube/why-upgrade/community-build/),
[SonarSource community answer on taint rules](https://community.sonarsource.com/t/q-security-related-rules-community-vs-free-cloud-vs-team-plan/182279),
[Burp Suite Community download](https://portswigger.net/burp/communitydownload), [StackHawk pricing](https://stackhawk.com/pricing).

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
