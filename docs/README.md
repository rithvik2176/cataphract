# Cataphract documentation

Cataphract is a security testing platform for **web applications, APIs, AWS accounts, AI (LLM) applications and the
domains they run on**. It finds vulnerabilities across 17 classes, from injection and access control to cloud IAM and
email spoofing, proves the ones it can with evidence, chains them into attack paths, traces them to your source
code, prepares verified fixes, and re-tests the live system to confirm a fix worked.

These guides are for developers and security engineers using Cataphract, through the web console or the HTTP API.
Operators running their own instance should also read [OPERATIONS.md](OPERATIONS.md).

## Start here

| Guide | What it covers |
|---|---|
| [Getting started](getting-started.md) | Create an account, run a first scan, read the results, fix and retest |
| [Core concepts](concepts.md) | Organizations and roles, assets, scans, findings, vulnerability classes, evidence and confidence, credits and plans |

## Testing

| Guide | What it covers |
|---|---|
| [Web and API security](web-and-api-security.md) | Scan profiles, every web test by module, injection of every kind (SQL, NoSQL, command, template, XXE), authenticated scans, API and GraphQL testing, JWT and domain checks, browser testing, file uploads, retests |
| [Code security](code-security.md) | SAST, taint traces, secret detection (working tree and git history), baselines, SARIF and custom rules for connected repositories |
| [AI application security](ai-security.md) | Testing an LLM-backed endpoint for prompt injection (direct and indirect), leakage, unsafe output and excessive agency |
| [Cloud security (AWS)](cloud-security.md) | Read-only account connection, configuration and IAM checks, cloud attack paths, schedules |
| [Autonomous testing](autonomous-testing.md) | Multi-agent assessments, approvals and budgets, business-logic workflows, attack-path validation |
| [Attack surface and monitoring](attack-surface-and-monitoring.md) | Domain verification and discovery, scheduled re-scans, the finding lifecycle, alert channels |

## Acting on results

| Guide | What it covers |
|---|---|
| [Remediation](remediation.md) | Connecting repositories, root-cause tracing, verified patches, approval and delivery modes |
| [Prioritization, posture and compliance](intelligence-posture-compliance.md) | Threat-intelligence ranking, dependency scanning, the posture score, the attack graph, compliance evidence |
| [Reports, agencies and white-label](reports-and-agency.md) | Report formats, executive summaries, branding, managing client organizations |
| [Integrations](integrations.md) | API keys and CI/CD gates (GitHub Actions, GitLab CI), SARIF, ticketing, alert webhooks, single sign-on |

## Reference

| Reference | |
|---|---|
| [API reference](reference/api.md) | Every endpoint, with access rules, plan gates and request fields. Generated from the code |
| [Plans, capabilities and credits](reference/plans.md) | What each tier includes, limits, bundles, credit costs, the trial. Generated from the catalog |
| [Operations](OPERATIONS.md) | Self-hosting: deployment, backups and restore drill, scaling, monitoring |

## Ground rules

- **Only test what you own or are authorized to test.** Every scan, monitor, agent run and cloud connection requires
  an explicit authorization attestation, which is recorded in the audit log with your user and IP address.
- **Non-destructive by default.** Tests that can write to the target (form submission, API write methods, file
  uploads, business-logic replays) are opt-in, and the riskiest steps wait for an admin's approval.
- **Evidence over alerts.** Findings say what was proven and how. Indicators that need a human to confirm are labelled
  *potential*, and controls that can't be checked from outside are listed as *not assessable* rather than passed.
- **Nothing is changed for you.** Cloud fixes are proposals. Code fixes become a branch, pull request or patch only
  after a person approves them.
