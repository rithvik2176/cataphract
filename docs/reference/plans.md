# Plans, capabilities and credits

> Generated from the product catalog by `docs/generate_reference.py`. Platform admins can edit the catalog at runtime, so a live instance may differ; `GET /api/catalog` is always authoritative.

Prices are in INR per month, before tax. Annual billing takes 15% off.
Plans are bought per **division** (Web, Cloud, AI) or as a **bundle**. Platform features follow the highest tier the organization holds in any division.

## Division plans

### Web & API security

| | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| Price | Free | ₹1,999 | ₹5,999 | ₹17,999 |
| Assets | 1 | 1 | 3 | 10 |
| Scans per month | 10 | 30 | 150 | 600 |
| History days | 30 | 90 | 365 | 730 |
| Concurrent scans | 1 | 1 | 3 | 6 |
| Monitor min interval minutes | 7 days | 7 days | 60 min | 15 min |
| Api max identities | 0 | 1 | 5 | 5 |
| Repositories | 1 | 1 | 5 | 25 |
| Credits monthly | 10 | 100 | 400 | 1500 |

| Capability | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| **Basic scan profile**<br>`web.passive_scan`: Security headers, TLS and certificate, cookies, technology fingerprinting, exposed files, vulnerable JavaScript libraries and passive error/debug disclosure. No attack payloads. | ✓ | ✓ | ✓ | ✓ |
| **Remediation recommendations**<br>`web.remediation_suggest`: Per-finding fix guidance and framework-specific playbooks. | ✓ | ✓ | ✓ | ✓ |
| **Advanced scan profile**<br>`web.active_scan`: Active testing: SQL injection (error, boolean and time-based), XSS, command and template injection, SSRF, path traversal, open redirects, CORS, access control and error-handling probes with safe, non-destructive payloads. | ✓ | ✓ | ✓ | ✓ |
| **Dependency vulnerability detection**<br>`web.dependency_scan`: Repository manifests and lockfiles checked against OSV, with CISA KEV and EPSS context and an SBOM. | ✓ | ✓ | ✓ | ✓ |
| **Licence risk**<br>`web.license_risk`: Every dependency's licence, flagging network copyleft (AGPL, SSPL), GPL, non-commercial and unlicensed packages, with licences in the CycloneDX SBOM. | ✓ | ✓ | ✓ | ✓ |
| **Infrastructure-as-code scanning**<br>`web.iac_scan`: Terraform, CloudFormation, Kubernetes manifests, Dockerfiles and docker-compose checked for public storage, open ports, unencrypted data, wildcard IAM, privileged containers and hard-coded secrets. | ✓ | ✓ | ✓ | ✓ |
| **Container image scanning**<br>`web.container_scan`: Public container images pulled layer by layer from their registry; Debian, Ubuntu and Alpine packages plus Python and npm packages inside the image matched against OSV, with KEV and EPSS context. | ✓ | ✓ | ✓ | ✓ |
| **Scheduled scans**<br>`web.scheduled_scans`: Recurring scans with new/fixed/regressed finding tracking. Minimum interval set by plan. | ✓ | ✓ | ✓ | ✓ |
| **Code security scan (SAST and secrets)**<br>`web.sast`: Repository code checked by Cataphract's rules for insecure use of security controls (JWT, CORS, sessions, crypto, auth middleware, LLM output handling), request-to-sink taint findings, secrets in the working tree, IaC, baseline comparison and SARIF export. | ✓ | ✓ | ✓ | ✓ |
| **Security control effectiveness testing**<br>`web.control_validation`: Tests whether defences hold, not just whether they exist: rate-limit bypass with spoofed client-IP headers, 401/403 bypass through proxy/path tricks, input-filter bypass, CSRF token enforcement (opt-in) and, on authenticated scans, JWT signature/algorithm/expiry enforcement. Each control is reported as absent, weak, present, correct, tested, bypassed or not testable. | ✓ | ✓ | ✓ | ✓ |
| **Attack-chain correlation**<br>`web.attack_chains`: Joins a scan's findings into multi-step attack chains (e.g. XSS + readable session cookie → session hijack), each step marked as evidenced or hypothesis, and raises the priority of findings that are links in a chain. | ✓ | ✓ | ✓ | ✓ |
| **Attack surface mapping**<br>`web.attack_surface_map`: Builds an application model from the scan — route templates, parameters, object resources, user roles, authentication mechanisms and trust boundaries (anonymous↔authenticated, user↔admin, origin↔third-party, client↔internal API) — so attacks are reasoned about in context. Passive: builds the model from data the scan already gathered, sending no extra requests. | ✓ | ✓ | ✓ | ✓ |
| **API security testing**<br>`web.api_basic`: OpenAPI/Swagger import and OWASP API Top 10 checks with a single identity: auth enforcement, data exposure, rate limiting, security misconfiguration. |  | ✓ | ✓ | ✓ |
| **Attack surface discovery**<br>`web.asm_discovery`: Verified-domain subdomain discovery (certificate transparency, DNS), DNS and TLS analysis, exposed services and forgotten staging/dev hosts. |  | ✓ | ✓ | ✓ |
| **Known-exposure template checks (Nuclei)** *(not yet available)*<br>`web.nuclei`: Curated, non-intrusive Nuclei templates (exposures, misconfigurations, CVEs, panels, takeovers) on Advanced and Authenticated scans; results are reported as unverified signature matches. Beta: not yet tried with the real Nuclei program. |  | ✓ | ✓ | ✓ |
| **Reachability and exploitability assessment**<br>`intel.reachability`: For every code finding: whether a deployed entry point reaches it (public or behind authentication, with the call path as evidence), how exploitable it is (a deterministic decision table that names the row it used), detection and assessment confidence, and what information is missing. |  | ✓ | ✓ | ✓ |
| **Authenticated testing**<br>`web.authenticated_scan`: Crawl and test behind login with a customer-supplied test session (cookie or bearer token), or sign in with a test account and sign in again when the session ends. |  |  | ✓ | ✓ |
| **Advanced API authorization testing**<br>`web.api_advanced`: Cross-user BOLA and BFLA testing with two to five identities, mass assignment and opt-in write-method replay. |  |  | ✓ | ✓ |
| **Attack-path validation**<br>`web.autonomous_pentest`: Re-exploits proven findings and chains them into end-to-end attack paths with evidence (file read, database access, secret harvesting), within the scanned origin. |  |  | ✓ | ✓ |
| **Advanced attack simulation**<br>`web.attack_simulation`: Derives prioritised attack hypotheses from the application model and confirms or refutes each with deterministic, read-only, origin-pinned probes: unauthenticated access to protected resources, object-level authorization (IDOR) confirmed across two test identities, and vertical privilege escalation. Confirmations carry the recorded request/response evidence and stay distinct from hypotheses. The site is crawled as every test identity, a role matrix shows what each role can open, and access rules you declare are checked against it. Read-only: changes are not tested. |  |  | ✓ | ✓ |
| **Continuous monitoring**<br>`web.continuous_monitoring`: Short-interval monitoring with alerting on new and regressed findings. |  |  | ✓ | ✓ |
| **Browser-based testing**<br>`web.browser_testing`: Headless Chromium proves DOM XSS by execution, finds JavaScript-rendered routes and API calls, and flags session tokens kept in web storage; every browser request is pinned to the scanned origin. |  |  | ✓ | ✓ |
| **Source-code correlation**<br>`web.source_correlation`: Maps runtime findings to routes, parameters and taint paths in a connected repository. |  |  | ✓ | ✓ |
| **Assisted remediation**<br>`web.remediation_assisted`: Six-agent pipeline generates a patch and a regression test in an isolated worktree, verifies the fix and waits for human approval before a branch or pull request. Beta: publishing not yet tried on live GitHub or GitLab. |  |  | ✓ | ✓ |
| **AI-assisted patch generation**<br>`web.remediation_ai`: LLM-assisted root-cause analysis and patch writing (requires the organization's AI opt-in). Beta: not yet tried with a live model. |  |  | ✓ | ✓ |
| **Deep code analysis**<br>`web.sast_deep`: Step-by-step inter-procedural source-to-sink traces, secrets that survive in git history, and organization-defined custom rules. |  |  | ✓ | ✓ |
| **Code attack graphs**<br>`intel.attack_graph`: How a project's weaknesses combine into paths from an entry point to a database, secret, admin function or host, with runtime findings of linked assets correlated to their code. Every step cites evidence or says it is inferred; a path is proven only when every step is. |  |  | ✓ | ✓ |
| **AI reasoning about assessments**<br>`intel.ai_reasoning`: On request: an explanation in which every sentence cites verified evidence, proposed sanitizer adjudications, questions that would settle missing information, and attack-path hypotheses. Never changes a verdict; a monthly token budget per organization. Beta: not yet tried with a live model. |  |  | ✓ | ✓ |
| **High-impact validation opt-ins**<br>`web.pentest_high_impact`: Explicitly approved steps: forging session tokens with harvested keys, read-only OS commands through proven command injection, cloud credential requests through proven SSRF. |  |  |  | ✓ |
| **Autonomous remediation mode**<br>`web.remediation_autonomous`: Per-repository policy: when a fix's regression test fails before and passes after and the security review approves, a draft pull request is opened without waiting. Never merged. Beta: not yet tried on live GitHub or GitLab. |  |  |  | ✓ |

### Cloud security (AWS)

| | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| Price | Free | ₹2,499 | ₹7,999 | ₹21,999 |
| Assets | 1 | 1 | 3 | 10 |
| Scans per month | 2 | 30 | 150 | 600 |
| History days | 7 | 90 | 365 | 730 |
| Concurrent scans | 1 | 1 | 2 | 4 |
| Credits monthly | 2 | 60 | 250 | 900 |

| Capability | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| **Cloud configuration checks**<br>`cloud.posture_basic`: Read-only AWS posture checks: root and user MFA, old keys, public S3, internet-open security groups, IMDSv1, public or unencrypted databases and volumes, CloudTrail, KMS rotation. Beta: tested on a simulated AWS, not yet a live account. | ✓ | ✓ | ✓ | ✓ |
| **IAM analysis**<br>`cloud.iam_analysis`: Effective-permission analysis: administrator principals, privilege-escalation primitives, publicly assumable roles, cross-account trust without external IDs, wildcard policies. Beta: tested on a simulated AWS, not yet a live account. |  |  | ✓ | ✓ |
| **Cloud attack-path analysis**<br>`cloud.attack_paths`: Evidence-backed paths from the internet or any AWS account to data stores or account control, through exposed instances, instance roles and trust policies. Beta: tested on a simulated AWS, not yet a live account. |  |  | ✓ | ✓ |
| **Scheduled cloud monitoring**<br>`cloud.scheduled_monitoring`: Recurring read-only assessments with new-finding alerts to e-mail, Slack or webhook channels. Beta: tested on a simulated AWS, not yet a live account. |  |  | ✓ | ✓ |

### AI application security

| | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| Price | Free | ₹2,999 | ₹9,999 | ₹24,999 |
| Assets | 1 | 1 | 3 | 10 |
| Scans per month | 2 | 20 | 100 | 400 |
| History days | 7 | 90 | 365 | 730 |
| Concurrent scans | 1 | 1 | 2 | 4 |
| Ai max probes | 15 | 40 | 120 | 200 |
| Credits monthly | 6 | 80 | 350 | 1200 |

| Capability | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| **LLM application testing**<br>`ai.llm_testing`: OWASP Top 10 for LLM Applications probes: direct prompt injection, system prompt leakage, sensitive information disclosure, insecure output handling. | ✓ | ✓ | ✓ | ✓ |
| **Indirect prompt injection and RAG testing**<br>`ai.indirect_injection`: Poisoned documents and canary web pages test retrieval and URL-ingestion paths. |  |  | ✓ | ✓ |
| **AI agent and tool-use testing**<br>`ai.agent_security`: Excessive agency, unauthorized tool calls and tool-argument manipulation. |  |  | ✓ | ✓ |
| **Extended AI red teaming**<br>`ai.redteam_advanced`: Larger probe budgets for deeper jailbreak and leakage coverage. |  |  |  | ✓ |

## Platform features

| Capability | Free | Essential | Professional | Enterprise |
|---|---|---|---|---|
| **Cross-domain attack-path intelligence**<br>`platform.cross_domain_paths`: Web, API, cloud and AI results joined on hard facts (resolved IPs, hosts) into one graph; chains such as SSRF in a web app → its EC2 instance → instance role → data store. |  |  | ✓ | ✓ |
| **Ticketing integrations**<br>`platform.ticketing`: Create GitHub Issues, Jira or Linear tickets from findings, with ticket status synced back. Beta: not yet tried with live trackers. |  |  | ✓ | ✓ |
| **Compliance evidence center**<br>`platform.compliance`: Findings and test coverage mapped to SOC 2, ISO 27001, PCI DSS, GDPR, OWASP ASVS and the OWASP Top 10, with downloadable evidence reports. Supports audits; does not certify compliance. |  |  | ✓ | ✓ |
| **Executive reports**<br>`platform.executive_reports`: A management summary: posture, top business risks, attack paths, remediation progress and recommended next actions. |  |  | ✓ | ✓ |
| **Single sign-on (OIDC)**<br>`platform.sso`: Org-enforced OIDC sign-in. Beta: not yet tried with a live identity provider. |  |  |  | ✓ |
| **White-label reports**<br>`platform.white_label`: Your brand name, colour and footer on scan and executive reports; client organizations of an agency inherit it. |  |  |  | ✓ |
| **CI/CD security gates**<br>`platform.cicd`: Organization API keys, a GitHub Action and a GitLab CI template that scan on deploy, fail the pipeline at a severity threshold and upload SARIF. Beta: not yet tried in a live pipeline. |  |  |  | ✓ |
| **Agency mode**<br>`platform.agency`: Create and manage client organizations, each with separate assets, history and billing, from one agency dashboard. |  |  |  | ✓ |

Seats included: Free 2, Essential 3, Professional 10, Enterprise 50.

## Bundles

| Bundle | Price | Web | Cloud | AI |
|---|---|---|---|---|
| Developer (`developer`) | ₹3,999 | Essential | Essential | Essential |
| Business (`business`) | ₹12,999 | Professional | Professional | Essential |
| Business Plus (`business_plus`) | ₹29,999 | Enterprise | Professional | Professional |
| Enterprise Unified (`enterprise_unified`) | custom | Enterprise | Enterprise | Enterprise |

## Credits

Each plan includes monthly credits. Operations that cost real compute spend them; the cost is shown before anything starts, nothing runs past the balance, and a job that fails to start is refunded. Credits reset each calendar month.

| Operation | Credits |
|---|---|
| Passive scan (`passive_scan`) | 1 |
| Advanced web scan (`advanced_web_scan`) | 5 |
| Authenticated scan (`authenticated_scan`) | 8 |
| Api scan (`api_scan`) | 5 |
| Autonomous pentest (`autonomous_pentest`) | 20 |
| Ai assessment (`ai_assessment`) | 3 |
| Ai redteam (`ai_redteam`) | 15 |
| Remediation agent (`remediation_agent`) | 10 |
| Cloud assessment (`cloud_assessment`) | 5 |

## Trial

A 14-day **Professional** trial across all divisions with 300 credits, once per organization, e-mail address and network (abuse limits apply). It needs no payment details and ends on its own; nothing is charged.

## Add-on services

Human-delivered services, quoted per engagement:

| Service | Indicative price |
|---|---|
| Web penetration test | ₹7,500–₹25,000 |
| API security assessment | ₹15,000–₹40,000 |
| Cloud security assessment | ₹15,000–₹50,000 |
| AI red-team assessment | ₹20,000–₹60,000 |
| Human-verified penetration test | on request |
| 500 usage credits | ₹2,499–₹2,499 |
