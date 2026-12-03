# Core concepts

## Organizations and roles

Everything in Cataphract belongs to an **organization**: assets, scans, findings, repositories, integrations, billing
and the audit log. A user can belong to several organizations and switch between them; data never crosses between
organizations, and another organization's objects answer 404.

Each membership has a **role**:

| Role | Can |
|---|---|
| `viewer` | Read everything in the organization: scans, findings, reports, posture, graph |
| `member` | Also start scans, monitor runs, agent runs, retests and remediation jobs, and create tickets |
| `admin` | Also manage members, repositories, integrations, alert channels, cloud accounts, domains and settings; approve agent checkpoints and remediation patches; run attack-path validation |
| `owner` | Also manage the subscription and trial; keeps password access when single sign-on is enforced |

Repository policies can raise the role needed to start or approve fixes on a specific repository.

Security-relevant actions (sign-ins, scans with their authorization attestation, approvals, policy and branding
changes, key creation) are recorded in the **audit log** (Settings → Audit log, `admin` and above).

## Assets

An **asset** is something Cataphract assesses: a web application, an API, an AI endpoint, a domain or an AWS account.
Assets are created automatically the first time you scan a target, or added explicitly. Each has a **business
importance** (low, medium, high, critical) that weights it in the [posture score](intelligence-posture-compliance.md).

Plans limit how many assets an organization can have. Scanning a new target registers it as an asset; a guard stops
rapid churn (deleting and re-adding assets to get around the limit).

## Scans

A **scan** is one assessment of one target. Kinds:

- **Web application**: crawls the site and runs ten test modules (`A01`–`A10`) covering injection, access control,
  authentication, cryptography, configuration, components, design and error handling, plus email and domain checks.
- **API**: works from an OpenAPI/Swagger spec and tests authorization across users, authentication, injection, SSRF,
  resource limits and inventory (modules `API1`–`API10`).
- **AI application**: probes an LLM-backed endpoint for prompt injection, leakage, unsafe output and agency (`LLM01`–`LLM10`).
- **Cloud assessment**: reads an AWS account's configuration (separate flow; see [Cloud security](cloud-security.md)).

Scans move through `queued` → `running` → `completed`, `failed` or `cancelled`. Each module reports its own status, so
a scan can complete with some modules skipped or incomplete. That's shown in **Coverage**, and Cataphract never treats
an incomplete module as "no issues".

## Findings

A **finding** is one issue at one location. Key fields:

| Field | Meaning |
|---|---|
| `check_id` | The check that produced it, such as `A05-SQLI-ERROR` or `API1-BOLA` |
| `severity` | critical, high, medium, low, info |
| `cvss_score`, `cvss_vector` | CVSS 3.1 |
| `status` | `confirmed` (proven automatically), `potential` (indicator; verify manually), `not_assessable` (can't be checked externally), `informational` |
| `confidence` | `certain`, `firm` or `tentative`: how sure the detection is |
| `vuln_class` | The [vulnerability class](#vulnerability-classes), such as `injection`, `access` or `ssrf` |
| `cwe`, `owasp` | The CWE weakness, and the OWASP list entry it maps to |
| `url`, `parameter`, `affected` | Where |
| `evidence` | The request and the response excerpt that prove it. Secrets in evidence are masked |
| `impact`, `remediation`, `references` | What it means and how to fix it |
| `fingerprint` | A stable ID for "the same issue on the same target", used to track it across scans, monitors, retests and tickets |
| `intel` | Threat-intelligence context and the priority tier |

## Vulnerability classes

Findings are organized by **what the weakness is**, not by which published list mentions it. Every check carries a
CWE (the industry's weakness dictionary), and each CWE belongs to exactly one class. Cloud and external-tool findings
are classed by their check. The OWASP Top 10, OWASP API Top 10 and OWASP LLM Top 10 stay available as **mappings** on
every finding, next to the compliance frameworks; they don't limit what is tested.

| Class | Covers |
|---|---|
| **Injection** | Untrusted input interpreted as code or query: SQL, NoSQL, OS command, template, XML entity (XXE), LDAP, header/CRLF and expression injection. |
| **Cross-site scripting and client-side** | Script execution in users' browsers and client-side weaknesses: reflected, stored and DOM XSS, output encoding, clickjacking, tokens in web storage, untrusted third-party scripts. |
| **Access control and authorization** | Users reaching data or functions they shouldn't: IDOR/BOLA, missing function-level checks, path traversal, forced browsing, open redirects, CSRF, mass assignment and privilege issues. |
| **Server-side request forgery** | The server fetching attacker-chosen URLs, including cloud metadata and internal services. |
| **Authentication and sessions** | Logging in and staying logged in: missing authentication, brute-force protection, credential transport, session cookies and lifetime, token signing (JWT), weak secrets. |
| **Cryptography and transport** | TLS, certificates, ciphers, HSTS, cleartext transport and data protection at rest. |
| **Secrets and sensitive data** | Credentials, keys and personal data exposed in pages, scripts, files, responses or model output. |
| **Misconfiguration and exposure** | Insecure defaults and things that shouldn't be reachable: security headers, CORS, debug consoles, directory listings, exposed files and admin panels, verbose errors, public cloud resources. |
| **Vulnerable and outdated components** | Known-vulnerable libraries and servers, end-of-life software, exposed dependency manifests, unpinned or unverified third-party code. |
| **Deserialization and data integrity** | Untrusted serialized objects and unverified data or software updates. |
| **Business logic and abuse** | Rules the application should enforce but doesn't: step skipping, value tampering, rate limits, anti-automation, resource consumption, unrestricted file upload. |
| **Error handling and resilience** | Unhandled exceptions, malformed-input handling and fail-open behaviour. |
| **Logging and detection** | Logs, monitoring and disclosure contacts that let you notice and respond to attacks. |
| **AI and LLM application security** | Prompt injection (direct and indirect), system-prompt leakage, insecure output handling, excessive agency and unbounded consumption in LLM-backed features. |
| **Cloud identity and access** | IAM in cloud accounts: root account hygiene, MFA, key age, administrator principals, wildcard policies, privilege-escalation paths and risky trust relationships. |
| **Network and infrastructure exposure** | Internet-reachable admin, database and remote-access ports; instance metadata exposure; exposed services and subdomain takeover candidates found by attack-surface discovery. |
| **Email and domain security** | Whether your domain can be spoofed or hijacked: SPF, DMARC, DNSSEC and certificate-authority restrictions. |

The scan overview groups findings by class (with an OWASP toggle), and the findings list filters by either.
`GET /api/checks` returns the classes with their CWEs.

## Evidence, confidence and honesty

Cataphract separates what it **proved** from what it **suspects**:

- *Confirmed* findings were demonstrated: an injected marker came back executed, a cross-user request returned another
  user's data, a canary leaked.
- *Potential* findings are indicators. They are shown, but they never count as proof.
- *Not assessable* items (for example threat modelling under A06) are listed so you know they weren't tested. They are
  never shown as passed.
- Attack paths are *proven* (every step demonstrated) or *inferred* (a step wasn't attempted, with the reason).
- A finding is **fixed** only when a completed retest or monitoring run, with the relevant module finishing, no longer
  finds it.
- Indicator-based confirmed findings are **replayed** once at the end of the scan; if the indicator doesn't return,
  the finding is downgraded to potential. Each finding has a **confidence score** (0-100) and a verification label
  (reproduced, repeated in test, single observation, indicator).
- **Controls** get a state (bypassed, absent, weak, present, correct, held under test, not testable). A control is
  never shown as held unless the test that would have caught its failure ran.
- **Attack chains** separate evidenced steps from hypotheses; a hypothesis chain is never rated critical.
- **Code findings** from static analysis are always potential.

## Plans, capabilities and credits

What an organization can do is set by its **plan**, bought per division (Web, Cloud, AI) or as a bundle. Higher tiers
unlock different *methods* (authenticated testing, cross-user API authorization, attack-path validation, verified
remediation), not just more volume. Each feature is a named **capability** such as `web.authenticated_scan`; the API
returns **402** with the required tier when a plan lacks one.

Expensive operations spend **credits** from a monthly allowance: a Basic scan costs 1, an Advanced scan 5, an
autonomous pentest 20, and so on. The cost is shown before anything starts, nothing runs past the balance, and failed
starts are refunded. Full tables: [Plans, capabilities and credits](reference/plans.md).

Each plan also has a **history window** (30 days on Free, up to 2 years on Enterprise). Scans and cloud assessments
older than the window are hidden from lists, and opening one returns 402. They aren't deleted: upgrading makes them
visible again. The posture score and attack graph always use each asset's latest assessment.

## Divisions and the unified graph

Web, Cloud and AI are separate **divisions** with their own plans, but their results meet in one **attack graph**. An
SSRF in a web app running on one of your EC2 instances, for example, connects to that instance's role and the data the
role can read. See [the graph](intelligence-posture-compliance.md#the-attack-graph).
