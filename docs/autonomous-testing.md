# Autonomous testing

Two features go beyond a single scan:

- **Agent runs**: a team of specialised agents assesses a target end to end, sharing one map of the application, with
  budgets and human approval checkpoints.
- **Attack-path validation**: starting from a completed scan, Cataphract re-exploits proven findings and chains them
  into end-to-end attacks with evidence.

Both need Professional (`web.autonomous_pentest`, 20 credits per run). The high-impact opt-ins below need Enterprise
(`web.pentest_high_impact`).

## Agent runs

`POST /api/agent-runs` (member) starts a run. Only one run per asset at a time.

| Agent | Does |
|---|---|
| Reconnaissance | Validates scope, fingerprints the stack, runs configuration checks and looks for API specifications |
| Application Mapping | Builds the shared inventory of pages, forms, parameters and endpoints (including JavaScript-rendered ones with browser testing) |
| Authentication Testing | Tests login, session handling and access control on the mapped application |
| API Testing | Tests API authorization across users (BOLA/BFLA), authentication, injection, SSRF and inventory, with the identities you supply |
| Injection Testing | Tests mapped parameters for SQL, command, template and script injection |
| Business Logic Testing | Checks design controls and replays your workflows for step skipping and value tampering |
| Exploitation Validation | Re-exploits proven findings and chains them into evidence-backed attack paths |
| Vulnerability Analyst | De-duplicates and correlates findings across engines and assigns evidence-based confidence |
| Reporting | Produces the report, including coverage and what was **not** tested |

`GET /api/agents` lists them.

### Request

| Field | Default | Meaning |
|---|---|---|
| `target` | required | URL in scope |
| `authorized` | false | Must be `true` |
| `headers` | {} | Test session for the main identity (encrypted at rest, never returned) |
| `identities` | [] | Up to 5 test accounts `{name, role, headers}` for cross-user tests |
| `api_spec_url` | – | OpenAPI spec for the API agent |
| `workflows` | [] | Business-logic workflows (below). Require `allow_writes` |
| `allow_writes` | false | Permit tests that change data (still approval-gated) |
| `allow_token_forgery` | false | High-impact: forge session tokens with a harvested signing key (Enterprise) |
| `allow_command_execution` | false | High-impact: run read-only OS commands through command injection (Enterprise) |
| `allow_cloud_credential_access` | false | High-impact: read cloud credentials through SSRF (Enterprise) |
| `max_minutes` | 30 | 5–120. Time budget. Time spent waiting for approval doesn't count |
| `max_requests` | 3000 | 200–10000. Request budget across all agents |

### Approvals

Steps that write data or are high-impact pause the run at a **checkpoint** (status `awaiting_approval`). They're
requested together, so one admin decision unblocks the run:

- **Business-logic writes**: replaying your workflows with tampered values.
- **High-impact validation**: the opt-ins you enabled.

An `admin` decides with `POST /api/agent-runs/{run_id}/approvals/{approval_id}` and `{"approve": true|false}`. A
declined or unanswered checkpoint (expired after one hour) skips those steps, and the report says so. Approvals are
always a person's decision; the platform never approves its own steps.

### Following a run

`GET /api/agent-runs/{id}` returns the run with its **trace**: every agent step, what it did, the evidence, and the
budget used. Runs end `completed`, `failed` or `cancelled` (`POST /api/agent-runs/{id}/cancel`). Runs are never
resumed half-way. On a multi-node deployment, a run whose worker dies is handed to another worker and started again
(at most 2 attempts). On a single-node deployment, a restart marks the run failed with "Interrupted by a server
restart; start the assessment again".

### Business-logic workflows

Scanners can't know what a workflow is supposed to enforce, so you describe the flows that matter (checkout, approval,
transfer) as ordered requests made with a test account:

```json
"workflows": [{"name": "checkout",
  "steps": [{"method": "POST", "path": "/cart/add",     "body": {"sku": "A1", "quantity": 1}},
            {"method": "POST", "path": "/checkout/pay", "body": {"card": "test"}},
            {"method": "POST", "path": "/checkout/confirm", "body": {"order": "current", "total": 499}}]}]
```

Up to 5 workflows of up to 8 steps; methods GET, POST, PUT or PATCH (never DELETE); every step must stay on the target
origin. After approval, the agent:

1. replays the full flow to get a baseline for the final step;
2. **step skipping**: sends the final step alone. If it succeeds as the full flow did, the server doesn't enforce the
   sequence (for example, confirming an order without paying);
3. **value tampering**: sets numeric business fields of the final step (price, amount, quantity, discount, total and
   similar) to 0 and to a negative value. If the server accepts and echoes them, it trusts client values.

Use test accounts and synthetic data.

## Attack-path validation

After a web or API scan completes, an `admin` can open **Attack paths** on the scan, or call
`POST /api/scans/{scan_id}/pentest`, to chain the proven findings. Each step is shown with evidence and its MITRE
ATT&CK technique.

| Starting point | What Cataphract tries | Opt-in |
|---|---|---|
| Path traversal | Reads application files (`.env`, `config.py`, `settings.py`, `wp-config.php` and more, also via `/proc/self/cwd`), then harvests secrets | – |
| Exposed file or client-side secret | Downloads it and harvests working credentials | – |
| SQL injection | Builds a boolean oracle (or a time-based one for blind cases), fingerprints SQLite, MySQL or PostgreSQL, lists tables and counts rows in sensitive ones. **Row values are never extracted** | – |
| Command injection | Runs exactly `id`, `whoami` and `uname -a` | `allow_command_execution` |
| SSRF reaching cloud metadata | Reads the instance role name and its temporary credentials, masked | `allow_cloud_credential_access` |
| Harvested signing key + a low-privilege session you supply | Checks the key signs your session, forges an admin token, and shows a privileged endpoint going from 403 to 200 | `allow_token_forgery` |
| XSS + session cookie without HttpOnly; CORS reflecting any origin with credentials | Correlated into an *inferred* session-hijack or data-theft path (no requests) | – |

Request fields: `authorized`, `max_requests` (default 1500), `headers` (a low-privilege session), and the three opt-ins.

Paths are **proven** (every step demonstrated) or **inferred** (a step wasn't attempted, for example because its
opt-in was off). An inferred path names the missing step and why.

### Rules of engagement (enforced in code)

- **Scope:** the scan's own origin only. Redirects are never followed; every URL is checked before it's sent.
- **Read-only:** GET requests, plus replaying the exact form a finding was proven on. Nothing is created, changed or
  deleted.
- **Loot stays in memory:** harvested secrets, forged tokens and cloud keys are never stored or shown unmasked, and are
  never used against any other service.
- **Controls:** a request budget, cancellation (`POST /api/pentests/{id}/cancel`), admin-only access, and an audit
  entry recording which opt-ins were used.
