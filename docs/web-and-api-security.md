# Web and API security

Web scans crawl an application and test it for injection of every kind, broken access control, authentication and
session flaws, SSRF, cryptography, misconfiguration and exposure, vulnerable components, business logic, error
handling, and email and domain security. API scans work from an OpenAPI or Swagger specification and add
cross-user authorization testing. Both run through the same engine and safety controls, and every finding is
grouped by [vulnerability class](concepts.md#vulnerability-classes), with its OWASP Top 10 (web) or OWASP API Top 10
mapping alongside.

## Checks that did not finish

A check that failed, ran out of time or ran out of requests found nothing, which is not the same as nothing being wrong.
Such checks are listed as **Not completed** with the reason: on the scan page, in the HTML report, in SARIF (as tool
notifications) and in the CI gate (`incomplete`, also shown in the pull-request comment). The gate still passes or fails on findings
alone. If you want an incomplete scan to fail your build, check that `incomplete` is empty.

A finding is called fixed only when the check that reports it finished. If Nuclei fails, earlier Nuclei findings stay open.
If a discovery source such as crt.sh is unavailable, no asset is marked gone.

## Before a scan starts

- **Authorization:** the request must include `"authorized": true`, your attestation that you own or may test the
  target. It is stored in the audit log with your user and IP.
- **Domain verification for active testing:** on the hosted service, and by default on any production instance,
  every profile except Basic (which only observes ordinary responses) needs a target inside a domain your
  organization has verified under **Attack surface → Domains**, with a DNS TXT record or a file at
  `/.well-known/cataphract-verification.txt`. A verified `example.com` covers its subdomains. Operators of a private
  instance where every user is trusted can turn this off with `CATAPHRACT_REQUIRE_VERIFIED_TARGETS=0`.
- **Target validation:** the hostname must resolve only to public addresses. Private ranges, loopback and cloud metadata
  addresses are refused, and the resolved IP is pinned for the whole scan, so a DNS change mid-scan can't redirect
  traffic. `POST /api/validate` runs this check without starting a scan.
- **Plan and credits:** the profile must be in your plan, and the credit cost is reserved up front.

## Scan profiles

| Profile | Plan | Credits | What it does |
|---|---|---|---|
| `basic` | Free | 1 | Passive analysis and safe foundational checks: headers, TLS and certificates, cookies, technology fingerprinting, vulnerable JavaScript libraries, exposed files, passive error disclosure. No attack payloads |
| `advanced` | Free (opt-in), Essential | 5 | Everything in Basic plus active testing with safe payloads: SQL injection, XSS, command injection, SSRF, path traversal, access control, CSRF, exception handling |
| `authenticated` | Professional | 8 | Advanced, run behind login with your test account's session |
| `autonomous` | Professional | 20 | Started from a completed scan: re-exploits proven findings into attack paths. See [Autonomous testing](autonomous-testing.md) |

Free includes Advanced as an opt-in: its monthly credits cover about one Advanced scan, so Free scans default to
Basic. On paid plans, omit `profile` to get the deepest profile your plan allows. `GET /api/scan-profiles` lists the profiles and whether
your plan includes each.

## Scan configuration

The `config` object of `POST /api/scans` (all fields optional):

| Field | Default | Range | Meaning |
|---|---|---|---|
| `max_depth` | 2 | 0–6 | Crawl link depth |
| `max_pages` | 40 | 1–500 | Pages to crawl |
| `max_requests` | 2000 | 50–20000 | Total request budget |
| `concurrency` | 5 | 1–15 | Parallel requests |
| `delay_ms` | 30 | 0–5000 | Delay between requests |
| `timeout_s` | 12 | 2–60 | Per-request timeout |
| `max_injection_points` | 40 | 0–300 | Parameters to test with injection payloads |
| `modules` | all | `A01`–`A10` | Test modules to run (API scans: `API1`–`API10`, AI scans: `LLM01`–`LLM10`) |
| `submit_forms` | false | | Opt-in: submit POST forms. Enables stored-XSS, file-upload and brute-force-protection tests, which may create data on the target |
| `respect_robots` | false | | Skip paths disallowed by robots.txt |
| `check_vuln_db` | true | | Look up fingerprinted components on OSV.dev |
| `login` | none | | Recorded sign-in for authenticated scans: see [Recorded sign-in](#recorded-sign-in) |
| `custom_headers` | {} | | Headers sent on every request to the scanned origin, e.g. `Cookie` or `Authorization` for authenticated scans. They are never sent to another host, port or scheme, including when the target redirects elsewhere (an `http`→`https` upgrade on the same host is allowed). Values are redacted from the stored config |
| `api` | – | | Present: this is an API scan (see below) |
| `llm` | – | | Present: this is an AI-application scan (see [AI security](ai-security.md)) |

## What a web scan tests

The web engine is organized in ten modules; a module's code is also its OWASP Top 10:2025 mapping. Each module
reports the tests it ran and the controls it **can't** assess from outside, so gaps are explicit.

| Module | Tests | Not externally assessable |
|---|---|---|
| **A01 Broken Access Control** | Admin and management endpoint exposure; **bypass of 401/403 paths** (X-Original-URL/X-Rewrite-URL, path normalisation tricks, spoofed loopback client); robots.txt-disallowed paths; CORS origin reflection (arbitrary, null, prefix- and suffix-matched origins) and credentialed wildcards; HTTP method exposure; path traversal through file-like parameters; open redirects; IDOR indicators; CSRF tokens on state-changing forms and, with `submit_forms`, **whether the token is enforced**; SSRF through URL-taking parameters (cloud metadata and loopback); GraphQL checks (below) | Privilege checks between distinct roles and server-side object ownership are confirmed by [attack simulation](attack-simulation.md) when you supply test identities |
| **A02 Security Misconfiguration** | Security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy); CSP weakness analysis; version disclosure; directory listing; exposed config, VCS, backup and credential files; default pages; TRACE; exposed API documentation; **email and domain security** (below) | Hardening behind the web tier; patch levels of components that hide versions |
| **A03 Software Supply Chain** | JavaScript library fingerprinting with OSV.dev lookup; exposed manifests and lockfiles (and their vulnerable dependencies); end-of-life server software; CMS/generator versions; third-party script inventory and known-compromised CDN domains | Server-side dependencies that hide versions; build and signing practices |
| **A04 Cryptographic Failures** | HTTPS and HTTP→HTTPS redirect; certificate validity, hostname and expiry; TLS 1.0/1.1; cipher strength; HSTS strength; cookie Secure flag; mixed content; forms posting over HTTP; sensitive data in URLs; secrets and API keys in pages and JavaScript | Encryption at rest; server-side password hashing |
| **A05 Injection** | Reflected XSS (HTML context and attribute breakout); stored XSS (with `submit_forms`); SQL injection (error-based, boolean differential and **time-based blind**); **input-filter/WAF bypass** of a blocked XSS marker (HTTP parameter pollution, case variation); **NoSQL injection** (operator injection and document-database errors); **XXE** (DTD entity expansion, with `submit_forms`); OS command injection (arithmetic echo canary); template injection (expression canary); CRLF/header injection; host-header injection; DOM-XSS source→sink patterns | Time-based injection beyond the first six inputs (bounded load); out-of-band (DNS/HTTP callback) injection; second-order injection |
| **A06 Insecure Design** | Rate limiting (small bounded burst) and, when a limit trips, **whether spoofed client-IP headers or path variants escape it**; CAPTCHA on abuse-prone flows; client-controlled business fields (price, role, isAdmin); sensitive data in GET forms; file upload surfaces, plus active upload testing with `submit_forms` | Threat modelling and business-rule correctness (use [business-logic workflows](autonomous-testing.md#business-logic-workflows)) |
| **A07 Authentication Failures** | Login surface discovery; credentials over HTTP; password autocomplete; session cookie HttpOnly/SameSite/persistence; session ID length; session IDs in URLs; JWT `alg:none` and weak-token indicators; **JWTs signed with a guessable secret**; on authenticated scans, **JWT verification testing** (below); Basic auth over cleartext; brute-force protection (active, with `submit_forms`) | Password policy and breached-password checks; MFA and session invalidation |
| **A08 Integrity Failures** | SRI on cross-origin scripts and stylesheets; mutable CDN URLs (`@latest`, branch refs); scripts and downloads over HTTP; serialized-object indicators in cookies, parameters and hidden fields; ViewState MAC indicators | Pipeline and update signing; server-side deserialization (would need exploit payloads) |
| **A09 Logging and Alerting Failures** | Public log files; debug consoles and profilers (Werkzeug, Symfony, ELMAH, pprof, actuator); debug-mode pages; security.txt; CSP/Report-To/NEL reporting | Whether failures are logged; alerting and log integrity |
| **A10 Exceptional Conditions** | Bad percent-encoding and null bytes; parameter type confusion; oversized values (bounded); unknown methods; malformed JSON; stack traces, internal paths and unhandled 5xx anywhere in the scan | Fail-open behaviour of internal dependencies; cleanup on errors |

`GET /api/checks` returns this catalog, including the API and LLM categories.

### GraphQL

Every GraphQL endpoint found (common paths plus endpoints referenced in JavaScript) is tested read-only:

| Check | Shows |
|---|---|
| `A01-GQL-INTROSPECTION` | The schema is exposed |
| `A01-GQL-SUGGESTIONS` | Introspection is off, but "Did you mean…" errors leak the schema |
| `A01-GQL-CSRF` | Mutations accepted over GET or form-encoded POST (proven with `mutation{__typename}`, which runs no resolver) |
| `A06-GQL-BATCHING` | Arrays of operations accepted, bypassing per-request rate limits |
| `A06-GQL-NO-DEPTH-LIMIT` | A 12-level query accepted (introspection types only, at no cost to the server) |
| `A01-GQL-UNAUTH-DATA` | User, account or order fields answer anonymously; critical when credential fields hold values. Samples are masked |

### NoSQL injection

Two tests run on every injection point:

- **Operator injection:** the parameter is sent as `param[$eq]=<random>` and `param[$ne]=<random>`. A server that passes
  request objects into a MongoDB-style query answers "nothing matches" and "everything matches"; a server that ignores
  the operator syntax answers both the same way. Each variant must be stable on repeat, so pages that change on every
  load never trigger it. Reported as *potential* (`A05-NOSQLI-OPERATOR`).
- **Document-database errors:** quote characters that produce a MongoDB error absent from the baseline
  (`A05-NOSQLI-ERROR`, confirmed).

### XML external entities (XXE)

With `submit_forms` on, POST endpoints receive an XML body declaring two harmless internal entities that are referenced
side by side. Their joined value can only appear in the response if the parser expanded the DTD, so a match confirms
entity processing (`A05-XXE-ENTITY`). No external entity, file path or URL is ever sent, so nothing is read or fetched.

### Guessable JWT secrets

For every HS256/384/512 JWT the application issues (in cookies or pages), Cataphract recomputes the token's own
signature **offline** with a list of well-known default and tutorial secrets. A match (`A07-JWT-WEAK-SECRET`, critical)
means anyone can mint tokens for any user. Nothing is sent to the target and no forged token is used; the report shows
only the secret's length and first two characters.

### JWT verification testing (authenticated scans)

When the session you supply is a JWT, Cataphract checks whether the server actually verifies it. It first finds a
crawled endpoint whose response depends on the token (a stable authenticated response, and a different one without
the token). Then it replays that request with deliberately broken copies of **your own** token:

| Variant | Finding if accepted |
|---|---|
| Signature bytes altered | `A07-JWT-SIG-NOT-VERIFIED` (critical) |
| Signature removed | `A07-JWT-SIG-STRIPPED` |
| `alg` set to `none` / `None` / `NONE` | `A07-JWT-ALG-NONE-ACCEPTED` |
| RS/ES/PS token re-signed with HS256 using the server's own published JWKS key | `A07-JWT-ALG-CONFUSION` |
| `kid` pointed at `/dev/null` and signed with an empty key | `A07-JWT-KID-INJECTION` |
| The supplied token is already expired | `A07-JWT-EXPIRED-ACCEPTED` |
| Expired, foreign-issuer or foreign-audience claims, when the offline check recovered the signing secret | `A07-JWT-EXP/ISS/AUD-NOT-VALIDATED` |

A variant counts as accepted only when its response matches the authenticated baseline and differs from the
unauthenticated one, twice in a row. Identity claims (`sub`, user id, role) are never changed, so no variant
impersonates another user; forging privileged identities stays in attack-path validation behind the Enterprise opt-in.
If no endpoint depends on the token, the scan reports `A07-JWT-NOT-TESTABLE` rather than a pass.

### Email and domain security

From public DNS only (nothing is sent to the target), for the target's registrable domain:

| Check | Finds |
|---|---|
| `DOM-SPF-MISSING`, `DOM-SPF-MULTIPLE` | No SPF record, or several (which receivers treat as an error) |
| `DOM-SPF-PASS-ALL`, `DOM-SPF-NEUTRAL` | SPF ending in `+all` (anyone may send as you) or `?all` |
| `DOM-DMARC-MISSING`, `DOM-DMARC-NONE` | No DMARC policy, or a monitor-only `p=none` |
| `DOM-CAA-MISSING` | Any certificate authority may issue certificates for the domain |
| `DOM-DNSSEC-OFF` | DNS answers for the domain are unsigned (informational) |

IP-address targets and private or test names (`.local`, `.test`, `localhost`) are skipped.

### File uploads (opt-in)

With `submit_forms` on, each upload form receives three **inert** files carrying a unique marker: an HTML file, an SVG,
and a `.php` file declared as an image whose body is an empty PHP comment plus the marker. Cataphract then looks for
where the server serves them:

- HTML or SVG served inline from your origin: a stored-XSS vector (confirmed).
- The PHP file served back **without** its PHP tag but with the marker: the server executed it, which is remote code
  execution (confirmed).

None of the files contains script or executable instructions. Uploaded files can't be deleted by Cataphract, so each
finding names the files to remove.

### Browser-based testing (Professional+)

On Advanced and Authenticated scans, headless Chromium adds:

- **Proven DOM XSS:** pages load with inert payloads in the fragment and query. The payload's only action is calling a
  function Cataphract injected (`window.__ctph(token)`), so a finding is confirmed only when attacker input actually
  executed.
- **JavaScript-rendered surface:** links and same-origin XHR/fetch endpoints that appear only after scripts run are fed
  back into testing.
- **Tokens in web storage:** JWT-like or session-like values in localStorage/sessionStorage, which any XSS can read.

Every browser request is intercepted; anything not on the scanned origin is aborted (third-party CDNs, internal hosts,
off-origin redirects). Downloads, service workers and permissions are disabled, and pages and time are bounded. Your
test session headers go only to same-origin requests.

### Known-exposure templates (Nuclei)

Where the operator has installed Nuclei and the plan includes `web.nuclei`, Advanced and Authenticated scans also run a
curated, non-intrusive template set (exposures, misconfigurations, CVEs, panels, takeovers). Intrusive, DoS, fuzzing,
brute-force and out-of-band templates are excluded. Results are third-party signature matches, so they're always
*potential*, never confirmed. It is available only where the operator installed Nuclei, and has so far been tested with
a stand-in program, not the real one.

## Do your defences hold? (control effectiveness)

A scan's findings say what is wrong. The **Controls** tab says what each defence did when it was tested. Every control
gets one state:

| State | Meaning |
|---|---|
| **Bypassed** | An attack got through it, proven by a confirmed finding |
| **Absent** | Looked for and not there (no rate limit within the burst, no CSRF token) |
| **Weak** | Present but misconfigured, or only a potential finding points at it |
| **Present** | Observed, but not attacked in this scan (for example on the Basic profile) |
| **Correct** | Configuration inspected and correct; nothing attacked it |
| **Held under test** | Attacked in this scan and it held |
| **Not testable** | This scan could not assess it (no forms, no session, no endpoint that depends on a token) |

Controls covered: transport security, browser security headers, session cookies, session-token (JWT) verification,
login brute-force protection, rate limiting, CSRF protection, CORS policy, access control on protected paths, output
encoding, query parameterisation, input filtering/WAF, error handling and MFA (always *not testable* from outside).
A control is marked held only when the module that would have found its failure actually ran; each row lists the
tests that were run against it. The bypass tests (rate limit, 401/403, input filter, CSRF enforcement, JWT) run on the
Advanced and Authenticated profiles; CSRF enforcement additionally needs **Submit forms**, because it submits the form.

## Attack chains

The **Attack chains** tab joins a scan's findings into multi-step attacks, without sending more requests: for example
reflected XSS plus a session cookie without HttpOnly (session hijacking), an open redirect plus OAuth endpoints (token
theft), CORS that trusts any origin with credentials (cross-origin data theft), a missing rate limit plus a password
login (credential stuffing), BOLA plus unbounded pages (mass exfiltration), prompt injection plus high-impact tools
(agent hijacking).

Every step is either a finding from the scan, with that finding's own status, or a **hypothesis**: a victim action or
a fact Cataphract cannot see, stated in words. A chain is *evidenced* only when every step is a confirmed finding; a
hypothesis chain is never rated critical. Chains flagged **escalates** are more severe than any single link. Findings
that are links in a chain get a priority boost with the reason shown. Where attack-path validation can prove a chain
end to end, the chain says so.

## Verification, confidence and reproduction

- **Reproduction.** At the end of a scan, confirmed findings whose proof is an indicator in the response (an XSS
  marker, a database error, command output, a file's contents) are replayed once with the exact recorded request. If
  the indicator doesn't come back, the finding is downgraded to *potential* with a note. Findings proven by
  differential or timing tests repeat their comparison inside the check and are not replayed again.
- **Confidence score (0-100).** How sure Cataphract is, separately from how bad the issue would be: from the status,
  the check's own confidence and the reproduction result.
- **Reproduce.** Each actionable finding carries reproduction steps: a `curl` command with your session headers
  replaced by placeholders, the test value and what to look for in the response.

## Authenticated scans

Give the scanner a session for a **test account**: a cookie (`"custom_headers": {"Cookie": "session=..."}`) or a token
(`{"Authorization": "Bearer ..."}`). Use a dedicated low-privilege account and test data, not a real user's session.
Header values are redacted from everything stored and displayed.

### Recorded sign-in

A pasted session often expires part-way through a scan, and everything after that is quietly tested signed out. Give
the scanner the account's sign-in details instead (**Sign in for me** in the console, or `config.login` in the API) and
it signs in at the start, checks that it worked, and signs in again whenever the session ends.

```json
{"target": "https://app.example.com/dashboard", "authorized": true,
 "config": {"login": {"url": "https://app.example.com/login", "username": "scanner@example.com",
                      "password": "...", "check_text": "Sign out"}}}
```

| Field | Default | Meaning |
|---|---|---|
| `mode` | `form` | `form`: fetch the sign-in page and submit its password form, keeping hidden fields such as CSRF tokens. `json`: POST `{"username": ..., "password": ...}` as JSON to `url` |
| `url` | required | The sign-in page (`form`) or endpoint (`json`). Must be on the scanned site |
| `username`, `password` | required | The test account. The password is redacted from everything stored and displayed, and is not reused by retests |
| `check_text` | required | Text that appears only when signed in, e.g. `Sign out` or the account's name |
| `check_url` | the target | The page `check_text` is looked for on |
| `username_field`, `password_field` | found automatically | Field names, when the form has more than one text field before the password (`form`), or the endpoint expects other names (`json`) |
| `extra_fields` | {} | Other fields to send, up to 10, e.g. a tenant or a "remember me" box. Values are redacted like the password |
| `logged_out_text` | none | Text that appears only when signed out, for sites that show a sign-in prompt in place of a redirect |
| `token_path` | none | `json` only: where the reply holds a token, as a dot path such as `data.token`. The token is then sent as `token_header: token_prefix + token` (default `Authorization: Bearer ...`); without it the session is the cookie the reply sets |

Signed in means `check_url` answers below HTTP 400, is not the sign-in page, and shows `check_text`. The session counts
as ended when a request that carried it is redirected to the sign-in page, shows `logged_out_text`, or (with a token)
answers 401. The scanner then signs in again and repeats that request once. A scan signs in at most 10 times; if a
sign-in fails part-way, the scan says so in its coverage notes, because the rest was tested signed out. The number of
sign-ins is in the scan's `extra.login`.

If the first sign-in fails, the scan fails with the reason (for example, the signed-in text did not appear) and its
credits are returned. Checks that report something as reachable "without authentication" send those probes without the
session, so a page open to the test account is not reported as public. Logout links are never followed while crawling.

Not supported: sign-in pages on another site (single sign-on, OAuth), multi-factor sign-in, CAPTCHAs, and sign-in
forms built entirely by JavaScript (use `json` with the endpoint the page posts to).

## API scans

Add an `api` object to the scan config. The target is the API's base URL.

| Field | Meaning |
|---|---|
| `spec_url` | Where to fetch the OpenAPI 3 / Swagger 2 spec (JSON or YAML). Omit both this and `spec_text` to auto-discover common spec paths |
| `spec_text` | The spec itself, up to 5 MB |
| `identities` | Up to 5 test accounts: `{"name", "role", "headers"}`, or `login` in place of `headers` to [sign in](attack-simulation.md#identities-that-sign-in) with a user name and password. Two or more enable cross-user tests. More than one identity needs Professional (`web.api_advanced`) |
| `allow_write_tests` | Send PATCH/PUT/POST for the write authorization tests below, mass assignment and body tests (reverted afterwards where possible). DELETE is never sent |

```json
{"target": "https://api.example.com", "authorized": true,
 "config": {"api": {"spec_url": "https://api.example.com/openapi.json",
   "identities": [{"name": "alice", "role": "user",  "headers": {"Authorization": "Bearer A..."}},
                  {"name": "bob",   "role": "user",  "headers": {"Authorization": "Bearer B..."}},
                  {"name": "admin", "role": "admin", "headers": {"Authorization": "Bearer C..."}}]}}}
```

| Category | Tests |
|---|---|
| **API1 BOLA** | Learns which object IDs each identity owns from its own responses (IDs everyone sees are shared data, not ownership), then requests A's objects as B. Identical data confirms BOLA. With one identity: sequential ID enumeration. With write tests: B writes back to A's record the values it already has |
| **API2 Broken Authentication** | Operations that declare security but answer without credentials; JWT `alg:none`; tampered signatures accepted |
| **API3 Property-level authorization** | Sensitive properties in responses; mass assignment of privileged properties (write tests) |
| **API4 Resource consumption** | Rate limiting on a burst; unbounded page-size parameters |
| **API5 BFLA** | Admin operations invoked by non-admin identities, compared against an admin identity. With write tests: administrative writes sent incomplete by an ordinary user |
| **API7 SSRF** | URL-like parameters probed with loopback and metadata targets |
| **API8 Misconfiguration** | SQL injection in path and query parameters; CORS reflection; verbose errors; cleartext transport |
| **API9 Inventory** | Undocumented older versions (`/v1` when `/v2` is documented); non-production hosts in the spec; deprecated operations still live; public spec exposure |
| **API6, API10** | Listed as not externally assessable |

**Write authorization** (needs `allow_write_tests`). APIs often check who may read a record and forget to check who may
change it.

- **Another user's record** (`API1-BOLA-WRITE`): B sends A's record the values it already has, using a plain text field such as
  a title or note. A PUT is sent only when every property it declares can be sent back as it was. The finding is confirmed when
  A's record shows a new modification time or version, or when the reply hands B fields it did not send. A bare success status
  stays `potential`, since a server can accept a write and ignore it. Where no write is certain to leave the record as it is,
  the API inventory says the test was skipped. If something changes anyway, the finding names it and Cataphract writes the
  earlier values back.
- **Administrative writes** (`API5-BFLA-WRITE`): an ordinary user sends a body without its required fields to a record that does
  not exist. Being told what is missing, where a caller without credentials is refused, means no role check came first. This is
  never more than `potential`: a handler may check the role after validation.

Each accepted write can still leave traces such as a log entry, a new modification time or a notification, so use a
non-production environment.

Only the base URL you give is contacted. The spec's `servers` entries are reported, never called. The **API
inventory** tab shows every operation with its unauthenticated and cross-identity status codes.

## Retesting a finding

`POST /api/scans/{scan_id}/findings/{finding_id}/retest` re-runs the check that produced the finding against the live
target (pass `headers` again for authenticated checks). The verdict is recorded against the finding's fingerprint:

| Result | Meaning |
|---|---|
| `fixed` | The module completed and the issue wasn't found. This is the only thing that marks a finding fixed |
| `still_reproducible` | Found again, as confirmed or potential |
| `inconclusive` | The module didn't complete (budget, error, cancellation) or the target was unreachable. Nothing is concluded |

`GET /api/findings/{fingerprint}/verifications` lists every retest of that issue. A retest can be linked to a
remediation job, which closes the loop from patch to proof.

## Managing scans

| Action | Endpoint |
|---|---|
| List scans | `GET /api/scans` |
| Scan status, events and findings | `GET /api/scans/{id}` (pass `since` to fetch only newer events while polling) |
| Cancel | `POST /api/scans/{id}/cancel` (a queued scan stops immediately; a running one at its next checkpoint) |
| Delete | `DELETE /api/scans/{id}` (admin) |
| Report | `GET /api/scans/{id}/report.{html,json,csv,sarif}` (add `?download=1` for an attachment). See [Reports](reports-and-agency.md) |

Scan history is kept for the number of days your plan includes.

## Public trust page and badge

Settings → **Trust page & badge** lets an admin publish, for each website or API, a public page at `/trust/<token>`
and an embeddable badge at `/trust/<token>/badge.svg`. It's free on every plan.

- **Verified** means the latest full scan (not a single-finding retest) finished within 30 days and left no
  critical- or high-severity finding open, confirmed or unconfirmed. Findings closed by a retest that verified the
  fix don't count.
- Anything else shows **Not currently verified**, with a plain reason: not tested yet, test too old, test didn't
  complete, or issues being worked on.
- The page names the site it covers, its owner, the date and depth of the latest test, and says plainly that it
  isn't a certification or a guarantee. It never shows findings, counts or details.
- Unpublishing breaks the link; publishing again creates a new one. Both are recorded in the audit log.
