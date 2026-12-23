# Code security: SAST, taint traces and secrets

Cataphract scans the code of a connected repository for security mistakes and committed secrets, and reports them as
findings with the file, line, code, why it matters, a fix and, where it helps, a secure example. The scan runs every
time you press **Analyze codebase** on a repository (Repositories → select a repository), and through the API.

It is free on every plan. Professional adds step-by-step taint traces, secrets that survive in git history, and
custom rules.

## What it looks for

Most code-scanning rules ask "is this dangerous function called?". Cataphract's rules ask a different question too:
**is this security control wired up so that it actually protects anything?** Code written with AI assistants, and
code written in a hurry, often imports the right library and then calls or configures it so that it doesn't. These
mistakes pass review because the code *looks* secure.

| Area | Examples of what is flagged |
|---|---|
| JWT | `jwt.decode(..., verify=False)` or `options={"verify_signature": False}`; `'none'` in the algorithm list; `jsonwebtoken.decode()` used where the file never calls `verify()`; `ignoreExpiration: true`; signing keys written in the source; jjwt `parseClaimsJwt()` |
| Authentication and authorization | auth middleware skipped when `req.url.includes('/public')` (bypassable with a query string); roles or `is_admin` read from the request body, query or cookies; roles read from `localStorage`; passwords compared in plain text; reset tokens built from `uuid1()` or the clock |
| Route structure | a route that lacks the authentication middleware or dependency its sibling routes use (pages everyone may read, such as products, pricing or FAQ, are left out for GET); a handler that loads an object by a URL id and never compares it with the signed-in user (BOLA/IDOR); an administrative route that checks sign-in but no role or permission, or nothing at all; a role check that a request without a session skips (`if user and user.role != 'admin'`) |
| Sessions and CSRF | hard-coded or tutorial session secrets; `httpOnly: false` / `SESSION_COOKIE_SECURE = False`; `@csrf_exempt`, `csrf().disable()`; debug mode on |
| CORS and rate limiting | CORS that allows every origin together with credentials (Starlette, Flask-CORS, Express `cors`); rate limits keyed on `X-Forwarded-For` or `trust proxy: true` |
| Crypto and transport | fast hashes (MD5, SHA-1, SHA-256) for passwords; bcrypt cost below 10; ECB mode; fixed IVs; `Math.random()` / `random` for tokens, OTPs and salts; secrets compared with `==`; TLS verification switched off |
| Injection | SQL built with template literals, f-strings, `%`, `.format()`, concatenation or `fmt.Sprintf`; shell commands from variables; request data in `eval`, templates or file paths; outbound requests and redirects to request-supplied URLs; unsafe deserialization (`pickle`, `yaml.load`, `ObjectInputStream`, `BinaryFormatter`); XML parsers with entities enabled |
| Uploads and binding | uploads saved under the client's filename; `multer` with no file filter; request bodies bound straight to models (mass assignment) |
| AI / LLM application code | model output passed to `eval`/`exec`, a shell or a SQL query; agents given Python REPL, shell or unrestricted SQL tools (`allow_dangerous_code=True`, `create_sql_agent`); user input interpolated into the system prompt; model output rendered as HTML; LLM SDKs run in the browser with an API key (`dangerouslyAllowBrowser`); the model choosing which function runs; vector-store retrieval without a per-user filter |

The administrative-route and skipped-check rules resolve what actually guards a route: decorators, dependencies on the
route or its router, hooks, helpers the handler calls and prefixes given at `include_router` or `register_blueprint`.
They read Python (FastAPI, Flask, Django); in JavaScript, Express routes with an inline handler. When something that
might be the missing check is present, such as a helper named for a permission or middleware that refuses requests, they
stay quiet. They need the whole repository, so the CLI skips them when it scans only changed files.

In Python, JavaScript and TypeScript, some weaknesses are also found when they are spread over several lines: a stack trace put in a variable and
returned, the request's `Origin` copied into the response with credentials, a session cookie without HttpOnly,
hand-written token checks that accept the algorithm `none`, a literal used as an `hmac` or JWT key whatever it is called
(also when it only stands in for a missing environment variable and nothing stops the program),
a loop that copies every request field onto a record, an upload stored under the name the client gave it when nothing
checks its type, and a stored password compared with the submitted one. In JavaScript these read Express, Koa and Fastify style code and need
`tree-sitter-language-pack`, as data-flow tracing does.

Languages: Python, JavaScript and TypeScript (including JSX/TSX), Java and Kotlin, Go, PHP, Ruby and C#. Not every
rule applies to every language; the full rule list, with languages and CWE, is at `GET /api/code-rules`.

## The engines behind a code finding

| Engine | What it does | Plan |
|---|---|---|
| Rules | Cataphract's own rules (above), with file-level context: "decode without any verify in the file", "multer without a fileFilter" | Free |
| Taint | The Python tracer follows request data (route parameters, `request.args/json/form`, Django `request.GET`…) through assignments, string building and function calls into SQL, shell, eval, filesystem, redirect, HTML, template and deserialization sinks, and stops at known sanitisers | Findings: Free. Step-by-step trace: Professional |
| Semgrep | Cataphract's Semgrep taint rules for JavaScript/TypeScript and Python, used when the operator installed Semgrep (self-hosted: `.venv-tools`) | Free |
| Secrets | Provider key formats (AWS, Google, GitHub, GitLab, Slack, Stripe, SendGrid, Twilio, npm, OpenAI, Anthropic, Hugging Face, Azure storage), private keys, database URLs with passwords, committed `.env` files and high-entropy credential assignments | Working tree: Free. Git history: Professional |
| IaC | Terraform, CloudFormation, Kubernetes, Dockerfiles and docker-compose (shown in its own card) | Free |

When two engines report the same weakness on the same line (for example the rules and Semgrep both flag an
f-string query), you get one finding that lists both engines, and agreement raises its confidence.

## How to read a code finding

- **Every code finding is *potential*.** Static analysis shows where code is wrong, not that it is reachable and
  exploitable in your deployment. A runtime scan, source correlation (Professional) or a review confirms it.
- **Test code** (paths under `tests/`, `fixtures/`, `examples/`, files named `*_test.*` / `*.spec.*`) is kept but marked
  and lowered to tentative confidence; the console hides it by default.
- **Secrets are never stored.** Findings carry a masked preview and a SHA-256 prefix (so the same secret is recognised
  across analyses), never the value. Revoke a leaked credential first: deleting the file does not remove it from
  history.
- **Suppress a line** with a comment containing `cataphract: ignore`, `nosec` or `nosemgrep` (`gitleaks:allow` also
  works for secrets). Suppress only after you have confirmed the line is safe.

## Baselines: new and fixed

Each analysis is compared with the previous analysis of the same repository. Fingerprints use the rule, the file and the
normalised code of the line, not the line number, so adding code above a finding does not make it look new. The
card shows how many findings are **new** and which were **fixed**, and can show new findings only, which is how to
review a branch without re-reading old debt.

## SARIF and CI

`GET /api/repos/{repo_id}/code-findings.sarif` returns SARIF 2.1.0 with file and line regions, `security-severity`
for ranking, help text with the fix and secure example, and taint traces as `codeFlows`, so GitHub code scanning and
GitLab show the findings on the source lines. Before code is pushed, `cataphract scan --staged --local` (the
pre-commit hook from `cataphract hook install`) runs the rule, secret and IaC engines on the developer's machine. It
is the same engine package as the server (`packages/engine`), so its fingerprints match the console's.
`integrations/cli/cataphract_check.py` covers vulnerable dependencies.

## Custom rules (Professional)

Administrators can add up to 50 organization rules (`PUT /api/code-rules`): an id, a title, a regular expression, the
file extensions it applies to, a severity, a CWE, a message and a fix. Patterns are validated when saved, run with the
same comment and suppression handling as the built-in rules, and appear as `custom-<id>` findings. Use them for
house rules ("no `requests` call without a timeout", "never import the legacy auth module").

## Limitations

- The rules are pattern-based with file context. They don't build a call graph across files, so a check performed
  in another module can make a finding a false positive. That is why every code finding is potential.
- Data-flow (taint) tracing covers Python, and JavaScript/TypeScript route handlers for Express, Koa and Next.js, up to
  two calls deep across files. JavaScript tracing needs `tree-sitter-language-pack` (part of the server image). Java,
  Kotlin, Go, PHP, Ruby and C# get the rules only.
- Missing-authorization rules compare routes in one file: they need other guarded routes there to notice the odd one
  out. They miss, for example, an admin route that checks sign-in but not the role.
- The labelled corpus behind the quality figures is small and mostly written for this project. It guards against
  regressions; it isn't an estimate of how many flaws Cataphract finds in your code.
- Route-structure rules understand Express-style routers and Flask/FastAPI decorators. Other frameworks get the
  pattern rules only.
- Git-history scanning reads the latest 200 commits of the analysed branch (and at most 8 MB of diff).
