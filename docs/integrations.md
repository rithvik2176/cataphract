# Integrations

## What has been tested against the real service

Everything below is built and has automated tests, but most of it has only met simulated services so far. Treat an
integration marked **not yet** as beta: try it on a test account before you depend on it.

| Integration | Tested with | Real service |
|---|---|---|
| GitHub and GitLab repositories (clone, branches, pull requests) | Local git repositories and simulated APIs | Not yet |
| GitHub Issues, Jira, Linear tickets | Simulated APIs | Not yet |
| GitHub Action | Run on a GitHub-hosted runner in this repository's CI, against the production compose stack: passed, blocked, timed out, cancelled, and a network outage mid-scan | Yes, except pull-request comments |
| GitLab CI template | Its script in the Alpine image it names, on that same runner and stack | Not yet on a GitLab runner |
| AWS accounts | A simulated AWS (moto) | Not yet |
| Slack, Discord, Teams and signed webhooks | Message format and delivery tests | Not yet |
| E-mail (SMTP) | A local test mail server | Not yet with an e-mail provider |
| Single sign-on (OIDC) | Tokens signed by the tests | Not yet with an identity provider |
| AI features (patch writing, reasoning) | A simulated model | Not yet |
| Stripe, Razorpay | Signed test events and simulated APIs | Not yet |
| Nuclei templates | A stand-in program | Not yet |
| NVD version lookups | Recorded replies | Not yet |
| Browser testing (Chromium) | Real Chromium against local applications | Yes |

## When a service is down or busy

Cataphract tries a read up to three times when the service doesn't answer, is busy (429) or has an internal error, and
waits as long as the service asks, up to 20 seconds. Creating something (a ticket, a pull request, a payment) is sent
once, because the service may have acted before the connection broke. If that fails, check there before trying again.

When a vulnerability database can't be reached, the check that needed it is shown as not completed, and findings it
reported earlier are not closed as fixed.

## API keys

Organization API keys let pipelines use Cataphract without a browser session. Creating them needs Enterprise
(`platform.cicd`) and the `admin` role: **Settings → API keys**, or `POST /api/org/api-keys` with a `name`.

- The key looks like `ctph_<16 hex>_<secret>` and is shown **once**. Only a hash is stored.
- Send it as `Authorization: Bearer ctph_...`. Bearer requests don't need the CSRF header.
- A key acts as a `member` of its organization, but **only** on this allow-list. Every other endpoint refuses it:

| Allowed | |
|---|---|
| `POST /api/scans` | Start a scan |
| `GET /api/scans`, `GET /api/scans/{id}` | Read scans |
| `GET /api/scans/{id}/report.{json,sarif,html,csv}` | Reports |
| `GET /api/ci/scans/{id}/gate` | The CI gate |
| `GET /api/org/billing` | Plan and credits |

- Keys stop working if the plan loses CI/CD, and can be revoked at any time (`DELETE /api/org/api-keys/{id}`). Key
  creation and revocation are audited, and actions taken with a key are recorded under the admin who created it.

## The CI/CD gate

`GET /api/ci/scans/{id}/gate?fail_on=high` evaluates a scan for a pipeline. `fail_on` is `critical`, `high`, `medium`,
`low` or `info`.

```json
{"scan_id": "...", "status": "completed", "done": true, "passed": false, "fail_on": "high",
 "counts": {"critical": 1, "high": 2, "medium": 4, "low": 3, "info": 1},
 "blocking": [{"id": "...", "severity": "critical", "title": "SQL injection", "url": "https://...", "status": "confirmed"}],
 "sarif_url": "/api/scans/.../report.sarif"}
```

- `done` is true once the scan finished (completed, failed or cancelled). Poll until then.
- `passed` is true only if the scan **completed** and no confirmed or potential finding is at or above `fail_on`. A
  failed or cancelled scan never passes.
- The GitHub Action and the GitLab template ride out a brief outage. Reads are retried, and the job fails only after
  Cataphract has been unreachable for about five minutes, or when the scan runs past its time limit. Starting a scan
  is retried only when the request can't have reached Cataphract (no connection, or the proxy answering 502, 503 or
  504), so a retry never starts a second scan.

### GitHub Actions

Copy `integrations/github-action/` into your repository (or reference it from a repository you control), store the key
as a secret, and scan a deployed environment:

```yaml
jobs:
  security:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write, pull-requests: write }
    steps:
      - uses: actions/checkout@v4
      - id: cataphract
        uses: ./.github/actions/cataphract      # where you placed action.yml
        with:
          api-url: https://cataphract.example.com
          api-key: ${{ secrets.CATAPHRACT_API_KEY }}
          target: https://staging.example.com
          profile: advanced        # basic | advanced | authenticated
          fail-on: high            # critical | high | medium | low | info
          timeout-minutes: 30
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: cataphract.sarif }
```

Outputs: `scan-id` and `passed`. Blocking findings appear as error annotations; the SARIF file feeds GitHub code
scanning.

**Pull-request comments.** When the workflow runs on a pull request, the action posts the result as a comment, and
edits that same comment on later runs instead of adding new ones. The comment shows the open findings by severity
and what's **new since the previous scan** of the same environment (and how many are no longer found), so reviewers
see what this change introduced. It needs `pull-requests: write`; set `pr-comment: false` to turn it off. Finding
titles come from the scanned site, so the comment escapes them: they can't add links or formatting, or @mention
anyone. The gate response carries the comment as `comment_markdown`, plus `new`, `resolved` and
`baseline_scan_id`, if you want to post it from another CI system.

## Pre-commit hook and CLI

The Cataphract CLI scans staged changes on your machine with the same engine the server uses (rules for every
supported language, secrets and IaC), so a finding has the same fingerprint locally and in the console. It needs no
account and sends nothing anywhere:

```
pipx install 'cataphract[local]'
cataphract hook install              # git pre-commit hook: cataphract scan --staged --local
cataphract scan --staged --local     # the same check by hand; --format sarif|json, --fail-on SEV
```

The hook blocks the commit when a finding is at or above `--fail-on` (default `high`); `git commit --no-verify` skips
it once and `cataphract hook uninstall` removes it. It never replaces a hook it did not install, and in repositories
that use a hooks manager (`core.hooksPath`, for example husky or lefthook) it prints the command to add there. Add
`cataphract: ignore` to a line to accept a rule or secret finding. Taint analysis, git-history secrets and dependency
advisories need the server: `cataphract scan` (see `cli/README.md`).

### Dependency check (`cataphract_check.py`)

`integrations/cli/cataphract_check.py` remains for checking lockfiles before commit, which the local engine does not
do yet: `requirements*.txt`, `package-lock.json`, `poetry.lock`, `Pipfile.lock` and `Cargo.lock` are checked against
OSV, with the version to upgrade to. Only package names and versions are sent; if OSV can't be reached, the commit
isn't blocked. Its `secrets` command now uses the shared engine (install `cataphract-engine`, or run it from a
Cataphract checkout), so its secret signatures are the server's.

```
python cataphract_check.py deps requirements.txt
python cataphract_check.py secrets --all-files     # needs cataphract-engine
```

For the pre-commit framework, see `integrations/cli/pre-commit-config.example.yaml`.

### GitLab CI

Copy `integrations/gitlab/cataphract.gitlab-ci.yml` into your repository and include it:

```yaml
include:
  - local: ci/cataphract.gitlab-ci.yml
```

Set CI/CD variables `CATAPHRACT_URL`, `CATAPHRACT_API_KEY` (masked) and `CATAPHRACT_TARGET`; optionally
`CATAPHRACT_FAIL_ON` (default `high`), `CATAPHRACT_PROFILE` (default `advanced`) and `CATAPHRACT_TIMEOUT_MIN` (default
30). The job fails when the gate fails and keeps the SARIF report as an artifact.

### Any other CI

```bash
AUTH="Authorization: Bearer $CATAPHRACT_API_KEY"
SCAN=$(curl -fsS -H "$AUTH" -H 'Content-Type: application/json' -X POST "$URL/api/scans" \
       -d '{"target":"https://staging.example.com","authorized":true,"profile":"advanced"}' | jq -r .id)
until [ "$(curl -fsS -H "$AUTH" "$URL/api/ci/scans/$SCAN/gate?fail_on=high" | jq -r .done)" = true ]; do sleep 15; done
curl -fsS -H "$AUTH" "$URL/api/ci/scans/$SCAN/gate?fail_on=high" | jq -e .passed
```

Scanning from CI still requires that you're authorized to test the target; `"authorized": true` is your attestation and
is recorded in the audit log.

## Ticketing

Professional and above (`platform.ticketing`). Connect a tracker under **Settings → Ticketing**
(`POST /api/ticketing/integrations`, admin):

| `provider` | `config` | `token` |
|---|---|---|
| `github` | `{"repo": "owner/name"}` | A token that can create issues in that repository |
| `jira` | `{"base_url": "https://your-site.atlassian.net", "project": "SEC", "email": "you@example.com", "issue_type": "Bug"}` | A Jira API token for that e-mail |
| `linear` | `{"team_id": "..."}` | A Linear API key |

Tokens are encrypted at rest; the Jira site URL is checked against the SSRF policy on every call.

Create a ticket from a finding (`POST /api/tickets` with `integration_id`, `scan_id`, `finding_id`). There's at most one
open ticket per finding per tracker. Ticket status syncs back every 15 minutes; `GET /api/findings/{fingerprint}/tickets`
lists them. A ticket closed as done **doesn't** mark the finding fixed. Only a retest does.

## Alert webhooks

Signed webhooks, Slack, Discord, Teams and e-mail channels are covered in
[Monitoring → Alert channels](attack-surface-and-monitoring.md#alert-channels), including how to verify signatures.

## Single sign-on (OIDC)

Enterprise (`platform.sso`). Built on standard OpenID Connect, so it is meant for Okta, Microsoft Entra ID, Google,
Auth0, Keycloak and similar providers. It has [not yet been tried with a real one](#what-has-been-tested-against-the-real-service):
check sign-in with a test user before you enforce it.

1. Register Cataphract with your IdP as a confidential web client with redirect URI
   `https://<your Cataphract>/auth/sso/callback`.
2. Verify your e-mail domains under Attack surface. SSO can only admit users from domains your organization has
   verified, and a domain can belong to one organization only.
3. Configure **Settings → Single sign-on** (`PUT /api/org/sso`): `issuer`, `client_id`, `client_secret`, `domains`,
   `default_role` (`viewer` or `member`), `enabled`, and optionally `enforce`.

- The flow is authorization code with PKCE (S256), a single-use nonce, and `state` bound to the browser. ID tokens are
  verified against the IdP's keys with asymmetric algorithms only, and must carry the right issuer, audience, expiry and
  `email_verified`.
- New users are created on first sign-in as `viewer` or `member`, never higher.
- **Enforce SSO:** password sessions into the organization stop working immediately. Owners keep password access as a
  break-glass. A sign-in through one organization's IdP never grants access to another organization.
- The client secret is encrypted and never returned to the browser.

Users start SSO from the sign-in page with their work e-mail (`POST /api/auth/sso/start`).
