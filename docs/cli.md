# Developer CLI

`cataphract` brings Cataphract to the terminal: scan your changes before you push, read findings, investigate them,
get fixes written, tested and reviewed for you, and check they really are fixed. Everything it does goes through your
organization's server and follows its rules; nothing in the CLI can skip an approval.

```
pipx install 'cataphract[local]'          # Python 3.10+; [local] adds the on-machine scanner and pre-commit hook
cataphract auth login --server https://cataphract.example.com
cd your-repository && cataphract project init
cataphract scan
```

## Sign in

`auth login` prints a code and opens the console, where you confirm the code matches and choose what this computer may
do. Sign-in happens in your browser, so SSO and MFA apply and your password never reaches the CLI.

| Scope | Lets this device | Needs role |
|---|---|---|
| read | read projects, findings and reports (always granted) | viewer |
| scan | upload code you choose and start analyses | member |
| remediate | investigate, fix and verify | member |
| approve | approve fixes that need a person's decision | admin (and the repository's approver role) |

A device always acts with your current role: if your role is lowered, or you are removed, it loses that access on its
next request. Signed-in devices are listed in **Settings → CLI devices**, where you or an admin can sign them out.
`auth status` shows who you are and what this device may do; `auth logout` signs it out on the server and deletes the
local credential.

## Projects and consent

`project init` links the repository to your organization's matching repository, or creates a project (admins). It
shows exactly what will be uploaded and records your organization's consent on the server:

- `none`: nothing is uploaded; use the local scan.
- `changed`: only the files a scan covers.
- `full`: every file git tracks. Fixing and verifying need the whole project.

A file in the repository can never grant or widen consent. Untracked files are never uploaded.

## Scan

| Command | What it does |
|---|---|
| `cataphract scan` | Files changed since the default branch; fails (exit 1) on new findings at or above `--fail-on` (default `high`) |
| `cataphract scan --staged` | Exactly what `git commit` would record |
| `cataphract scan --full` | Every tracked file (consent `full`) |
| `cataphract scan --staged --local` | On this machine only: rules, secrets, infrastructure checks, Python and JavaScript data flow and assessments; nothing uploaded, no sign-in |
| `cataphract scan --local --org-sanitizers` | The same, also applying the sanitizers your organization accepted (fetches their names; needs sign-in) |
| `cataphract hook install` | A git pre-commit hook running the local scan |

`--format sarif --output results.sarif` feeds code-scanning dashboards. The local scan uses the same engine as the
server, so a finding has the same fingerprint in both places. It traces Python and JavaScript/TypeScript data flow
(route handlers for Express, Koa and Next.js) and assesses each finding
(the table shows its exploitability) over the files it scans; a `--full` scan sees the whole repository, so only it can
conclude that nothing calls a function. SARIF results carry `exploitability`, `reachability` and, from the server,
`priorityScore` and `tier`. The server adds Semgrep rules, git-history secrets and dependency advisories.

JavaScript tracing needs the parser that `[local]` installs, which has builds for Windows, macOS 10.12 or newer and
Linux with glibc 2.34 or newer (Ubuntu 22.04, Debian 12, RHEL 9 and later). On older Linux, install the CLI and engine
without it (`pip install cataphract cataphract-engine PyYAML`): the scan then prints `not checked: JavaScript/TypeScript
data flow`, and the JSON output lists it under `not_checked`, so a missing check never looks like a clean result.

## Findings, investigation, fixes and verification

```
cataphract findings                      # this project's open findings, most severe first
cataphract finding fnd_3f2a9c            # detail; a unique prefix is enough
cataphract finding fnd_3f2a9c --evidence # plus the evidence its assessment rests on
cataphract findings --exploitability likely,proven   # only findings judged this exploitable
cataphract findings --sort priority      # highest risk first: the P1–P4 tier and score
cataphract paths                         # attack paths: how this project's weaknesses combine
cataphract paths ap-3f2a9c41d0           # one path, step by step, with what is proven and what is inferred
cataphract investigate fnd_3f2a9c        # root cause, data flow, entry point, related code, recommended fix
cataphract fix fnd_3f2a9c                # a patch, written, tested and reviewed on the server
cataphract verify fnd_3f2a9c             # exit 0 fixed, 1 still reproducible, 8 inconclusive
```

Code findings are **assessed** when they are analysed (Essential plans and up). `cataphract finding` then shows an
Assessment block:
- **reachability:** whether a deployed entry point runs the code, publicly or behind a login, with the guards;
- **exploitability:** `proven`, `likely`, `possible`, `theoretical` or `unknown`, naming the decision-table row that
  produced it;
- **confidence:** detection (is the weakness really there?) and assessment (how complete was the evidence?);
- **why:** a short explanation that cites the evidence.

With `--evidence` it also lists each piece of evidence (entry point, source, data-flow steps, sink) with its location,
plus the assumptions made and the information that is missing. Assessments never hide or close a finding. `theoretical`
needs positive evidence, such as a proof that nothing calls the code.

Every open finding has a **priority** tier, P1 (fix now) to P4. It combines severity with the exploitability, the
exposure and the detection confidence of the assessment, the threat feeds (CISA KEV, EPSS) and attack paths, and lists
each factor's contribution. A finding on the KEV list is always P1, and one a runtime test proved is never below P2.

**Attack paths** (Professional plans and up) show how weaknesses combine: from an entry point, through what each
weakness gives an attacker (reading files, running code, forging a session), to a database, a secret, an admin function
or the host. Each step either cites evidence or says why it is inferred. A path is `proven` only when every step was
proven at runtime; until then it is a hypothesis, and a hypothesis is never rated critical.

When an owner or admin links a web asset to the repositories that serve it (console, or
`PUT /api/v1/assets/{id}/repositories`), a confirmed web finding is matched to its code by route and parameter. The
code finding then counts as proven, and the web finding joins the project's attack paths. Without that link, nothing is
correlated.

Every fix gets a **risk tier**, decided by the server: the risk of applying it without a person, not the finding's
severity.

| Tier | What happens |
|---|---|
| low | applied automatically, only where the repository policy is `autonomous`; needs a deterministic fix, a small change and tests passing on the isolated sandbox runner |
| medium | someone with the approve scope and the repository's approver role approves it (`fix --approve`, or the console) |
| high | guidance only: authentication, authorization, sessions, cryptography, secrets (rotate them), infrastructure network or permission changes, protected paths. No patch exists to approve or apply |

The CLI applies a patch only with a grant from the server, only on the commit it was made for, and only if every change
matches your files exactly. It keeps the patch and your original files under `.git/cataphract/applied/`;
`fix <finding> --revert` undoes it. `--no-apply` lets the server deliver an approved fix as a pull request or branch.

## Automation and CI

Set `CATAPHRACT_SERVER` and `CATAPHRACT_TOKEN` to an organization API key (Settings → API keys). Keys can read and scan,
so `cataphract scan --fail-on high` gates a pipeline; they can never approve or apply fixes, create projects or change
consent.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | findings at or above `--fail-on`, or a verification that still reproduces |
| 2 | usage error (an option, an ID, a rejected upload, a project file naming another server) |
| 3 | not signed in, or the sign-in expired or was revoked |
| 4 | refused by the server's policy (role, scope, risk tier, plan, approval required) |
| 5 | server or network error |
| 6 | timed out waiting; the work continues on the server |
| 7 | the project's consent does not allow the upload |
| 8 | verification inconclusive |

## Security model (summary)

The full threat model is in `PHASE4_CLI_DESIGN.md` (section 10). In short:

- **Credentials:** short-lived access tokens and rotating refresh tokens, stored in the operating system's credential
  store. They are hashed on the server, and a refresh token used twice signs the device out. A token is only ever sent
  to the server that issued it: a repository's `.cataphract.toml` naming another server stops the CLI.
- **Your code:** uploads need recorded consent and only include what the scope needs. They're checked on arrival (no
  links, no paths outside the project, size limits), encrypted at rest, and deleted after analysis (7 days at most).
  Secrets in findings are masked.
- **Hostile repositories:** the CLI never lets git run commands a repository configures (hooks, filters, fsmonitor,
  external diffs, pagers). It never asks git to read your working tree, and it applies patches itself instead of
  through `git apply`.
- **Decisions:** tiers, approvals and apply grants are decided and recorded on the server, with who acted and through
  which device. Organization keys can never approve, and high-risk fixes cannot be approved anywhere.
- **Test execution:** repository tests run on the separate sandbox runner (no network for test code, not root,
  resource limits, gVisor). Workers never run them.

## Verify a download

Each release on GitHub carries the packages, a CycloneDX SBOM, `SHA256SUMS`, a Sigstore signature for each file and a
build-provenance attestation:

```
gh attestation verify cataphract-<version>-py3-none-any.whl --repo <owner>/<repo>
python -m sigstore verify github cataphract-<version>-py3-none-any.whl \
  --cert-identity https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/cli-v<version>
```

For a hash-pinned install, use the release's `requirements.lock`: `pip install --require-hashes -r requirements.lock`,
then the wheels with `--no-deps`.
