# cataphract: the Cataphract CLI

Find, prove, fix and verify security issues from your terminal, against your organization's Cataphract server.

Status: **phase E of Phase 4** (`PHASE4_CLI_DESIGN.md`). Signing in, projects, server-side and local scanning, the
pre-commit hook, findings, reports, investigation, fixes and verification work today; phase F is the release.
`cataphract --help` always shows what this build supports.

## Install

```
pipx install ./cli          # from a checkout; later: pipx install cataphract
uv tool install ./cli       # alternative
```

Python 3.10 or newer. Dependencies are kept deliberately few: `click`, `httpx`, `keyring` (and `tomli` on 3.10).
For local scanning and the pre-commit hook, add the engine: `pipx install 'cataphract[local]'` (from a checkout:
`pip install ./packages/engine './cli[local]'`).

## Sign in

```
cataphract auth login --server https://cataphract.example.com
```

The CLI prints a link and a code and opens your browser. In the console, check that the code matches your terminal,
choose what this computer may do, and approve. Sign-in happens in the browser, so SSO and MFA apply as usual, and
your password never reaches the CLI.

| Scope | Lets this device | Needs role |
|---|---|---|
| `read` | read projects, findings and reports (always granted) | viewer |
| `scan` | upload code you choose to scan and start analyses | member |
| `remediate` | start investigations, fix jobs and verifications | member |
| `approve` | approve fixes that need a human decision | admin |

A device always acts with your *current* role: if an admin lowers your role or removes you, the device loses that
access on its next request.

```
cataphract auth status      # who, where, which scopes, where the credential is stored
cataphract auth logout      # revoke this device on the server and delete the local credential
cataphract auth logout --all-devices
```

Signed-in devices are listed in the console under **Settings → CLI devices**, where you (or an org admin) can sign
them out.

## Projects and consent

```
cd your-repository
cataphract project init            # link to the org's matching repository, or create a project (admin)
cataphract project status
```

`project init` shows exactly what will be uploaded and records your organization's consent on the server. A file in
the repository can never grant or widen it.

| Consent | What Cataphract receives |
|---|---|
| `none` | Nothing. (Local scanning arrives with the local engine.) |
| `changed` (default for new projects) | Only the files a scan covers: changed or staged files |
| `full` | Every file tracked by git, so cross-file analysis sees the whole project |

Only an admin can create a project or change its consent (`project init --consent full`). Members can link an
existing project. Untracked files are never uploaded, so an untracked `.env` stays on your machine. Uploads are
encrypted at rest and deleted when the analysis finishes (after 7 days at the latest).

`.cataphract.toml` (commit it) holds the project ID, the server, and `exclude` globs that can only narrow uploads:

```toml
server = "https://cataphract.example.com"
project = "repo_0123456789abcdef"
exclude = ["vendor/**", "fixtures/*.sql"]
```

## Scan

```
cataphract scan                  # --changed: everything that differs from the default branch (committed, staged, edited)
cataphract scan --staged         # exactly what `git commit` would record
cataphract scan --full           # every tracked file (needs consent `full`)
cataphract scan --base develop --fail-on medium --format sarif --output results.sarif
```

The CLI builds the snapshot from git, uploads it, waits for the server's analysis and prints the findings in scope.
It exits 1 when a **new** finding is at or above `--fail-on` (default `high`; with `--full`, every finding counts).
`--no-wait` prints the analysis ID and returns. Symlinks, submodules, binary files and files over 1.5 MB are skipped
and listed.

The CLI never lets git run commands a repository configured (fsmonitor, hooks, filters, external diffs, pagers).

## Local scan and pre-commit hook

```
cataphract scan --staged --local          # on this machine only: no server, no sign-in, nothing uploaded
cataphract hook install                   # run that before every commit (fails on high; --fail-on to change)
cataphract hook uninstall
```

`--local` runs the rule, secret and IaC engines from `cataphract-engine`, the same package the server uses, so a
finding has the same fingerprint in your terminal and in the console. It also traces Python data flow, and JavaScript/TypeScript
route handlers when `tree-sitter-language-pack` is installed. It does not run the server's Semgrep rules, git-history secret scan or dependency advisories; run `cataphract scan` for those. Every
finding counts for `--fail-on` (there is no server baseline locally). Add `cataphract: ignore` to a line to accept a
rule or secret finding; `git commit --no-verify` skips the hook once.

The hook never replaces a pre-commit hook it did not install (`--force` does). If the repository uses a hooks manager
(`core.hooksPath`: husky, lefthook), the CLI prints the command to add to it instead.

## Investigate and fix

```
cataphract investigate fnd_3f2a9c          # root cause, data flow, entry point, related locations, recommended fix
cataphract fix fnd_3f2a9c                  # the server writes, tests and reviews a patch; shows it and its risk tier
cataphract fix --job job_... --dry-run     # print the patch
cataphract fix --job job_... --approve     # ask for approval, then apply the patch here
cataphract fix fnd_3f2a9c --revert         # undo a fix this CLI applied
```

The server decides everything: the **risk tier** (the risk of applying the change without a person, not the
finding's severity), whether the fix may be approved and by whom, and whether the patch may be applied.

| Tier | What happens |
|---|---|
| low | Applied automatically, but only where the repository policy is `autonomous`. Needs a deterministic playbook, a small diff and a passing test run in an isolated sandbox. |
| medium | Needs an approval from someone with the approve scope and the repository's approver role (exit 4 until then). |
| high | Guidance only: authentication, authorization, sessions, cryptography, secrets (rotate them), infrastructure network or IAM, protected paths. There is no patch to approve or apply. |

`--approve` only asks for an approval; the server can refuse it, and your organization can allow approvals in the
console only. The CLI applies a patch only with a grant from the server, only on the commit the fix was made for,
and only if every change matches your files exactly. It never uses `git apply` (git would run filters from the
repository's `.gitattributes`). Before changing anything it saves the patch and the original files under
`.git/cataphract/applied/`. `--no-apply` lets the server deliver an approved fix instead (pull request or branch,
per the repository policy).

For a project created by the CLI, investigating or fixing uploads the whole tracked tree, which needs consent `full`.

## Verify

```
cataphract verify fnd_3f2a9c      # exit 0 fixed, 1 still reproducible, 8 inconclusive
```

The server re-checks the finding against your code as it is now:

- With consent `full`, the whole tracked tree is uploaded. When your server has the sandbox runner, the fix's
  regression test also runs there.
- With consent `changed`, only the finding's file is uploaded.
- For linked repositories where nothing may be uploaded, the server checks its copy of the configured branch.

A finding whose data flow can cross files is only confirmed fixed from the whole project. `fixed` closes the finding.
Web findings are retested live against the target.

## Findings and reports

```
cataphract findings                       # this project's open findings, most severe first
cataphract findings --all-projects --severity high --source dep
cataphract finding fnd_3f2a9c             # full detail; a unique prefix is enough
cataphract report --format sarif --output cataphract.sarif
cataphract report --analysis ana_...      # one analysis instead of the open findings
```

## Where credentials live

- **Refresh token:** in your operating system's credential store (Windows Credential Manager, macOS Keychain, or the Secret Service on Linux), keyed by server and profile. Configuration files never contain tokens.
- **No credential store** (headless Linux, containers): the CLI refuses to save a token. Either use `CATAPHRACT_TOKEN`, or log in with `--insecure-file-store` to keep the token in a file only you can read.
- **Refresh rotation:** refresh tokens are single use and rotate on every refresh. If the server sees one twice, it signs the device out, because a copy of the token exists somewhere.
- **Server binding:** a token is only ever sent to the server it was issued by. If a repository's `.cataphract.toml` names a different server, the CLI stops, and nothing is sent until you log in to that server explicitly.

## Automation and CI

Set `CATAPHRACT_TOKEN` to an organization API key (`ctph_…`, created in Settings → API keys) and `CATAPHRACT_SERVER`
to your server. The token is read from the environment and never written to disk. Organization keys can read and
scan (`cataphract scan --fail-on high` gates a pipeline); they cannot create projects, change consent, or approve or
apply fixes.

## Configuration

| Variable / option | Meaning |
|---|---|
| `--server URL` / `CATAPHRACT_SERVER` | Server to use (HTTPS required except for localhost) |
| `--profile NAME` / `CATAPHRACT_PROFILE` | Named server + credential set (default `default`) |
| `CATAPHRACT_TOKEN` | Use this token instead of a login (CI) |
| `CATAPHRACT_CONFIG_DIR` | Where `config.json` lives (default: `%APPDATA%\cataphract`, `~/Library/Application Support/cataphract`, or `$XDG_CONFIG_HOME/cataphract`) |
| `CATAPHRACT_NO_KEYRING=1` | Never use the OS credential store |
| `--json` | Machine-readable output |
| `--debug` | Requests, timings and server request IDs on stderr (never tokens or bodies) |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Findings at or above `--fail-on`, or a verification that still reproduces |
| 2 | Usage error: a bad option, an unknown ID, a rejected snapshot, or a project file naming a server you are not signed in to |
| 3 | Not signed in, or the sign-in expired or was revoked |
| 4 | Denied by the server's policy (role, scope, tier, plan, consent) |
| 5 | Server or network error |
| 6 | Timed out waiting; the operation continues on the server |
| 7 | The project has not consented to the upload this scope needs |
| 8 | Verification inconclusive |

## Development

```
uv pip install -e ./packages/engine -e './cli[local]' pytest
python -m pytest cli/tests packages/engine/tests   # unit tests (CLI, local mode, engine)
cd backend && python -m pytest tests/test_cli_e2e.py tests/test_cli_scan_e2e.py   # the real CLI against the real server, in process
```
