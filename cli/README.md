# cataphract: the Cataphract CLI

Find, prove, fix and verify security issues from your terminal, against your organization's Cataphract server.

Status: **phase A of Phase 4** (`PHASE4_CLI_DESIGN.md`). Signing in works today; projects, scanning, findings,
remediation and verification arrive in phases B to E. `cataphract --help` always shows what this build supports.

## Install

```
pipx install ./cli          # from a checkout; later: pipx install cataphract
uv tool install ./cli       # alternative
```

Python 3.10 or newer. Dependencies are kept deliberately few: `click`, `httpx`, `keyring` (and `tomli` on 3.10).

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

## Where credentials live

- **Refresh token:** in your operating system's credential store (Windows Credential Manager, macOS Keychain, or the Secret Service on Linux), keyed by server and profile. Configuration files never contain tokens.
- **No credential store** (headless Linux, containers): the CLI refuses to save a token. Either use `CATAPHRACT_TOKEN`, or log in with `--insecure-file-store` to keep the token in a file only you can read.
- **Refresh rotation:** refresh tokens are single use and rotate on every refresh. If the server sees one twice, it signs the device out, because a copy of the token exists somewhere.
- **Server binding:** a token is only ever sent to the server it was issued by. If a repository's `.cataphract.toml` names a different server, the CLI stops, and nothing is sent until you log in to that server explicitly.

## Automation and CI

Set `CATAPHRACT_TOKEN` to an organization API key (`ctph_…`, created in Settings → API keys) and `CATAPHRACT_SERVER`
to your server. The token is read from the environment and never written to disk. Organization keys can read; they can
never approve or apply fixes.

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
| 2 | Usage error (including a project file naming a server you are not signed in to) |
| 3 | Not signed in, or the sign-in expired or was revoked |
| 4 | Denied by the server's policy (role, scope, tier, plan, consent) |
| 5 | Server or network error |
| 6 | Timed out waiting; the operation continues on the server |
| 7 | The project has not consented to the upload this scope needs |
| 8 | Verification inconclusive |

## Development

```
uv pip install -e ./cli pytest
python -m pytest cli/tests                     # unit tests
cd backend && python -m pytest tests/test_cli_e2e.py   # the real CLI against the real server, in process
```
