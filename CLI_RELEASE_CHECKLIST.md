# CLI release checklist (Phase 4F)

What `.github/workflows/release.yml` automates, and what needs a person with access to PyPI, GitHub settings and
staging accounts. Tick each item for the first release; later releases need only sections 4 and 5.

## 0. Decide first: where the packages are published

Publishing to **public PyPI** makes both packages, including `cataphract-engine`'s rules and secret signatures,
downloadable and readable by anyone. The design assumed public PyPI (`pipx install cataphract`). If the engine should
stay private, publish to a private index instead (for example a GitHub Packages or Artifactory Python registry), change
the publish jobs' `repository-url`, and tell users to add `--index-url`. Also review `license = "Proprietary"` in both
`pyproject.toml` files before anything goes public.

Build attestations and required reviewers on environments work only on a **public** repository (or on GitHub
Enterprise Cloud). If the repository is private again at release time, remove the attestation step and the reviewer
requirement, or move to Enterprise, before tagging; otherwise the release stops at attestation.

## 1. One-time setup

- [ ] Check the names are free on PyPI and TestPyPI: `cataphract`, `cataphract-engine`.
- [ ] **Trusted publishers** (no tokens anywhere), on both pypi.org and test.pypi.org, for both projects ("pending
      publisher" before the first upload): owner and repository of this repo, workflow `release.yml`, environment
      `pypi` (on test.pypi.org: `testpypi`).
- [x] GitHub → Settings → Environments: `pypi` and `testpypi` exist and require the owner's review; `pypi` deploys
      only from `cli-v*` tags, `testpypi` from those tags or `main` (2026-12-16).
- [x] `cli-v*` tags are protected (ruleset "Protect release tags"): only admins create, move or delete them.

## 2. Rehearsal on TestPyPI

- [ ] Actions → Release CLI → Run workflow → `testpypi`.
- [ ] On Windows, macOS and Linux:
      `pipx install --index-url https://test.pypi.org/simple/ --pip-args="--extra-index-url https://pypi.org/simple/" 'cataphract[local]'`,
      then `cataphract --version`, `cataphract scan --staged --local` in a repository, `cataphract hook install`.
- [ ] Download the `signed` artifact from the run; `gh attestation verify <wheel> --repo <owner>/<repo>`.

## 3. Staging validation with real GitHub and GitLab

Against a staging deployment (production configuration, `CATAPHRACT_ENV=production`), with throwaway repositories:

- [ ] Sandbox runner on its own host with gVisor (`CATAPHRACT_SANDBOX_RUNTIME=runsc`); workers configured with
      `CATAPHRACT_SANDBOX_URL` and the token; `/api/v1/meta` reports `sandbox: true`. From a test in a project, confirm
      outbound network is blocked and the process is not root.
- [ ] GitHub App connected; a repository with a known SQL injection connected in the console.
- [ ] `auth login` (SSO org: also confirm a password-session approval is refused), `project init` links the connected
      repository, `scan --changed` on a feature branch, `findings`, `investigate`.
- [ ] `fix <id>`: tier and reasons shown; `fix --job <id> --approve --no-apply` opens a **draft pull request** on GitHub
      with the patch and the generated regression test.
- [ ] Same on GitLab (project access token, Developer role): a draft merge request.
- [ ] Autonomous mode (Enterprise): a low-risk fix (runner-proven playbook) opens a draft PR by itself; a medium one
      waits.
- [ ] `verify <id>` before merging (still reproducible) and after (fixed; the finding closes in the console).
- [ ] Console: Settings → CLI devices lists the device; signing it out makes the CLI exit 3.
- [ ] Audit log shows device approval, snapshot upload, analysis, approval, apply grant, verification, each with `via`.

## 4. Release

- [ ] Same version in `cli/src/cataphract_cli/__init__.py` and `packages/engine/src/cataphract_engine/__init__.py`;
      CHANGELOG entry; `api_v1.MIN_CLI_VERSION` raised if the server now needs a newer CLI.
- [ ] Dependency locks fresh (two-week cooldown): regenerate `cli/requirements.lock` and `cli/release-tools.lock` with
      the commands in their headers; CI's CLI job must pass on all six OS/Python combinations.
- [ ] `git tag cli-v<version> && git push origin cli-v<version>`; approve the `pypi` environment deployment.

## 5. After the release

- [ ] `pipx install 'cataphract[local]==<version>'` on a clean machine; `cataphract --version`.
- [ ] The GitHub release has the wheels, sdists, `requirements.lock`, the SBOM, `SHA256SUMS` and a `.sigstore.json`
      bundle per file; verify one with `python -m sigstore verify github ... --cert-identity
      https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/cli-v<version>`.
- [ ] Beta: invite design partners; point them at `docs/cli.md`.
