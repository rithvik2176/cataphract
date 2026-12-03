# Prioritization, posture and compliance

## Threat-intelligence prioritization

Every open finding gets a **0–100 priority score** and a **tier**: **P1** fix now, **P2** fix soon, **P3** plan, **P4**
backlog. The score combines what Cataphract proved with what attackers are exploiting right now:

| Signal | Effect |
|---|---|
| CVSS | Base, weighted by evidence (confirmed or potential) and confidence |
| CISA KEV (known exploited) | +30, and any KEV match is P1; +5 more for known ransomware use |
| FIRST EPSS (exploit probability, next 30 days) | Up to +25 |
| Exploitability proven by Cataphract's own test | +10 |
| CWE Top 25 weakness | +4 |
| Vulnerable dependency never imported | ×0.75 |

Every point comes with a written reason, so the ranking can be audited. Stored scans are **re-scored against current
feeds every time they're opened**: a CVE that enters KEV after your scan immediately raises that finding to P1, and
channels subscribed to the `exploited` event are alerted.

Feeds are cached centrally (KEV refreshed every 12 hours by default, EPSS cached 24 hours, OSV per query). A feed outage
never fails a scan; cached data is used and the error shows on the Threat intel page.

| Endpoint | |
|---|---|
| `GET /api/intel/status` | Feed freshness and errors |
| `GET /api/intel/overview` | Your highest-priority findings across scans and repositories |
| `GET /api/intel/cve/{cve}` | KEV status, EPSS and which of your targets and repositories are affected |

## Dependency scanning

Repositories → **Dependencies** (`POST /api/repos/{id}/dependencies`, every plan including Free) scans lockfiles and
manifests: `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `package-lock.json`, `yarn.lock`, `go.mod`,
`Cargo.lock`, `Gemfile.lock`, `composer.lock`, Maven `pom.xml` (with `${property}` versions resolved; test, provided and
parent-managed dependencies are skipped), `gradle.lockfile`, NuGet `packages.lock.json` and `.csproj` `PackageReference`
entries (when no lock file sits next to the project).

- Exact versions are matched against OSV. Each vulnerable package is reported with the file and line that declares it.
- The **upgrade target** is the lowest version that fixes every advisory, not just the first.
- Packages are labelled direct or transitive; unpinned requirements are listed because they can't be matched exactly.
- For direct Python and npm dependencies, Cataphract checks whether the package is imported anywhere (a labelled
  heuristic that lowers priority when it isn't).
- Export as CycloneDX 1.5 JSON: `GET /api/intel/dependency-scans/{id}/sbom.json`. It lists every package found, with its
  licence, and the advisories affecting each.

## Container images

**Containers** (`POST /api/intel/image-scans` with `{"image": "nginx:1.25"}`, every plan including Free) scans a
public container image without running it:

- The image is pulled layer by layer straight from its registry (Docker Hub, GitHub Container Registry, or any
  registry that allows anonymous pulls). Layers are applied in order, so a package removed in a later layer isn't
  reported. Multi-platform images use the linux/amd64 variant.
- **OS packages:** Debian and Ubuntu (dpkg, matched by source package) and Alpine (apk, matched by origin).
  RPM-based images (RHEL, Fedora, Amazon Linux) are reported as "OS packages not assessed", never as clean.
- **Language packages inside the image:** Python (`site-packages`) and npm (`node_modules`).
- Matches use OSV with the same KEV/EPSS priority as dependency scans, and each finding shows the version to upgrade to.
- **Limits:** public images only; the compressed image must be under `CATAPHRACT_IMAGE_MAX_MB` (1500 by default);
  the registry must pass the same network policy as scan targets. Each image scan counts as one web scan.

## Licence risk

Every dependency scan (every plan including Free, `web.license_risk`) also records each package's licence and flags the ones
that need a decision:

| Category | Examples | Flagged as | Why |
|---|---|---|---|
| Network copyleft | AGPL, SSPL, OSL | high | Running it in a web service may require releasing your source |
| Non-commercial / source-available | CC-BY-NC, BUSL, Elastic, Commons Clause | high | Commercial or as-a-service use is restricted |
| Strong copyleft | GPL | medium | Distributing your software may require releasing it under the GPL |
| Unknown or non-standard | none declared, custom terms | low | No rights are granted without a licence; custom terms need reading |
| Weak copyleft | LGPL, MPL, EPL | info | Changes to the package itself must be shared |
| Permissive, public domain | MIT, Apache-2.0, BSD, ISC, Unlicense, CC0 | not flagged | |

SPDX expressions are read the way the law reads them: `MIT OR GPL-3.0` lets you choose MIT (permissive), while
`MIT AND GPL-2.0` means both apply (GPL). Licences come from the lockfile where it records them (`package-lock.json`,
`composer.lock`), otherwise from [deps.dev](https://deps.dev) for npm, PyPI, Go, Cargo, Maven and NuGet, cached for 30
days. Only package names and versions are sent. Operators can point `CATAPHRACT_DEPSDEV_API` elsewhere or set
`CATAPHRACT_LICENSES=0` to use lockfile licences only. This is guidance for your legal review, not legal advice.

## The posture score

`GET /api/posture` gives one number per organization, plus one per **lens**: Web, API, Cloud, AI and Identity &
access, each 0–100.

For every **open** finding in the **latest** completed assessment of each asset:

```
risk = severity weight × exploitability × confidence × exposure
  severity weight   critical 10 · high 6 · medium 3 · low 1 · info 0
  exploitability    P1 1.6 · P2 1.3 · P3 1.0 · P4 0.8; ×1.25 more if re-exploited in a proven attack path
  confidence        confirmed 1.0 · potential 0.6
  exposure          publicly reachable cloud resource 1.2, otherwise 1.0

asset score = 100 × e^(−Σrisk / 40)        one confirmed critical ≈ 78, five ≈ 29
lens score  = assets' scores averaged, weighted by business importance (low 0.6 · medium 1 · high 1.3 · critical 1.6)
overall     = lens scores averaged, weighted by asset count
```

Findings verified fixed by a retest, or risk-accepted in monitoring, don't count. The score can't be gamed by scanning
more: only the latest assessment per asset counts, duplicates collapse by fingerprint, and the curve saturates. Only
fixing (and verifying) moves it. A daily history gives the 90-day trend. Weights can be tuned by a platform operator.

Set an asset's business importance with `PUT /api/assets/{id}`.

## The attack graph

`GET /api/graph` returns one graph of assets, weaknesses, cloud resources and attack paths across all divisions,
rebuilt from your latest results on every request. With Professional (`platform.cross_domain_paths`), it also links
**across** divisions, but only on hard facts, never on name similarity:

| Link | Made when |
|---|---|
| `hosted_on` | A web app, API or AI app resolved (at scan time) to the public IP of an EC2 instance in a connected AWS account |
| `same_host` | An AI application and a website share a host name |
| `credential_for` | An AWS access key was harvested during attack-path validation, in an organization with a connected AWS account. Always **inferred**: Cataphract never uses a harvested key to check which account it belongs to |

Cross-domain attack paths then chain, for example, an SSRF on a web app hosted on an instance with that instance's
cloud path (metadata service → instance role → what the role can reach). The metadata step is inferred unless
attack-path validation proved metadata access. Every edge carries its evidence or is marked inferred with the reason.

## Compliance evidence

`GET /api/compliance/{framework}` (Professional, `platform.compliance`) maps your technical results onto a framework's
controls:

| `framework` | Framework |
|---|---|
| `soc2` | SOC 2 (Trust Services Criteria) |
| `iso` | ISO/IEC 27001:2022 Annex A |
| `pci` | PCI DSS v4.0 |
| `gdpr` | GDPR (technical measures, Art. 25 and 32) |
| `asvs` | OWASP ASVS 4.0 |
| `owasp` | OWASP Top 10:2025 |

Each control is **issues found** (with the findings), **tested, no open issues** (with the tests that ran), or **not
assessed**. A control is never shown as passing without a test that ran. `?fmt=html` exports the evidence pack.

This is technical evidence for an auditor, not a certification or an attestation of compliance, and every view says
so.
