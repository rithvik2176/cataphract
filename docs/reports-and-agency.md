# Reports, agencies and white-label

## Scan reports

`GET /api/scans/{id}/report.{format}` (add `?download=1` to get an attachment):

| Format | For |
|---|---|
| `html` | People: a self-contained report with summary, findings, evidence and remediation. Served with a locked-down CSP |
| `json` | Machines: the full scan document |
| `csv` | Spreadsheets and trackers: one row per finding (ID, OWASP category, check, title, severity, CVSS, status, confidence, URL, parameter and more) |
| `sarif` | Code-scanning tools: SARIF 2.1.0, for example GitHub code scanning (see [Integrations](integrations.md)) |

Reports include only your organization's own results. Evidence secrets are masked, and authentication headers you
supplied are redacted.

## Executive summary

`GET /api/reports/executive` (Professional and above, `platform.executive_reports`), or **Download executive summary**
on the Posture page, produces a management summary built only from your own results:

- the overall posture score, the per-lens scores and the trend;
- what needs attention: open criticals, confirmed high-impact issues, fixes verified on live systems, fixes in the last
  30 days;
- the top business risks (confirmed critical and high findings from the latest assessment of each asset), with impact;
- how an attacker could combine them (attack paths);
- recommended next actions, derived from your actual state. For example, if you have no monitors it recommends
  scheduling monitoring, and if you have proven paths it recommends breaking their first step.

`?fmt=html` returns a printable HTML file; the default is JSON. Every summary states that findings come from
automated, authorized, non-destructive testing and that it is not a certification.

## White-label branding

With Enterprise (`platform.white_label`), an organization's reports carry its own brand instead of Cataphract's:

| Field | |
|---|---|
| `name` | Brand name (required, up to 80 characters) |
| `color` | Accent colour as `#rrggbb` |
| `footer` | Report footer, up to 300 characters, e.g. "Prepared by Acme Security · security@acme.example" |

Set it with `PUT /api/org/branding` (admin) or the Clients page. It appears on scan HTML reports and executive
summaries. All three fields are HTML-escaped. `GET /api/org/branding` shows your own branding, the branding in effect
and, for a client organization, its agency.

## Agency mode

With Enterprise (`platform.agency`), a security consultancy or MSP can manage its clients from one place.

- **Create a client** (`POST /api/agency/clients`, admin, or **Clients → Add client**). Each client is a normal,
  fully separate organization with its own assets, scans, members and **its own subscription and billing**. Data never
  mixes between clients.
- **You become the client's owner**, so the organization switcher moves between clients, and you can invite the
  client's own team as members.
- **The Clients page** (`GET /api/agency/clients`) lists every client with posture score, open criticals, asset count,
  plan and last scan. Clients you have no membership in show as "no access".
- **Branding is inherited:** client organizations use the agency's branding on their reports while the agency holds
  white-label.
- A client organization can't create clients of its own. An agency can have up to 200 clients.
