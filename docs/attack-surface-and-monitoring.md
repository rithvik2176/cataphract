# Attack surface and monitoring

## Attack surface management

Attack surface management finds what you have exposed under a domain: subdomains, services, certificates and forgotten
hosts. Plan: Essential and above (`web.asm_discovery`).

### 1. Prove you own the domain

Add the domain (`POST /api/asm/domains`, admin). Nothing under it is enumerated or probed until ownership is verified
in one of two ways:

- a DNS TXT record at `_cataphract-challenge.<domain>` containing the token shown;
- a file at `https://<domain>/.well-known/cataphract-verification.txt` containing the token.

Then call `POST /api/asm/domains/{id}/verify`. A verified domain belongs to one organization only.

### 2. Discovery

Run on demand (`POST /api/asm/domains/{id}/discover`) or on a schedule (`interval_hours`, default 24, 0 = manual only).

- **Names:** Certificate Transparency (crt.sh, which receives only the verified domain name), a DNS wordlist, TLS
  certificate SANs, and seeds you add. Each source can be switched off (`use_ct`, `use_wordlist`).
- **Resolution:** A/AAAA/CNAME. Every IP must pass the SSRF policy; private ones are recorded, never probed.
- **Probing:** TCP-connect probes only, on a bounded port list you can change (`ports`). CDN-fronted hosts are probed
  on web ports only, since the CDN's IPs aren't yours.
- **Fingerprinting:** HTTP and TLS (status, title, server, technology, certificate expiry and trust, SANs).

### Risk signals

- exposed databases and admin APIs (Redis, Elasticsearch, MongoDB, the Docker API and others);
- RDP, VNC, SMB, FTP and Telnet;
- **subdomain-takeover candidates**: dangling CNAMEs to S3, GitHub Pages, Heroku, Azure, Netlify and others;
- internet-reachable non-production hosts (staging, dev, test);
- HTTP without a redirect to HTTPS;
- exposed ops tooling (Jenkins, Grafana, Kibana and similar);
- expired, expiring or untrusted certificates.

Each run is compared with the inventory: new, returned and gone hosts, plus new risks, alert through your channels. Any
discovered web asset can be handed to a full scan in one click. `GET /api/asm/domains/{id}` returns the inventory
(`include_gone=true` to include hosts that disappeared).

## Continuous monitoring

A **monitor** re-scans a target on a schedule and tracks each finding across runs by its stable fingerprint.

`POST /api/monitoring/monitors` (admin):

| Field | Default | Meaning |
|---|---|---|
| `name`, `target` | required | |
| `interval_minutes` | 1440 | 15–10080, and at least your plan's minimum (Essential: weekly, Professional: hourly, Enterprise: 15 minutes) |
| `config` | | A [scan configuration](web-and-api-security.md#scan-configuration). Form submission is always off for scheduled scans |
| `alert_min_severity` | `high` | |
| `channel_ids` | [] | Where alerts go |
| `authorized` | false | Must be `true`: you're authorized to test this target **on a recurring basis** |
| `run_now` | true | Run the first scan immediately |

### Finding lifecycle

| State | Meaning |
|---|---|
| **new** | First time observed |
| **persisting** | Still present |
| **fixed** | Not observed by a *completed* run in which the reporting module ran. If coverage was incomplete, the finding stays open as *unverified*; it is never silently marked fixed |
| **regressed** | Was fixed and came back (reopen count tracked) |
| **accepted** | Risk accepted by an admin with a reason and an expiry of 1–365 days (`POST /api/monitoring/monitors/{id}/findings/{fp}/accept`). No alerts until it expires, then it reopens. `.../reopen` ends it early |

The monitoring dashboard (`GET /api/monitoring/overview`) shows open findings by severity, new and fixed in the last 7
days, mean time to fix, a risk trend per monitor, run-by-run diffs and the lifecycle table. Each open finding links to
*Investigate & fix*.

## Alert channels

`POST /api/monitoring/channels` (admin) with `kind`, `name`, `url` (or recipients for e-mail), `min_severity` and
`events`.

| Kind | Notes |
|---|---|
| `webhook` | Signed JSON (below). The signing secret is shown once |
| `slack` | Slack incoming-webhook URL |
| `discord` | Discord webhook URL (Discord hosts only) |
| `teams` | Microsoft Teams incoming-webhook URL (Microsoft hosts only) |
| `email` | Up to 10 recipients, comma-separated in `url`. Needs the instance's SMTP settings. Bodies contain titles, severities and locations, never evidence |

**Events:** `new`, `regressed`, `fixed`, `failed` (a run failed) and `exploited` (a CVE affecting your targets or
repositories was just added to CISA's Known Exploited Vulnerabilities list). Each channel filters by minimum severity
and event. `POST /api/monitoring/channels/{id}/test` sends a test message; `GET /api/monitoring/deliveries` shows
delivery history.

Channel URLs and recipients are encrypted at rest. Delivery goes through the SSRF-safe client, with up to 3 attempts on
network errors, HTTP 5xx and 429.

### Verifying signed webhooks

Webhook deliveries carry:

| Header | |
|---|---|
| `X-Cataphract-Event` | The event name |
| `X-Cataphract-Timestamp` | Unix time of sending |
| `X-Cataphract-Delivery` | Unique delivery ID (use it to de-duplicate retries) |
| `X-Cataphract-Signature` | `sha256=` + hex HMAC-SHA256 of `"<timestamp>.<raw body>"` with your channel secret |

```python
import hashlib, hmac, time

def verify(secret: str, headers: dict, body: bytes, tolerance_s: int = 300) -> bool:
    ts = headers["X-Cataphract-Timestamp"]
    if abs(time.time() - int(ts)) > tolerance_s:          # reject replays
        return False
    expected = "sha256=" + hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-Cataphract-Signature"])
```

Verify against the raw request body, before parsing JSON.
