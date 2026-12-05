# Getting started

This walks through a first assessment in the web console, then shows the same steps over the HTTP API.

## 1. Create an account

Open your Cataphract address and choose **Create account**. Registering creates an **organization** with you as its
**owner**. (On a self-hosted instance, only the first account can self-register unless the operator sets
`CATAPHRACT_OPEN_SIGNUP=1`; otherwise an admin adds you under **Settings → Members**.)

Where anyone can sign up (the hosted service, or an instance with open sign-up or billing), Cataphract first e-mails a
link to confirm the address. Open it, then sign in; the link works once, for 24 hours, and the sign-in page can send a
new one. Accounts an admin adds, and single sign-on accounts, don't need this step.

New organizations start on the **Free** plan, or can start a **14-day Professional trial** from **Settings → Plan &
usage**. See [Plans](reference/plans.md). Self-hosted instances with billing turned off include every capability.

**Protect the account.** Under **Settings → Your account**, turn on **two-step sign-in**: after the password, sign-in
asks for a code from an authenticator app (1Password, Google Authenticator, Authy and others). Single sign-on is not
affected. A session that goes unused for two hours is signed out.

**Forgot your password?** Choose **Forgot password?** on the sign-in page. When the server sends e-mail, you receive a
link that sets a new password; it works once, for one hour, and signs out every session of the account. When it does
not, an admin of your organization can create the same kind of link from **Settings → Members** (**Reset link**), for
accounts the organization created. Accounts that registered themselves or sign in through SSO reset their own.

## 2. Run a first scan

1. Go to **New scan** and enter the URL of an application you own or are authorized to test.
2. Pick the kind of scan: **Web application**, **API** or **AI application**.
3. Pick a **profile**: Basic (passive), Advanced (active, safe payloads) or Authenticated (Advanced behind login).
   Profiles your plan doesn't include are shown with the tier that adds them.
4. Confirm the authorization checkbox and start.

Cataphract checks the target first: it must resolve to a public address (private networks, localhost and cloud
metadata addresses are refused). The scan's credit cost is shown before it starts.

Progress streams live: crawling, then each test module, with counts as findings arrive. A typical Advanced
scan of a small app takes a few minutes; the crawl depth, page and request budgets are adjustable under **Scan
configuration**.

## 3. Read the results

Each finding shows:

- **Severity** (critical to info) and a **CVSS 3.1** score and vector;
- **Status**: *confirmed* (proven automatically, with evidence), *potential* (an indicator that needs a human to
  verify), *not assessable* (a control that can't be checked from outside), or *informational*;
- **Confidence** of the detection: certain, firm or tentative;
- **Evidence**: the exact request and the part of the response that proves it;
- its **vulnerability class** (injection, access control, SSRF and so on) and CWE, with the OWASP mapping alongside;
- **Impact** and **remediation** guidance, with references;
- a **priority tier** (P1–P4) from threat intelligence (see [prioritization](intelligence-posture-compliance.md)).

The **Attack paths** tab chains proven findings into end-to-end attacks; the **Coverage** view lists what was and wasn't
tested. Reports download as HTML, JSON, CSV or SARIF.

## 4. Fix and verify

- **Retest** a finding after you deploy a fix: Cataphract re-runs the exact check against the live target and records
  *fixed*, *still reproducible* or *inconclusive* (the check couldn't complete). Only a retest marks a finding fixed.
- With a repository connected, **Investigate & fix** traces the finding to the code and prepares a verified patch for
  your approval. See [Remediation](remediation.md).
- **Monitor** the target to catch regressions. See [Monitoring](attack-surface-and-monitoring.md).

## The same thing over the API

Sessions are cookie-based. Every state-changing request also needs the header `X-Cataphract-CSRF: 1`.

```bash
BASE=https://cataphract.example.com
# Sign in and keep the session cookie
curl -sc jar -H 'X-Cataphract-CSRF: 1' -H 'Content-Type: application/json' \
     -d '{"email":"you@example.com","password":"..."}' $BASE/api/auth/login

# Start an Advanced web scan
curl -sb jar -H 'X-Cataphract-CSRF: 1' -H 'Content-Type: application/json' \
     -d '{"target":"https://staging.example.com","authorized":true,"profile":"advanced"}' \
     $BASE/api/scans
# -> {"id":"...","target":"https://staging.example.com/","profile":"advanced","asset_id":"...","credits_charged":5}

# Poll until status is completed / failed / cancelled
curl -sb jar $BASE/api/scans/<id>

# Download the report
curl -sb jar -o report.html "$BASE/api/scans/<id>/report.html?download=1"
```

For pipelines, use an organization **API key** instead of a session. It works on a short allow-list of endpoints (start
a scan, read scans and reports, the CI gate). See [Integrations](integrations.md).

## Next

- [Core concepts](concepts.md): how organizations, assets, scans, findings and credits relate.
- [Web and API security](web-and-api-security.md): everything a web or API scan does.
