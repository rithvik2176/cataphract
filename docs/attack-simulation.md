# Attack simulation

Attack simulation turns a scan's observations into a **context-aware** assessment of broken access
control. Instead of firing blind payloads, it builds a model of the application and then confirms or
refutes prioritised attack hypotheses with deterministic, read-only probes. It extends the normal web
scan — it is not a separate product — and its results appear in the scan's **Attack simulation** tab,
the HTML report, and attack chains.

It runs in two layers, gated independently:

- **Attack surface mapping** (`web.attack_surface_map`, included from the Free tier). Builds an
  *application model* from data the scan already gathered — so it sends **no extra requests**:
  - **Routes** as templates (`/orders/{id}`), with their methods, parameters, and whether they are
    administrative, API, or state-changing.
  - **Object resources**: routes whose path or parameters carry an object identifier (IDOR
    candidates).
  - **Roles** and **authentication mechanisms** (cookie, bearer, JWT, form login).
  - **Trust boundaries**: anonymous↔authenticated, user↔admin, origin↔third-party, client↔internal
    API.
- **Attack simulation** (`web.attack_simulation`, Professional). Derives hypotheses from the model
  and **probes** each one with real, read-only traffic to confirm or refute it.

## What it confirms

A finding is confirmed only when the responses show a **contrast** that proves access should have
been refused. Access that merely looks broken is reported as a hypothesis, never as a finding.

| Finding | Confirmed only when |
|---|---|
| `SIM-UNAUTH-ACCESS` | The application refuses (401/403) at least one signed-in identity, which proves the route is protected, yet an anonymous request receives the content an entitled identity sees. A route that answers everyone alike may be public by design and is never confirmed. |
| `SIM-IDOR-CONFIRMED` | An object was shown to only one non-administrative identity (its owner), and another non-administrative identity can open it, while anonymous requests are refused. Objects every user is shown (a shared catalogue) are never tested as IDOR, and an administrator is never used as the "attacker". |
| `SIM-PRIV-ESC-VERTICAL` | On an administrative route (`/admin`, `/administrator`, `/backoffice`, `/staff` and similar), a non-administrative identity receives the same content as an administrator identity, while anonymous requests are refused. Without an administrator identity to compare against, nothing is confirmed. |

Each confirmation is **proven by the recorded request/response pairs** shown with it; it is never
inferred. Anything the engine could not test (for example, no administrator identity, or no object
with a single owner) is listed under **Not tested** in the scan's Attack simulation tab. When a scan already raised an indicator for the same route (for example the *potential*
`A01-IDOR`, or the not-assessable authorization matrix), a confirmed probe **upgrades that finding**
to confirmed rather than adding a duplicate.

Hypotheses that were probed but **not** confirmed are reported separately and are never presented as
findings — confirmed and hypothetical stay distinct.

## Test identities

Confirming cross-identity flaws (IDOR, privilege escalation) needs identities to compare. Supply up
to five on the scan configuration, each with its own session headers:

```json
{
  "target": "https://app.example.com",
  "config": {
    "identities": [
      {"name": "alice", "role": "user",  "headers": {"Cookie": "session=..."}},
      {"name": "bob",   "role": "user",  "headers": {"Cookie": "session=..."}},
      {"name": "root",  "role": "admin", "headers": {"Authorization": "Bearer ..."}}
    ]
  }
}
```

What each test needs:

- **IDOR:** at least two identities with a non-administrative role, each with some objects of its
  own. The engine first loads the application's listing pages (for example *My orders*) as each
  identity, and learns ownership from the object links each one is shown.
- **Vertical escalation:** a non-administrative identity plus one with an administrative role
  (`admin`, `administrator`, `superuser`, `root`, `staff` or `owner`).
- **Unauthenticated access:** any identity the application refuses on a route that another identity
  may use.

Identities are used **only** by the simulation, and their header values are redacted everywhere the
configuration is stored or displayed. With no identities configured, only the surface model is built
(the passive layer).

**Verifying a fix:** a simulation finding can't be retested with a single session. Re-run a scan of
the asset with the same identities instead; *Verify fix* refuses these findings rather than wrongly
reporting them fixed.

## Agents

Hypotheses come from an extensible set of agents, each grounded in a model fact and each using the
real scanning primitives — none generate free text:

- **Recon** — produces the application model.
- **Authz** — unauthenticated access and vertical privilege escalation.
- **API** — object-level authorization (IDOR) across identities on discovered object routes
  (spec-based API scans use the dedicated API engine's BOLA/BFLA instead).
- **Code** — uses the open access-control findings of the repositories linked to the scanned asset
  (`PUT /api/v1/assets/{id}/repositories`; never matched by name). A route declared without the authentication its
  sibling routes use is tested for unauthenticated access even when it doesn't look administrative. A route loaded by a
  client-supplied id without an ownership check, or one deciding authorization from client input, makes the matching
  IDOR or privilege-escalation test run earlier. The hypothesis names the file and line, and a confirmed finding carries
  them in `evidence.code`. It confirms nothing on its own: only a live probe confirms. Routes are matched by template
  (`/orders/:id`, `/orders/<id>` and `/orders/{id}` all match a crawled `/orders/1`, also under a mount prefix such as
  `/api`). Only routes tested with GET are used, because the probes only read. The scan's `extra.simulation.code`
  records how many linked repositories and findings were used, and how many hypotheses they raised.

## Coverage limits

What a simulation doesn't test, so "nothing confirmed" isn't read as "nothing there":

- **Discovery uses one session.** The scan crawls with the session you supply. The other identities only load up to
  eight listing pages each, to learn which objects are theirs. A page that only another role can see is missed unless
  the main session reaches it.
- **Roles are "administrator" or "not".** There is no matrix of several roles, and escalation is tested only on routes
  whose path looks administrative.
- **One other user per owner.** Each object is tried as one identity that doesn't own it, not as every identity.
- **Reads only.** Changing or deleting another user's data is not tested.
- **Links only.** Objects known only from JavaScript or request bodies are not tested. API scans cover the operations
  in an OpenAPI document instead.
- **Sessions aren't renewed.** Logins aren't recorded, and a session that expires during the scan isn't detected.

## Attack paths and regression

Confirmed outcomes are ranked into **attack paths** (entry point → goal), scored by
impact × evidence × exposure, so the most serious attack leads.

**Security regression testing.** When you rescan an asset with test identities, the confirmations
from the most recent earlier scan of that asset are replayed as **recipes**: the exact deterministic
probe re-runs with the identities of the same names, and each one is reported as *still present*,
*fixed* or *inconclusive* (for example, when an identity it needs is no longer supplied). Up to ten
are re-tested per scan, within the scan's request budget. The results appear under **Regression
check** in the Attack simulation tab.

## Safety

Simulation reuses the scanner's safety model in full:

- **Scope**: every probe goes through the SSRF-safe scan client, and the probe itself refuses any URL
  whose scheme, host or port differs from the scan target's origin.
- **Read-only by default**: probes send only `GET`/`HEAD`. Any write-based test stays behind the
  existing opt-ins.
- **Budget, rate and timeout**: the simulation spends a bounded sub-budget of the scan's request
  allowance under the same throttle, and can never overrun the scan.
- **Audit**: every probe is logged, and configuration (including identity headers) is redacted.

See also [Autonomous testing](autonomous-testing.md) for attack-path validation that re-exploits
proven findings, and [Web and API security](web-and-api-security.md) for the underlying checks.
