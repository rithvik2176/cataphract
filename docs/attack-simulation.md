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

| Finding | Meaning |
|---|---|
| `SIM-UNAUTH-ACCESS` | A protected resource was served to a request with no session at all. |
| `SIM-IDOR-CONFIRMED` | Two different test identities both received the same access-controlled object — object-level authorization is not enforced (IDOR). |
| `SIM-PRIV-ESC-VERTICAL` | A non-administrative identity reached an administrative resource. |

Each confirmation is **proven by the recorded request/response pairs** shown with it; it is never
inferred. When a scan already raised an indicator for the same route (for example the *potential*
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

Identities are used **only** by the simulation, and their header values are redacted everywhere the
configuration is stored or displayed. With no identities configured, only the surface model is built
(the passive layer).

## Agents

Hypotheses come from an extensible set of agents, each grounded in a model fact and each using the
real scanning primitives — none generate free text:

- **Recon** — produces the application model.
- **Authz** — unauthenticated access and vertical privilege escalation.
- **API** — object-level authorization (IDOR) across identities on discovered object routes
  (spec-based API scans use the dedicated API engine's BOLA/BFLA instead).
- **Code** — correlates repository analysis findings (missing authorization) to live routes to raise
  their probe priority; it confirms nothing on its own.

## Attack paths and regression

Confirmed outcomes are ranked into **attack paths** (entry point → goal), scored by
impact × evidence × exposure, so the most serious attack leads. A confirmed outcome can also be saved
as a **recipe** and replayed on a later scan for **security regression testing**: the exact
deterministic probe re-runs and reports whether the issue is still present (a regression) or now
fixed.

## Safety

Simulation reuses the scanner's safety model in full:

- **Scope**: every probe goes through the origin-pinned, SSRF-safe scan client; off-origin URLs are
  refused.
- **Read-only by default**: probes send only `GET`/`HEAD`. Any write-based test stays behind the
  existing opt-ins.
- **Budget, rate and timeout**: the simulation spends a bounded sub-budget of the scan's request
  allowance under the same throttle, and can never overrun the scan.
- **Audit**: every probe is logged, and configuration (including identity headers) is redacted.

See also [Autonomous testing](autonomous-testing.md) for attack-path validation that re-exploits
proven findings, and [Web and API security](web-and-api-security.md) for the underlying checks.
