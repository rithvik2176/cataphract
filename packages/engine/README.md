# cataphract-engine

The static-analysis engine of Cataphract: security rules for many languages, secret detection, infrastructure-as-code
checks, one finding format with stable fingerprints, and SARIF output. The Cataphract server and the `cataphract` CLI
use this same package, so a finding has the same fingerprint in your terminal and in the console.

You normally don't install it directly: `pipx install 'cataphract[local]'` brings it in for `cataphract scan --local`
and the pre-commit hook.

```python
from pathlib import Path
from cataphract_engine import local

result = local.scan(Path("."))          # rules, secrets and IaC; nothing leaves the machine
for f in result["findings"]:
    print(f["severity"], f["file"], f["line"], f["title"])
```

The package also carries the Python taint tracer (`pyindex`) and the security-intelligence records (`intel_schema`,
`evidence`): evidence with checkable locators, assumptions and missing information for every finding. The tracer's
sources, sanitizers and sinks are data, in `models/python.json`. On top of the tracer's index:

- `ir` is the program model: call sites, entry points, and the authentication guards on each route (`guards`).
- `reach` gives a reachability verdict for any file and line, with witness evidence.
- `flow` is the tracer's dataflow (v2): a control-flow graph per function, so a check sanitises only where it
  dominates the sink, and function summaries cached by content hash. `pyindex.trace_all` uses it; the previous tracer
  is kept as `trace_all_v1` for comparison.
- `assessment` assesses each finding:
  - its evidence and its reachability;
  - its exploitability (`exploit`): a decision table stored as data, so each verdict names the row it came from;
  - detection and assessment confidence (`confidence`);
  - an explanation in which every sentence cites evidence.

  The server runs it during each code analysis, and the CLI's local scan runs it on this machine.
- `jsindex` traces request data in JavaScript and TypeScript route handlers (Express, Koa, Next.js API routes) to
  SQL, shell, eval, HTML, file, redirect and outbound-request sinks, using the model in `models/javascript.json`.
  It needs tree-sitter (`pip install 'cataphract-engine[js]'`); without it, JavaScript gets the rule engine only.
- `graph_model` builds attack graphs: entry points, weaknesses, the capabilities they grant and the assets those
  reach, from declarative rules (`graph_model/rules.json`). A path is `proven` only when every step was proven at
  runtime. The server builds one per project after each analysis.

Optional: `pip install 'cataphract-engine[yaml]'` enables the YAML-based infrastructure checks (CloudFormation,
Kubernetes, docker-compose). Without it, only those checks are skipped.
