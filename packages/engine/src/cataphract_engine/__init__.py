"""cataphract_engine: Cataphract's static analysis, one copy for the server and the CLI.

  signatures    secret and error-page signatures (also used by the web checks)
  sast          security-integration rules (all languages)
  secrets_scan  credentials in files, staged blobs and (server side) git history
  iac           Terraform, CloudFormation, Kubernetes, Dockerfile, docker-compose
  pyindex       Python AST index (functions, routes, imports) and the inter-procedural taint tracer
  code_findings one finding format: merge across engines, fingerprints, summaries, baselines
  intel_schema  security-intelligence records: evidence, assumptions, missing information, verdicts, graphs
  evidence      adapters from every finding shape to evidence records, and locator verification
  guards        authentication-guard vocabulary (shared with sast) and enforcement predicates
  ir            program model: functions, call sites, entry points and their guards (Python)
  reach         reachability verdicts with witness evidence
  flow          dataflow v2: per-function CFGs, guard dominance, cached function summaries (pyindex.trace_all)
  exploit       exploitability: factors and a versioned decision table (exploit/table.json)
  confidence    detection and assessment confidence, with reasons
  assessment    one assessment per finding: evidence, reachability, exploitability, confidence, explanation
  graph_model   attack graphs: declarative rules (graph_model/rules.json), path search, root-cause groups
  jsindex       JavaScript/TypeScript taint: Express, Koa and Next.js API routes (models/javascript.json; tree-sitter)
  models/       framework models as data (sources, sanitizers, sinks)
  files         which files are read and how
  local         the scan that runs on a developer's machine
  sarif         SARIF 2.1.0 output

The server loads this package from the repository (backend/app/__init__.py); the CLI installs it as the `local`
extra. ENGINE_VERSION changes whenever a change can alter findings or fingerprints, so a server can tell a CLI whose
local results would differ from its own.
"""
__version__ = "0.1.4"
ENGINE_VERSION = __version__
