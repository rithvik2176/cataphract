"""Advanced attack simulation: a context-aware layer on top of the scan pipeline.

It builds an application model (surface, roles, resources, auth mechanisms, trust boundaries) from
what the scan already observed, derives prioritised hypotheses, and confirms or refutes them with
deterministic, read-only, origin-pinned probes through the scan's SafeClient. Confirmed results
become SIM-* findings (or upgrade existing indicators) with recorded request/response evidence;
hypotheses are never presented as confirmed. See ATTACK_SIMULATION_DESIGN.md.
"""
from .model import ApplicationModel, build_model  # noqa: F401
