"""Security-intelligence records (M2_SECURITY_INTELLIGENCE_DESIGN.md, section 4.1).

Plain dataclasses with validation, so the engine stays dependency-free and the CLI can produce the same records as the
server. Every record round-trips through to_dict() / from_dict(). Enumerated fields are checked on construction: a
record that names a verdict or kind outside its vocabulary is a programming error, not data to keep.

Evidence identity is a content hash (kind, claim, locator, finding reference), so the same input always produces the
same IDs and assessments stay deterministic.

Rules the records encode (they are enforced again by the components that use them):
  * evidence always has a locator: a code span, an HTTP exchange, a cloud API record or an external advisory.
    A statement without one is an Assumption or a Missing item, never Evidence;
  * `verified` means the locator was checked against the source it names when the record was made;
  * `produced_by: "llm"` evidence can explain or propose, never raise a verdict or a confidence.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List, Optional

MODEL_VERSION = "si-0.1"

EVIDENCE_KINDS = ("source", "propagation", "sanitizer", "guard", "sink", "call_edge", "entrypoint", "pattern_match",
                  "credential", "config", "advisory", "runtime_response", "mitigation", "llm_note",
                  # SI-S1: a checked negative ("nothing in the tree calls or names this function"); only reachability
                  # writes it, and only after proving the graph complete for that function.
                  "absence")
PRODUCERS = ("deterministic", "runtime", "external", "llm")
LOCATOR_KINDS = ("code", "http", "cloud", "external")
EFFECTS = ("raises", "lowers", "neutral")
APPLIES_TO = ("detection", "reachability", "exploitability", "impact")
REACHABILITY = ("reachable_public", "reachable_authenticated", "reachable_internal", "test_only", "unreachable", "unknown")
EXPLOITABILITY = ("proven", "likely", "possible", "theoretical", "unknown")
BANDS = ("high", "medium", "low")
LEGACY_CONFIDENCE = ("certain", "firm", "tentative")
TIERS = ("P1", "P2", "P3", "P4")
NODE_KINDS = ("entry", "component", "weakness", "capability", "asset")
EDGE_KINDS = ("reaches", "exploits", "enables", "accesses", "corroborates")
PATH_STATUS = ("proven", "hypothesis")
MAX_CLAIM = 300
MAX_EXCERPT_LINES = 15


def _check(value, allowed, name):
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}; got {value!r}")


def normalize_excerpt(text: str) -> str:
    """Line endings and trailing whitespace do not change what code says, so they do not change its hash."""
    return "\n".join(line.rstrip() for line in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")).strip("\n")


def excerpt_sha256(text: str) -> str:
    return hashlib.sha256(normalize_excerpt(text).encode("utf-8")).hexdigest()


def stable_id(prefix: str, *parts: Any) -> str:
    basis = json.dumps(parts, sort_keys=True, default=str, ensure_ascii=False)
    return f"{prefix}_{hashlib.sha1(basis.encode('utf-8')).hexdigest()[:16]}"


# ---------------------------------------------------------------------------------------------------------- locators
@dataclass(frozen=True)
class Locator:
    """Where a piece of evidence can be checked. `kind` selects which fields apply:
    code      file, start, end, excerpt_sha256 (None when the text could not be hashed safely, e.g. secret lines), commit
    http      scan_id, url, method, request_sha256, response_sha256
    cloud     assessment_id, api, resource
    external  source (osv | kev | epss | nvd | cwe), ref, fetched_at"""
    kind: str
    file: Optional[str] = None
    start: Optional[int] = None
    end: Optional[int] = None
    excerpt_sha256: Optional[str] = None
    commit: Optional[str] = None
    scan_id: Optional[str] = None
    url: Optional[str] = None
    method: Optional[str] = None
    request_sha256: Optional[str] = None
    response_sha256: Optional[str] = None
    assessment_id: Optional[str] = None
    api: Optional[str] = None
    resource: Optional[str] = None
    source: Optional[str] = None
    ref: Optional[str] = None
    fetched_at: Optional[float] = None

    def __post_init__(self):
        _check(self.kind, LOCATOR_KINDS, "locator kind")
        if self.kind == "code":
            if not self.file or not isinstance(self.start, int) or self.start < 0:
                raise ValueError("a code locator needs a file and a start line")
            if self.end is not None and self.end < self.start:
                raise ValueError("a code locator's end line is before its start line")
        elif self.kind == "http" and not self.url:
            raise ValueError("an http locator needs a url")
        elif self.kind == "cloud" and not self.resource:
            raise ValueError("a cloud locator needs a resource")
        elif self.kind == "external" and not (self.source and self.ref):
            raise ValueError("an external locator needs a source and a reference")

    def to_dict(self) -> Dict:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, d: Dict) -> "Locator":
        return cls(**{k: d[k] for k in (f.name for f in fields(cls)) if k in d})


# ---------------------------------------------------------------------------------------------------------- evidence
@dataclass
class Evidence:
    kind: str
    claim: str
    locator: Locator
    produced_by: str
    engine: str
    engine_version: str = ""
    finding_ref: Optional[str] = None       # the finding's fingerprint (or index ID once persisted)
    excerpt: Optional[str] = None           # redacted, at most MAX_EXCERPT_LINES lines; never for credentials
    derived_from: List[str] = field(default_factory=list)
    verified: bool = False
    id: str = ""

    def __post_init__(self):
        _check(self.kind, EVIDENCE_KINDS, "evidence kind")
        _check(self.produced_by, PRODUCERS, "produced_by")
        if not isinstance(self.locator, Locator):
            raise ValueError("evidence needs a Locator")
        self.claim = " ".join((self.claim or "").split())
        if not self.claim:
            raise ValueError("evidence needs a claim")
        if len(self.claim) > MAX_CLAIM:
            self.claim = self.claim[:MAX_CLAIM - 1] + "…"
        if self.kind == "credential" and self.excerpt:
            raise ValueError("credential evidence never carries an excerpt")
        if self.excerpt is not None:
            self.excerpt = "\n".join(self.excerpt.split("\n")[:MAX_EXCERPT_LINES])
        if not self.id:
            self.id = stable_id("ev", self.finding_ref, self.kind, self.claim, self.locator.to_dict(), self.derived_from)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["locator"] = self.locator.to_dict()
        return d

    @classmethod
    def from_dict(cls, d: Dict) -> "Evidence":
        d = dict(d)
        d["locator"] = Locator.from_dict(d["locator"])
        return cls(**{k: d[k] for k in (f.name for f in fields(cls)) if k in d})


@dataclass
class Assumption:
    statement: str
    effect: str = "neutral"
    applies_to: str = "exploitability"
    id: str = ""

    def __post_init__(self):
        _check(self.effect, EFFECTS, "effect")
        _check(self.applies_to, APPLIES_TO, "applies_to")
        if not self.id:
            self.id = stable_id("as", self.statement, self.applies_to)

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class Missing:
    what: str
    why_it_matters: str
    how_to_provide: Optional[str] = None
    id: str = ""

    def __post_init__(self):
        if not self.id:
            self.id = stable_id("mi", self.what)

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class EvidenceBundle:
    """What one finding is known to rest on: evidence, plus what was assumed and what is missing."""
    finding_ref: Optional[str]
    source: str                              # code | dep | web | cloud
    evidence: List[Evidence] = field(default_factory=list)
    assumptions: List[Assumption] = field(default_factory=list)
    missing: List[Missing] = field(default_factory=list)

    def add(self, ev: Evidence) -> Evidence:
        if all(e.id != ev.id for e in self.evidence):
            self.evidence.append(ev)
        return ev

    def assume(self, *a: Assumption) -> None:
        for x in a:
            if all(y.id != x.id for y in self.assumptions):
                self.assumptions.append(x)

    def lack(self, *m: Missing) -> None:
        for x in m:
            if all(y.id != x.id for y in self.missing):
                self.missing.append(x)

    def to_dict(self) -> Dict:
        return {"finding_ref": self.finding_ref, "source": self.source, "evidence": [e.to_dict() for e in self.evidence],
                "assumptions": [a.to_dict() for a in self.assumptions], "missing": [m.to_dict() for m in self.missing]}


# ---------------------------------------------------------------------------------------------------------- verdicts
@dataclass
class Reachability:
    verdict: str = "unknown"
    witness: List[str] = field(default_factory=list)        # evidence IDs, entry point first
    guards: List[Dict] = field(default_factory=list)        # {kind, evidence}
    unresolved: List[Dict] = field(default_factory=list)    # {call, reason}

    def __post_init__(self):
        _check(self.verdict, REACHABILITY, "reachability verdict")
        if self.verdict in ("unreachable", "test_only") and not self.witness:
            raise ValueError(f"'{self.verdict}' demotes a finding and needs positive evidence")

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class Exploitability:
    verdict: str = "unknown"
    rule: str = ""                    # decision-table row that fired, e.g. exploit-table@v1#3
    factors: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        _check(self.verdict, EXPLOITABILITY, "exploitability verdict")
        if self.verdict != "unknown" and not self.rule:
            raise ValueError("an exploitability verdict names the decision-table row that produced it")

    def to_dict(self) -> Dict:
        return asdict(self)


def band(score: int) -> str:
    return "high" if score >= 75 else "medium" if score >= 45 else "low"


def legacy_confidence(score: int) -> str:
    return "certain" if score >= 85 else "firm" if score >= 60 else "tentative"


@dataclass
class Confidence:
    detection: int
    assessment: int
    reasons: List[str] = field(default_factory=list)

    def __post_init__(self):
        for name in ("detection", "assessment"):
            v = getattr(self, name)
            if not isinstance(v, int) or not 0 <= v <= 100:
                raise ValueError(f"{name} confidence must be an integer from 0 to 100")

    def to_dict(self) -> Dict:
        return {**asdict(self), "detection_band": band(self.detection), "assessment_band": band(self.assessment),
                "legacy": legacy_confidence(self.detection)}


@dataclass
class Priority:
    score: float
    tier: Optional[str]
    reasons: List[str] = field(default_factory=list)
    paths: List[str] = field(default_factory=list)

    def __post_init__(self):
        if self.tier is not None:
            _check(self.tier, TIERS, "tier")
        if not 0 <= float(self.score) <= 100:
            raise ValueError("priority score must be within 0..100")

    def to_dict(self) -> Dict:
        return asdict(self)


# ---------------------------------------------------------------------------------------------------------- graphs
@dataclass
class GraphNode:
    id: str
    kind: str
    label: str
    ref: Dict[str, Any] = field(default_factory=dict)
    risk: float = 0.0

    def __post_init__(self):
        _check(self.kind, NODE_KINDS, "node kind")

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class GraphEdge:
    src: str
    dst: str
    kind: str
    evidence: List[str] = field(default_factory=list)
    inferred: Optional[Dict[str, str]] = None      # {reason, produced_by: rule | llm}

    def __post_init__(self):
        _check(self.kind, EDGE_KINDS, "edge kind")
        if bool(self.evidence) == bool(self.inferred):
            raise ValueError("an edge carries evidence or is marked inferred with a reason, exactly one of the two")
        if self.inferred and not self.inferred.get("reason"):
            raise ValueError("an inferred edge states its reason")

    def to_dict(self) -> Dict:
        return {"from": self.src, "to": self.dst, "kind": self.kind, "evidence": self.evidence or None, "inferred": self.inferred}


@dataclass
class AttackPath:
    id: str
    title: str
    nodes: List[str]
    edges: List[int]
    status: str
    severity: str
    weakest_link: float
    impact: str = ""
    fix_first: Optional[str] = None
    rule: str = ""

    def __post_init__(self):
        _check(self.status, PATH_STATUS, "path status")

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class Assessment:
    finding_ref: str
    reachability: Reachability
    exploitability: Exploitability
    confidence: Confidence
    priority: Priority
    evidence: List[str] = field(default_factory=list)
    assumptions: List[Assumption] = field(default_factory=list)
    missing: List[Missing] = field(default_factory=list)
    explanation: Dict[str, Any] = field(default_factory=dict)
    root_cause_group: Optional[str] = None
    inputs_hash: str = ""
    model_version: str = MODEL_VERSION

    def to_dict(self) -> Dict:
        return {"finding_ref": self.finding_ref, "model_version": self.model_version, "inputs_hash": self.inputs_hash,
                "reachability": self.reachability.to_dict(), "exploitability": self.exploitability.to_dict(),
                "confidence": self.confidence.to_dict(), "priority": self.priority.to_dict(), "evidence": list(self.evidence),
                "assumptions": [a.to_dict() for a in self.assumptions], "missing": [m.to_dict() for m in self.missing],
                "explanation": self.explanation, "root_cause_group": self.root_cause_group}
