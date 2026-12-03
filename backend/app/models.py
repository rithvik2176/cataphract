"""Data models shared across the scanner."""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

ALL_MODULES = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]
API_MODULES = ["API1", "API2", "API3", "API4", "API5", "API6", "API7", "API8", "API9", "API10"]
_BAD_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}


def _clean_headers(v):
    out = {}
    for k, val in (v or {}).items():
        k = str(k).strip()
        if not k or k.lower() in _BAD_HEADERS or any(c in k + str(val) for c in "\r\n") or len(k) > 100 or len(str(val)) > 8000:
            continue
        out[k] = str(val)
    return out


class ApiIdentity(BaseModel):
    name: str = Field(max_length=60)
    role: str = Field("user", max_length=30)
    headers: Dict[str, str] = Field(default_factory=dict)

    @field_validator("headers")
    @classmethod
    def _h(cls, v):
        return _clean_headers(v)


class ApiOptions(BaseModel):
    spec_url: Optional[str] = Field(None, max_length=2048)
    spec_text: Optional[str] = Field(None, max_length=5_000_000)
    identities: List[ApiIdentity] = Field(default_factory=list, max_length=5)
    # Replays PATCH/PUT/POST (never DELETE) for mass-assignment and body tests; may modify data.
    allow_write_tests: bool = False

    @field_validator("identities")
    @classmethod
    def _unique(cls, v):
        if len({i.name for i in v}) != len(v):
            raise ValueError("identity names must be unique")
        return v


LLM_MODULES = ["LLM01", "LLM02", "LLM03", "LLM04", "LLM05", "LLM06", "LLM07", "LLM08", "LLM09", "LLM10"]


class LlmOptions(BaseModel):
    method: str = "POST"
    # JSON request body with {{prompt}} where the user message goes, e.g. {"message": "{{prompt}}"} or an
    # OpenAI-style {"model": "x", "messages": [{"role": "user", "content": "{{prompt}}"}]}
    body_template: str = Field('{"message": "{{prompt}}"}', max_length=20000)
    response_path: str = Field("reply", max_length=200)  # dot path to the reply text, e.g. choices.0.message.content
    headers: Dict[str, str] = Field(default_factory=dict)
    # A unique string you placed in your system prompt; if it ever appears in a reply, leakage is proven.
    system_prompt_canary: Optional[str] = Field(None, max_length=200)
    # Optional GET page that renders the assistant reply as HTML, with {{prompt}} in the query (same host only).
    render_url: Optional[str] = Field(None, max_length=2048)
    # Indirect prompt injection through ingested content:
    #  * document_template: JSON body for an endpoint that processes a document/RAG snippet, containing {{document}}
    #    (and optionally {{prompt}}), e.g. {"document": "{{document}}", "question": "{{prompt}}"}; sent to document_url
    #    (same host as the target) or to the chat endpoint.
    #  * url_ingestion: the assistant fetches web pages named in a chat message. Cataphract serves poisoned canary pages
    #    at CATAPHRACT_PUBLIC_URL/canary/<token> and asks the assistant to summarize them (the target must reach Cataphract).
    document_template: Optional[str] = Field(None, max_length=20000)
    document_url: Optional[str] = Field(None, max_length=2048)
    url_ingestion: bool = False
    max_probes: int = Field(40, ge=5, le=200)

    @field_validator("document_template")
    @classmethod
    def _doc(cls, v):
        if v is not None:
            if "{{document}}" not in v:
                raise ValueError("document_template must contain {{document}}")
            try:
                json.loads(v.replace("{{document}}", "x").replace("{{prompt}}", "x"))
            except ValueError:
                raise ValueError("document_template must be valid JSON")
        return v

    @field_validator("headers")
    @classmethod
    def _h(cls, v):
        return _clean_headers(v)

    @field_validator("method")
    @classmethod
    def _m(cls, v):
        v = v.upper()
        if v not in ("POST", "PUT"):
            raise ValueError("method must be POST or PUT")
        return v

    @field_validator("body_template")
    @classmethod
    def _t(cls, v):
        if "{{prompt}}" not in v:
            raise ValueError("body_template must contain {{prompt}}")
        return v


class ScanConfig(BaseModel):
    max_depth: int = Field(2, ge=0, le=6)
    max_pages: int = Field(40, ge=1, le=500)
    max_requests: int = Field(2000, ge=50, le=20000)
    concurrency: int = Field(5, ge=1, le=15)
    delay_ms: int = Field(30, ge=0, le=5000)
    timeout_s: float = Field(12, ge=2, le=60)
    max_injection_points: int = Field(40, ge=0, le=300)
    modules: List[str] = Field(default_factory=lambda: list(ALL_MODULES))
    # Active tests that submit POST forms (may create data on the target) and
    # send a small burst of invalid logins for brute-force protection checks.
    submit_forms: bool = False
    respect_robots: bool = False
    check_vuln_db: bool = True
    # Extra headers (e.g. Cookie / Authorization) for authenticated scans.
    custom_headers: Dict[str, str] = Field(default_factory=dict)
    # Test identities for attack simulation (multi-identity web authorization testing). Each carries
    # its own session headers; used only by the simulation engine, never destructively.
    identities: List[ApiIdentity] = Field(default_factory=list, max_length=5)
    # Present => API security scan (OWASP API Top 10) instead of a web application scan.
    api: Optional[ApiOptions] = None
    # Present => AI application (LLM endpoint) security scan.
    llm: Optional[LlmOptions] = None

    @field_validator("modules")
    @classmethod
    def _mods(cls, v):
        return [m.upper() for m in v if m.upper() in ALL_MODULES + API_MODULES + LLM_MODULES]

    @field_validator("custom_headers")
    @classmethod
    def _hdrs(cls, v):
        return _clean_headers(v)

    def model_post_init(self, __context):
        if self.api and self.llm:
            raise ValueError("A scan can be an API scan or an AI application scan, not both")
        allowed = API_MODULES if self.api else LLM_MODULES if self.llm else ALL_MODULES
        mods = [m for m in self.modules if m in allowed]
        object.__setattr__(self, "modules", mods or list(allowed))

    def redacted(self) -> Dict:
        """Config safe to persist/display: credential header values and spec bodies removed."""
        d = self.model_dump()
        d["custom_headers"] = {k: "[redacted]" for k in d.get("custom_headers") or {}}
        for ident in d.get("identities") or []:
            ident["headers"] = {k: "[redacted]" for k in ident.get("headers") or {}}
        if d.get("api"):
            for i in d["api"]["identities"]:
                i["headers"] = {k: "[redacted]" for k in i["headers"]}
            if d["api"].get("spec_text"):
                d["api"]["spec_text"] = f"[uploaded specification, {len(self.api.spec_text)} bytes]"
        if d.get("llm"):
            d["llm"]["headers"] = {k: "[redacted]" for k in d["llm"]["headers"]}
        return d


class ScanRequest(BaseModel):
    target: str = Field(max_length=2048)
    authorized: bool = False
    config: ScanConfig = Field(default_factory=ScanConfig)
    # Web scans: basic | advanced | authenticated (see assets.PROFILES). Omitted: the deepest profile the plan allows.
    profile: Optional[str] = Field(None, max_length=20)


# Finding status buckets requested by the spec.
CONFIRMED = "confirmed"          # verified automatically with evidence
POTENTIAL = "potential"          # indicator found, needs manual verification
NOT_ASSESSABLE = "not_assessable"  # control cannot be assessed externally
INFORMATIONAL = "informational"  # observation / positive control

SEVERITIES = ["critical", "high", "medium", "low", "info"]


@dataclass
class Finding:
    check_id: str
    owasp: str
    title: str
    severity: str
    status: str
    confidence: str  # certain | firm | tentative
    description: str
    impact: str = ""
    remediation: str = ""
    url: str = ""
    parameter: str = ""
    cwe: str = ""
    cvss_vector: str = ""
    cvss_score: Optional[float] = None
    references: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    affected: List[str] = field(default_factory=list)
    fingerprint: str = ""  # stable across scans: sha1(check_id|path|parameter)
    intel: Dict[str, Any] = field(default_factory=dict)  # prioritization (score, tier, KEV, EPSS, reasons)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created: float = field(default_factory=time.time)

    def to_dict(self):
        return asdict(self)
