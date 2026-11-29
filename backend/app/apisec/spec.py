"""OpenAPI 3.x / Swagger 2.0 loading, $ref resolution and operation modelling.

Scope control: operations are always tested against the *user-supplied* base URL.
`servers` / `host` entries in the spec are recorded (inventory findings) but never
contacted, so a spec cannot redirect testing to other hosts.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import yaml

DISCOVERY_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs", "/api/openapi.json",
                   "/api/swagger.json", "/swagger/v1/swagger.json", "/openapi.yaml", "/swagger.yaml", "/api/v1/openapi.json",
                   "/docs/openapi.json"]
METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


class SpecError(Exception):
    pass


@dataclass
class Param:
    name: str
    location: str  # path | query | header | cookie
    required: bool
    schema: Dict
    example: Any = None


@dataclass
class Operation:
    method: str
    path: str
    operation_id: str
    summary: str
    tags: List[str]
    params: List[Param]
    body_schema: Optional[Dict]
    body_type: Optional[str]
    security: List[Dict]           # [] = explicitly public; list of requirement objects otherwise
    deprecated: bool
    responses: List[str]
    results: Dict[str, Any] = field(default_factory=dict)

    @property
    def requires_auth(self) -> bool:
        return any(req for req in self.security)

    @property
    def path_params(self) -> List[Param]:
        return [p for p in self.params if p.location == "path"]

    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    def to_dict(self) -> Dict:
        return {"method": self.method.upper(), "path": self.path, "operation_id": self.operation_id, "summary": self.summary,
                "tags": self.tags, "auth": self.requires_auth, "deprecated": self.deprecated,
                "params": [{"name": p.name, "in": p.location, "required": p.required} for p in self.params],
                "body": bool(self.body_schema), "results": self.results}


@dataclass
class ApiSpec:
    title: str
    version: str
    spec_version: str
    servers: List[str]
    base_path: str
    operations: List[Operation]
    security_schemes: Dict[str, Dict]
    source: str

    def summary(self) -> Dict:
        return {"title": self.title, "version": self.version, "spec_version": self.spec_version, "servers": self.servers,
                "base_path": self.base_path, "source": self.source, "security_schemes": {k: v.get("type", "") + (f"/{v.get('scheme')}" if v.get("scheme") else "")
                                                                                       for k, v in self.security_schemes.items()},
                "operation_count": len(self.operations)}


def parse_text(text: str) -> Dict:
    text = text.strip()
    if len(text) > 5_000_000:
        raise SpecError("Specification is larger than 5 MB")
    try:
        doc = json.loads(text) if text.startswith("{") else yaml.safe_load(text)
    except (ValueError, yaml.YAMLError) as e:
        raise SpecError(f"Could not parse specification: {e}")
    if not isinstance(doc, dict) or not (doc.get("openapi") or doc.get("swagger")):
        raise SpecError("Not an OpenAPI 3 / Swagger 2 document")
    return doc


def _resolve(doc: Dict, node: Any, depth: int = 0, seen: Optional[set] = None) -> Any:
    """Resolve local $refs (bounded depth; cycles are cut)."""
    seen = seen or set()
    if depth > 12:
        return {}
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/") or ref in seen:
                return {}
            target: Any = doc
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                target = target.get(part, {}) if isinstance(target, dict) else {}
            return _resolve(doc, target, depth + 1, seen | {ref})
        return {k: _resolve(doc, v, depth + 1, seen) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(doc, v, depth + 1, seen) for v in node]
    return node


def example_for(schema: Dict, name: str = "", depth: int = 0) -> Any:
    if not isinstance(schema, dict) or depth > 5:
        return "test"
    for k in ("example", "default"):
        if k in schema:
            return schema[k]
    if schema.get("enum"):
        return schema["enum"][0]
    for comb in ("allOf", "oneOf", "anyOf"):
        if schema.get(comb):
            if comb == "allOf":
                out = {}
                for s in schema["allOf"]:
                    v = example_for(s, name, depth + 1)
                    if isinstance(v, dict):
                        out.update(v)
                return out
            return example_for(schema[comb][0], name, depth + 1)
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    fmt = schema.get("format", "")
    n = name.lower()
    if t == "integer" or (t is None and re.search(r"(^|_)id$", n)):
        return max(1, int(schema.get("minimum", 1) or 1))
    if t == "number":
        return float(schema.get("minimum", 1) or 1)
    if t == "boolean":
        return True
    if t == "array":
        return [example_for(schema.get("items", {}), name, depth + 1)]
    if t == "object" or "properties" in schema:
        return {k: example_for(v, k, depth + 1) for k, v in (schema.get("properties") or {}).items()}
    if fmt == "uuid":
        return str(uuid.UUID(int=1))
    if fmt in ("date-time",):
        return "2025-01-01T00:00:00Z"
    if fmt == "date":
        return "2025-01-01"
    if fmt == "email" or "email" in n:
        return "cataphract@example.com"
    if fmt in ("uri", "url") or n in ("url", "uri", "callback", "webhook"):
        return "https://example.com/"
    return "test"


def build(doc: Dict, source: str) -> ApiSpec:
    doc = _resolve(doc, doc)
    v3 = bool(doc.get("openapi"))
    info = doc.get("info") or {}
    if v3:
        servers = [s.get("url", "") for s in doc.get("servers") or [] if isinstance(s, dict)]
        rel = next((s for s in servers if s.startswith("/")), "")
        base_path = urlsplit(rel).path.rstrip("/") if rel else (urlsplit(servers[0]).path.rstrip("/") if servers else "")
        schemes = (doc.get("components") or {}).get("securitySchemes") or {}
    else:
        servers = [f"{s}://{doc.get('host', '')}{doc.get('basePath', '')}" for s in (doc.get("schemes") or ["https"])] if doc.get("host") else []
        base_path = (doc.get("basePath") or "").rstrip("/")
        schemes = doc.get("securityDefinitions") or {}
    global_sec = doc.get("security") or []
    ops: List[Operation] = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict) or not path.startswith("/"):
            continue
        common = item.get("parameters") or []
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params, body_schema, body_type = [], None, None
            merged = {(p.get("name"), p.get("in")): p for p in common + (op.get("parameters") or []) if isinstance(p, dict)}
            for p in merged.values():
                loc = p.get("in")
                if loc == "body":  # swagger 2
                    body_schema, body_type = p.get("schema") or {}, "application/json"
                    continue
                if loc == "formData":
                    body_schema = body_schema or {"type": "object", "properties": {}}
                    body_schema["properties"][p["name"]] = {"type": p.get("type", "string")}
                    body_type = "application/x-www-form-urlencoded"
                    continue
                if loc not in ("path", "query", "header", "cookie"):
                    continue
                schema = p.get("schema") or {k: p[k] for k in ("type", "format", "enum", "minimum") if k in p}
                params.append(Param(p.get("name", ""), loc, bool(p.get("required")) or loc == "path", schema,
                                    p.get("example", example_for(schema, p.get("name", "")))))
            rb = op.get("requestBody") or {}
            content = rb.get("content") or {}
            for ct in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
                if ct in content:
                    body_schema, body_type = (content[ct] or {}).get("schema") or {}, ct
                    break
            security = op.get("security", global_sec)
            ops.append(Operation(method=method, path=path, operation_id=op.get("operationId") or f"{method}_{path}",
                                 summary=(op.get("summary") or "")[:200], tags=op.get("tags") or [], params=params,
                                 body_schema=body_schema, body_type=body_type, security=security if isinstance(security, list) else [],
                                 deprecated=bool(op.get("deprecated")), responses=list((op.get("responses") or {}).keys())))
    return ApiSpec(title=str(info.get("title", "API"))[:200], version=str(info.get("version", ""))[:50],
                   spec_version=str(doc.get("openapi") or doc.get("swagger")), servers=servers[:20], base_path=base_path,
                   operations=ops[:2000], security_schemes=schemes, source=source)
