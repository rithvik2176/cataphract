"""Unit tests for API security testing: spec parsing, ownership learning, redaction, SQL playbook."""
import ast
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.apisec import spec as specmod  # noqa: E402
from app.models import ScanConfig  # noqa: E402
from app.remediation.playbooks import _parameterize, _parts  # noqa: E402

SWAGGER2_YAML = """
swagger: "2.0"
info: {title: Legacy, version: "1"}
host: internal-api.dev.example.com
basePath: /api
securityDefinitions: {key: {type: apiKey, in: header, name: X-API-Key}}
security: [{key: []}]
paths:
  /items/{itemId}:
    parameters: [{name: itemId, in: path, required: true, type: integer}]
    get: {operationId: getItem, responses: {"200": {description: ok}}}
  /login:
    post:
      security: []
      parameters: [{name: body, in: body, schema: {$ref: "#/definitions/Login"}}]
      responses: {"200": {description: ok}}
definitions:
  Login: {type: object, properties: {user: {type: string}, password: {type: string, format: password}}}
"""


def test_swagger2_yaml_parsing():
    s = specmod.build(specmod.parse_text(SWAGGER2_YAML), "uploaded")
    ops = {o.key(): o for o in s.operations}
    assert s.base_path == "/api" and s.servers == ["https://internal-api.dev.example.com/api"]
    item = ops["GET /items/{itemId}"]
    assert item.requires_auth and item.path_params[0].name == "itemId" and item.path_params[0].example == 1
    login = ops["POST /login"]
    assert not login.requires_auth and set(login.body_schema["properties"]) == {"user", "password"}


def test_ref_cycles_do_not_hang():
    doc = {"openapi": "3.0.0", "info": {}, "paths": {"/a": {"get": {"responses": {"200": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Node"}}}}}}}},
           "components": {"schemas": {"Node": {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}}}}}
    assert len(specmod.build(doc, "x").operations) == 1


def test_non_spec_rejected():
    with pytest.raises(specmod.SpecError):
        specmod.parse_text('{"hello": "world"}')


def test_ownership_excludes_shared_listings():
    from types import SimpleNamespace
    from app.apisec.engine import ApiTester, Identity
    t = ApiTester(SimpleNamespace(), SimpleNamespace(operations=[], base_path=""), "http://x", [Identity("a", "user", {}), Identity("b", "user", {})], False)
    op_me = specmod.Operation("get", "/me", "me", "", [], [], None, None, [{"bearer": []}], False, [])
    op_all = specmod.Operation("get", "/admin/users", "all", "", [], [], None, None, [{"bearer": []}], False, [])
    per_a, per_b = {}, {}
    t._harvest(per_a, op_me, {"id": 1})
    t._harvest(per_b, op_me, {"id": 2})
    assert per_a["user_id"] == {"1"} and per_b["user_id"] == {"2"}
    shared_a, shared_b = {}, {}
    t._harvest(shared_a, op_all, [{"id": 1}, {"id": 2}])
    t._harvest(shared_b, op_all, [{"id": 1}, {"id": 2}])
    keys = set(shared_a) | set(shared_b)
    shared = {k: shared_a.get(k, set()) & shared_b.get(k, set()) for k in keys}
    assert all(not (shared_a[k] - shared[k]) for k in shared_a)  # nothing owned from a listing both identities see


def test_config_redaction_hides_credentials():
    c = ScanConfig(custom_headers={"Cookie": "session=abc"}, api={"identities": [{"name": "a", "headers": {"Authorization": "Bearer secret"}}],
                                                                  "spec_text": "openapi: 3.0.0"})
    d = c.redacted()
    blob = str(d)
    assert "secret" not in blob and "session=abc" not in blob and "[redacted]" in blob
    assert c.modules[0] == "API1"  # API config switches default modules


def _p(code):
    text = "x=" + code
    return _parameterize(text, _parts(ast.parse(text).body[0].value), "qmark")


def test_sql_playbook_binds_whole_quoted_literal():
    assert _p("""f"SELECT * FROM p WHERE n LIKE '%{s}%' LIMIT {l}\"""") == ("SELECT * FROM p WHERE n LIKE ? LIMIT ?", ["'%' + str(s) + '%'", "l"])
    assert _p("""f"SELECT * FROM t WHERE id = '{i}'\"""") == ("SELECT * FROM t WHERE id = ?", ["i"])
    sql, params = _p("""f"SELECT 1 WHERE a = 'it''s {x}' AND c = 'o''k'\"""")
    assert sql == "SELECT 1 WHERE a = ? AND c = 'o''k'" and eval(params[0], {"x": "y"}) == "it's y"
