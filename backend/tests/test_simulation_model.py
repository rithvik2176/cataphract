"""The application model is built passively from scan data (no requests)."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.simulation import build_model
from app.simulation.model import template_of


def test_template_collapses_object_ids():
    assert template_of("/orders/1024") == "/orders/{id}"
    assert template_of("/users/550e8400-e29b-41d4-a716-446655440000/profile") == "/users/{id}/profile"
    assert template_of("/about") == "/about"


def _summary():
    return {
        "pages": [{"url": "https://app.test/", "status": 200, "title": "Home"},
                  {"url": "https://app.test/admin/users", "status": 200, "title": "Admin"}],
        "endpoints": [{"url": "https://app.test/api/orders/42", "params": ["order_id"]},
                      {"url": "https://app.test/profile", "params": ["name"]}],
        "js_endpoints": ["/api/internal/metrics"],
        "forms": [{"action": "https://app.test/login", "method": "POST",
                   "inputs": [{"name": "user", "type": "text"}, {"name": "pw", "type": "password"}],
                   "has_password": True}],
    }


def test_build_model_surface_roles_boundaries():
    idents = [SimpleNamespace(name="alice", role="user", headers={"Cookie": "s=alice"}),
              SimpleNamespace(name="root", role="admin", headers={"Authorization": "Bearer x"})]
    m = build_model("https://app.test", _summary(), findings=[], identities=idents,
                    shared={"controls": {"jwt": {}}})

    # route templating + classification
    assert "/api/orders/{id}" in m.routes
    assert m.routes["/admin/users"].is_admin
    assert m.routes["/api/orders/{id}"].is_api and m.routes["/api/orders/{id}"].has_path_id

    # identities / roles / auth mechanisms
    assert {i.name for i in m.identities} == {"anonymous", "alice", "root"}
    assert "admin" in m.roles
    assert {"cookie", "bearer", "jwt", "form-login"} <= m.auth_mechanisms

    # object routes (IDOR candidates) and boundaries
    assert any(r.has_path_id for r in m.object_routes())
    kinds = {b.kind for b in m.boundaries}
    assert {"auth", "privilege", "origin", "internal"} <= kinds

    d = m.to_dict()
    assert d["counts"]["admin_routes"] >= 1
    # no secrets leak into the serialised model
    assert "Bearer x" not in str(d) and "s=alice" not in str(d)


def test_idor_finding_marks_id_param():
    s = {"endpoints": [{"url": "https://app.test/doc", "params": ["docid"]}]}
    f = [{"check_id": "A01-IDOR", "url": "https://app.test/doc", "parameter": "docid"}]
    m = build_model("https://app.test", s, findings=f)
    assert "docid" in m.routes["/doc"].id_params
