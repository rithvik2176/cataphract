"""Write-based authorization tests: they find who may change what, and leave every record as it was."""
import copy
import sys
from pathlib import Path
from typing import Optional

import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testlab"))

from app.apisec import spec as specmod, writes  # noqa: E402
from app.apisec.engine import SENSITIVE_KEYS, ApiTester, Identity  # noqa: E402
from app.models import CONFIRMED, POTENTIAL  # noqa: E402
from tests.test_simulation_engine import T, _ctx, _run  # noqa: E402

USERS = {"t-alice": ("alice", "user"), "t-bob": ("bob", "user"), "t-root": ("root", "admin")}
NOTES = {7: {"id": 7, "owner": "alice", "title": "Plate order", "pinned": True, "views": 3, "updated_at": "2026-01-01"},
         8: {"id": 8, "owner": "bob", "title": "Seal die", "pinned": False, "views": 1, "updated_at": "2026-01-02"}}


class Edit(BaseModel):
    title: Optional[str] = None


class Plan(BaseModel):
    name: str
    price: int


def build(owner_checked=False, role="missing", saves=True, reply="record", careless=False):
    """role: missing | first (a dependency) | late (in the handler)"""
    app, notes, log = FastAPI(), copy.deepcopy(NOTES), []

    def who(request: Request):
        u = USERS.get(request.headers.get("authorization", "")[7:])
        if not u:
            raise HTTPException(401)
        return u

    def admin(u=Depends(who)):
        if role == "first" and u[1] != "admin":
            raise HTTPException(403)
        return u

    @app.get("/notes")
    def mine(u=Depends(who)):
        return [n for n in notes.values() if n["owner"] == u[0]]

    @app.get("/notes/{note_id}")
    def read(note_id: int, u=Depends(who)):
        n = notes.get(note_id)
        if not n or n["owner"] != u[0]:
            raise HTTPException(404)
        n["views"] += 1
        return n

    @app.patch("/notes/{note_id}")
    def change(note_id: int, body: Edit, u=Depends(who)):
        n = notes.get(note_id)
        log.append((u[0], note_id, body.model_dump()))
        if not n or (owner_checked and n["owner"] != u[0]):
            raise HTTPException(404)
        if saves:
            n["updated_at"] = f"2026-02-{len(log):02d}"
            if body.title is not None:
                n["title"] = body.title
            if careless and u[0] != n["owner"]:
                n["pinned"] = False
        return n if reply == "record" else {"ok": True}

    @app.post("/admin/plans")
    def plan(body: Plan, u=Depends(admin)):
        if role == "late" and u[1] != "admin":
            raise HTTPException(403)
        log.append((u[0], "plan", body.model_dump()))
        return {"ok": True}
    return app, notes, log


def scan(app, writes_on=True, idents=("alice", "bob", "root")):
    ctx, s = _ctx(vulnerable=True, app=app)
    ids = [Identity(n, r, {"Authorization": "Bearer " + tok}) for tok, (n, r) in USERS.items() if n in idents]
    t = ApiTester(ctx, specmod.build(app.openapi(), "test"), T, ids, writes_on)

    async def go():
        await t.learn()
        await t.api1_bola()
        await t.api5_functions()
    _run(go())
    return {f.check_id: f for f in s.findings}, t


def test_foreign_write_is_proved_and_changes_nothing_but_the_time():
    app, notes, log = build()
    found, _ = scan(app)
    f = found["API1-BOLA-WRITE"]
    assert f.status == CONFIRMED and "API1-BOLA" not in found                # reading is refused, writing is not
    assert "new updated_at" in f.description and "belongs to 'alice'" in f.description
    assert [(w, n) for w, n, _ in log] == [("bob", 7)] and log[0][2] == {"title": "Plate order"}
    assert {k: v for k, v in notes[7].items() if k not in ("updated_at", "views")} == {k: v for k, v in NOTES[7].items() if k not in ("updated_at", "views")}


def test_checked_ownership_and_no_opt_in_report_nothing():
    app, _, log = build(owner_checked=True, role="first")
    assert "API1-BOLA-WRITE" not in scan(app)[0] and len(log) == 1
    app, _, log = build()
    found, _ = scan(app, writes_on=False)
    assert not log and not {k for k in found if k.endswith("-WRITE")}


def test_a_success_status_alone_is_not_proof():
    found, _ = scan(build(saves=False, reply="ok")[0])
    assert found["API1-BOLA-WRITE"].status == POTENTIAL and "accept such requests and ignore them" in found["API1-BOLA-WRITE"].description
    # a view counter that moves on every read is no sign of a write either
    assert "views" not in found["API1-BOLA-WRITE"].description


def test_the_reply_hands_over_the_record():
    f = scan(build(saves=False)[0])[0]["API1-BOLA-WRITE"]
    assert f.status == CONFIRMED and "did not send" in f.description and "updated_at" in f.description


def test_an_unexpected_change_is_named():
    f = scan(build(careless=True)[0])[0]["API1-BOLA-WRITE"]
    assert f.status == CONFIRMED and "pinned changed" in f.description and "restore this record by hand" in f.description


def _op(method, props, required=()):
    return specmod.Operation(method, "/x/{id}", "", "", [], [], {"type": "object", "properties": props, "required": list(required)},
                             "application/json", [], False, [])


@pytest.mark.parametrize("method,props,required,record,expect", [
    ("patch", ["title", "status"], [], {"title": "a", "status": "open"}, {"title": "a"}),
    ("patch", ["title", "kind"], ["kind"], {"title": "a", "kind": "k"}, {"title": "a", "kind": "k"}),
    ("patch", ["status", "email"], [], {"status": "open", "email": "a@b.c"}, None),            # could set something off
    ("patch", ["title"], [], {"title": "Pl****"}, None),                                         # masked: writing it back would damage it
    ("put", ["title", "size"], [], {"title": "a", "size": 3}, {"title": "a", "size": 3}),
    ("put", ["title", "size"], [], {"title": "a"}, None),                                        # a PUT would blank the size
    ("put", ["title", "password"], [], {"title": "a", "password": "p"}, None),
])
def test_only_bodies_that_change_nothing(method, props, required, record, expect):
    assert writes.same_values_body(_op(method, {p: {} for p in props}, required), record, SENSITIVE_KEYS) == expect


def test_admin_write_validated_before_the_caller():
    app, _, log = build(role="missing")
    f = scan(app)[0]["API5-BFLA-WRITE"]
    assert f.status == POTENTIAL and f.confidence == "firm" and "gets the same answer" in f.description
    assert all(w[1] != "plan" for w in log)                                                    # the function never ran
    assert "API5-BFLA-WRITE" not in scan(build(role="first")[0])[0]
    assert scan(build(role="late")[0])[0]["API5-BFLA-WRITE"].status == POTENTIAL             # cannot be told apart, and says so
    assert scan(build()[0], idents=("alice", "bob"))[0]["API5-BFLA-WRITE"].confidence == "tentative"


def test_open_admin_write_says_nothing_about_roles():
    app = FastAPI()

    @app.post("/admin/plans")
    def plan(body: Plan):
        return {"ok": True}
    assert "API5-BFLA-WRITE" not in scan(app)[0]
