"""The per-identity crawl: a page visible to one role only is found and tested, and nothing is claimed from pages that
some identity could not load."""
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testlab"))

from app.models import CONFIRMED, ApiIdentity  # noqa: E402
from app.simulation import engine, recon  # noqa: E402
from app.simulation.model import build_model  # noqa: E402
from tests.test_simulation_engine import ALICE, BOB, ROOT_ADMIN, T, _ctx, _run  # noqa: E402

WHO = {"sid-alice": "user", "sid-bob": "user", "sid-root": "admin", "sid-mia": "manager"}
MIA = ApiIdentity(name="mia", role="manager", headers={"Cookie": "sid=sid-mia"})
SUMMARY = {"pages": [{"url": T + "/", "status": 200, "title": "Shop"}], "endpoints": [], "js_endpoints": [], "forms": []}


def _app(vulnerable=True, hits=None, bob_error=False):
    """The administrator's home links to pages nobody else is told about."""
    app = FastAPI()

    def page(body, status=200):
        return HTMLResponse(f"<html><body>{body}</body></html>", status_code=status)

    @app.middleware("http")
    async def record(request: Request, call_next):
        if hits is not None:
            hits.append(str(request.url)[len(T):])
        return await call_next(request)

    def role(request):
        return WHO.get(request.cookies.get("sid", ""))

    @app.get("/")
    def home(request: Request):
        r = role(request)
        if r is None:
            return page("<h1>Shop</h1><a href='/about'>About</a>")
        return RedirectResponse("/home", 302)

    @app.get("/home")
    def signed_in_home(request: Request):
        links = {"user": "<a href='/inbox'>Inbox</a>", "manager": "<a href='/rota'>Rota</a>",
                 "admin": "<a href='/insights'>Insights</a> <a href='/finance'>Finance</a> <a href='/logout'>Log out</a> "
                          "<a href='/people/7/approve'>Approve</a> <a href='/people?impersonate=7'>Become</a> "
                          "<a href='/sales.do?start=20'>Sales</a> <a href='http://other.test/x'>Partner</a> <a href='/book.pdf'>PDF</a>",
                 None: ""}
        return page("<h1>Home</h1>" + links[role(request)])

    @app.get("/insights")
    def insights(request: Request):
        r = role(request)
        if r in ("user", "manager") or (r is None and not vulnerable):
            return page("<h1>Forbidden</h1>", 403 if r else 401)
        return page("<h1>Insights</h1><p>Revenue 1,204,000. Margin 31 percent. Churn 2.1 percent.</p>")

    @app.get("/finance")
    @app.get("/rota")
    @app.get("/sales.do")
    def open_to_every_account(request: Request):
        if role(request) is None:
            return page("<h1>Please log in</h1>", 401)
        return page("<h1>Internal</h1><p>Payroll run 12 closes on Friday. Bank file pending.</p>")

    @app.get("/inbox")
    def inbox(request: Request):
        if bob_error and request.cookies.get("sid") == "sid-bob":
            return page("oops", 500)
        return page("<a href='/notices/5'>Notice</a>") if role(request) else page("no", 401)

    @app.get("/notices/{nid}")
    def notice(nid: int, request: Request):
        return page("<h1>Office closed on Monday</h1><p>For all staff and customers.</p>") if role(request) else page("no", 401)

    @app.get("/{rest:path}")
    def anything(rest: str):
        return page("other")
    return app


def _simulate(idents, **kw):
    hits = []
    ctx, scan = _ctx(vulnerable=True, summary=SUMMARY, app=_app(hits=hits, **kw))
    return _run(engine.run_simulation(ctx, identities=idents)), scan, hits


def test_a_page_only_one_role_is_linked_to_is_found_and_tested():
    res, scan, _ = _simulate([ALICE, BOB, ROOT_ADMIN])
    found = [f for f in scan.findings if f.check_id == "SIM-UNAUTH-ACCESS"]
    assert [f.url for f in found] == [T + "/insights"] and found[0].status == CONFIRMED
    assert "/insights" in res["identity_crawl"]["new_routes"]
    row = next(a for a in res["role_matrix"]["rows"] if a["route"] == "/insights")
    assert row["shown"] == ["root"] and row["opened"] == ["root"] and row["refused"] == {"alice": 403, "bob": 403}

    res, scan, _ = _simulate([ALICE, BOB, ROOT_ADMIN], vulnerable=False)
    assert not [f for f in scan.findings if f.check_id.startswith("SIM-")]
    tested = {r["hypothesis"]["route"]: r["outcome"]["result"] for r in res["hypothetical"] if r["hypothesis"]["kind"] == "unauth_access"}
    assert tested["/insights"] == "refuted"


def test_a_page_open_to_a_role_it_is_not_linked_for_needs_review_and_is_no_finding():
    res, scan, _ = _simulate([ALICE, BOB, ROOT_ADMIN, MIA], vulnerable=False)
    assert not [f for f in scan.findings if f.check_id.startswith("SIM-")]
    review = {r["hypothesis"]["route"]: r for r in res["hypothetical"] if r["hypothesis"]["kind"] == "role_page"}
    assert set(review) == {"/finance", "/rota", "/sales.do"}             # not /inbox: linked for ordinary users
    assert review["/rota"]["hypothesis"]["boundary"] == "user->manager"
    for r in review.values():
        assert r["outcome"]["result"] == "inconclusive" and "Needs review" in r["outcome"]["detail"]


def test_links_that_act_files_and_other_sites_are_never_opened():
    _, _, hits = _simulate([ALICE, ROOT_ADMIN])
    assert "/sales.do?start=20" in hits and "/insights" in hits
    assert not [h for h in hits if "approve" in h or "logout" in h or "impersonate" in h or h.endswith(".pdf") or "other" in h]


@pytest.mark.parametrize("url,ok", [("/orders?page=2", True), ("/home.do", True), ("/reports/2025", True), ("/users/3/disable", False),
                                    ("/users?op=resetPassword", False), ("/a?do=run", False), ("/account/delete", False), ("/x.zip", False),
                                    ("/invoices/9/%61pprove", False), ("/candles", True), ("/address-book", True)])
def test_which_links_count_as_pages(url, ok):
    assert recon._safe(T + url) is ok


def test_an_object_is_not_owned_when_the_other_user_could_not_load_the_page():
    """bob's inbox fails, so not seeing the notice there says nothing; before, it would have been reported as an IDOR."""
    res, scan, _ = _simulate([ALICE, BOB], bob_error=True)
    assert res["model"]["counts"]["owned_objects"] == 0
    assert not [f for f in scan.findings if f.check_id == "SIM-IDOR-CONFIRMED"]


def test_a_page_is_loaded_as_every_identity_or_not_at_all():
    ctx, _ = _ctx(vulnerable=True, summary=SUMMARY, app=_app())
    m = build_model(T, SUMMARY, [], identities=[ALICE, BOB, ROOT_ADMIN])
    res = _run(recon.crawl_as_identities(ctx, m, {}, budget=8))
    assert res.requests == 6 == ctx.client.count and res.pages == 2 and res.left > 0

    ctx, _ = _ctx(vulnerable=True, summary=SUMMARY, app=_app())
    ctx.client.max = 30
    out = _run(engine.run_simulation(ctx, identities=[ALICE, BOB, ROOT_ADMIN]))
    assert any("were not visited" in n for n in out["notes"]) and ctx.client.count <= 30


def test_robots_rules_apply_when_the_scan_respects_them():
    summary = {**SUMMARY, "robots_disallow": ["/insights"]}
    hits = []
    ctx, _ = _ctx(vulnerable=True, summary=summary, app=_app(hits=hits))
    ctx.cfg.respect_robots = True
    _run(engine.run_simulation(ctx, identities=[ALICE, ROOT_ADMIN]))
    assert "/finance" in hits and "/insights" not in hits


ORDERS = {301: ("alice", "Brass hinges, 40 pieces", "4111"), 302: ("bob", "Oak veneer, 12 sheets", "5500"), 303: ("bob", "Linseed oil", "5500")}


def _spa(vulnerable=True):
    """A single-page shop: the page has no object links; its script asks /api/orders, which lists the user's orders."""
    from fastapi.responses import JSONResponse
    app = FastAPI()

    def who(request):
        return {"sid-alice": "alice", "sid-bob": "bob"}.get(request.cookies.get("sid", ""))

    @app.get("/")
    def shell():
        return HTMLResponse("<html><body><div id=app></div><script>fetch('/api/orders').then(r => r.json()).then(show)</script></body></html>")

    @app.get("/api/orders")
    def orders(request: Request):
        u = who(request)
        if not u:
            return JSONResponse({"error": "sign in"}, 401)
        return {"orders": [{"id": n, "item": item, "links": {"self": f"/api/orders/{n}"}} for n, (o, item, _) in ORDERS.items() if o == u]}

    @app.get("/api/orders/{oid}")
    def order(oid: int, request: Request):
        u = who(request)
        if not u:
            return JSONResponse({"error": "sign in"}, 401)
        if oid not in ORDERS:
            return JSONResponse({"error": "none"}, 404)
        owner, item, card = ORDERS[oid]
        if not vulnerable and owner != u:
            return JSONResponse({"error": "not yours"}, 403)
        return {"id": oid, "owner": owner, "item": item, "card_last4": card, "total": 120 + oid}
    return app


@pytest.mark.parametrize("vulnerable", [True, False])
def test_objects_a_single_page_app_lists_in_json_are_tested(vulnerable):
    summary = {**SUMMARY, "js_endpoints": [T + "/api/orders"]}
    ctx, scan = _ctx(vulnerable=True, summary=summary, app=_spa(vulnerable))
    res = _run(engine.run_simulation(ctx, identities=[ALICE, BOB]))
    idor = [f for f in scan.findings if f.check_id == "SIM-IDOR-CONFIRMED"]
    assert res["model"]["counts"]["owned_objects"] >= 2
    if vulnerable:
        assert idor and all("/api/orders/30" in f.url for f in idor) and idor[0].status == CONFIRMED
    else:
        assert not idor


def test_which_json_answers_name_objects():
    from types import SimpleNamespace
    import json as js

    def refs(data, url=T + "/api/orders"):
        body = js.dumps(data).encode()
        return recon._json_refs(SimpleNamespace(body=body, text=body.decode(), content_type="application/json"), url)
    assert refs([{"id": 7}, {"id": "a-9"}, {"id": True}, {"name": "x"}]) == {T + "/api/orders/7", T + "/api/orders/a-9"}
    assert refs({"data": [{"uuid": "5f1c"}]}) == {T + "/api/orders/5f1c"}
    assert refs({"id": 7, "item": "x"}, T + "/api/orders/7") == set()          # one record, not a list
    assert refs({"next": {"href": "/api/orders?page=2"}, "links": [{"url": "https://elsewhere.test/x"}, {"self": "//cdn.test/a"}]}) \
        == {T + "/api/orders?page=2", "https://elsewhere.test/x"}
    assert refs([{"id": "../../admin"}]) == set()


def test_each_object_of_a_route_is_tried_by_a_different_user():
    from app.simulation.agents import ApiAgent
    carol = ApiIdentity(name="carol", role="user", headers={"Cookie": "sid=sid-carol"})
    m = build_model(T, SUMMARY, [], identities=[ALICE, BOB, carol])
    m.owned_objects = {"alice": {T + "/orders/1", T + "/orders/2", T + "/orders/3"}, "bob": {T + "/orders/9"}}
    tried = sorted((h.params["owner"], h.params["url"][len(T):], h.params["attacker"]) for h in ApiAgent().propose(m))
    assert tried == [("alice", "/orders/1", "bob"), ("alice", "/orders/2", "carol"), ("bob", "/orders/9", "alice")]
