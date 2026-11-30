"""Public site: clean routes, internal links resolve, contact form limits, and catalog honesty for the pricing page."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app import catalog, store  # noqa: E402
from app.main import SITE_PAGES, app  # noqa: E402

SITE = Path(__file__).resolve().parents[2] / "frontend" / "site"


def test_pages_served_and_links_resolve():
    tc = TestClient(app)
    for slug in SITE_PAGES:
        r = tc.get(f"/{slug}")
        assert r.status_code == 200 and "<title>" in r.text and "Content-Security-Policy" in r.headers, slug
        for href in set(re.findall(r'href="(/[^"#?]*)', r.text)):
            if href in ("/", "/static/favicon.svg") or href.startswith(("/static/", "/docs/")):
                assert tc.get(href).status_code == 200, (slug, href)
            else:
                assert href.strip("/") in SITE_PAGES, (slug, href)
    assert "Sign in" not in tc.get("/home").text                      # marketing page, not the console
    assert tc.get("/healthz").status_code == 200                       # earlier routes still win


def test_no_inline_scripts_so_csp_holds():
    for f in SITE.glob("*.html"):
        assert not re.search(r"<script(?![^>]*\bsrc=)", f.read_text(encoding="utf-8")), f.name


def test_contact_form_validation_and_daily_cap():
    store.init()
    tc = TestClient(app, client=("203.0.113." + str(abs(hash(store.new_id("x"))) % 250), 50000))
    h = {"X-Cataphract-CSRF": "1"}
    assert tc.post("/api/contact", json={"name": "A", "email": "not-an-email", "message": "hi"}, headers=h).status_code == 400
    codes = [tc.post("/api/contact", json={"name": "A", "email": "a@corp.test", "message": "hi"}, headers=h).status_code for _ in range(6)]
    assert codes[:5] == [201] * 5 and codes[5] == 429


def test_pricing_data_marks_unimplemented():
    pub = catalog.public(catalog.DEFAULT_CATALOG)
    for div, tiers in pub["divisions"].items():
        for t, spec in tiers.items():
            for cap in spec["capabilities"]:
                assert "implemented" in pub["capabilities"][cap]
    js = (SITE / "site.js").read_text(encoding="utf-8")
    assert "capOk" in js and "Not available yet" in js            # unimplemented capabilities are never listed as included


def test_hsts_only_in_production_over_https(monkeypatch):
    from app import config
    tc = TestClient(app)
    assert "strict-transport-security" not in tc.get("/").headers          # development: never pin HSTS on localhost
    monkeypatch.setattr(config, "PRODUCTION", True)
    monkeypatch.setattr(config, "PUBLIC_URL", "https://app.example.test")
    assert tc.get("/").headers["strict-transport-security"].startswith("max-age=31536000")
    monkeypatch.setattr(config, "PUBLIC_URL", "http://app.example.test")
    assert "strict-transport-security" not in tc.get("/").headers


def test_docs_pages_are_current_and_served():
    """The published /docs pages are rendered from docs/*.md; they must match what build.py produces now."""
    sys.path.insert(0, str(SITE))
    import importlib
    build = importlib.import_module("build")
    tc = TestClient(app)
    for _, items in build.DOC_GROUPS:
        for src, slug, _ in items:
            out = SITE / ("docs.html" if not slug else f"docs/{slug}.html")
            assert out.read_text(encoding="utf-8") == build.doc_page(src, slug), f"{out.name} is stale: run frontend/site/build.py"
            r = tc.get("/docs" + (f"/{slug}" if slug else ""))
            assert r.status_code == 200 and "<article class=\"doc\">" in r.text
    assert tc.get("/docs/not-a-guide").status_code == 404
    assert tc.get("/docs/API-REFERENCE").status_code == 404
