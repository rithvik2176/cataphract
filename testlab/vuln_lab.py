"""Deliberately vulnerable LOCAL test application for validating OWASPScan.

Never expose this to a network. Bind to 127.0.0.1 only. Dangerous behaviours
(command execution, file reads) are *simulated* - nothing is actually executed
or read from disk.

Run:  python -m uvicorn vuln_lab:app --host 127.0.0.1 --port 8099
"""
import html
import re
import sqlite3
import traceback

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO products VALUES (1,'Widget',9.99),(2,'Gadget',19.99),(3,'Doohickey',4.5);
""")
COMMENTS = []

PAGE = """<!doctype html><html><head><title>{title}</title>
<meta name="generator" content="LabCMS 2.1.0">
<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js"></script>
<script src="/static/js/app.js"></script>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@3.3.7/dist/css/bootstrap.min.css">
</head><body><nav><a href="/">Home</a> <a href="/search?q=hello">Search</a> <a href="/product?id=1">Product</a>
<a href="/view?file=about.txt">About</a> <a href="/go?url=/">Go</a> <a href="/login">Login</a> <a href="/guestbook">Guestbook</a>
<a href="/ping?host=example.com">Ping</a> <a href="/order?id=1001">My order</a> <a href="/avatar">Avatar</a>
<a href="/catalog?category=tools">Catalog</a> <a href="/members?name=alice">Members</a> <a href="/import">Import</a></nav><div id="x"></div>{body}</body></html>"""


def page(title, body, status=200):
    r = HTMLResponse(PAGE.format(title=title, body=body), status_code=status)
    r.headers["Server"] = "Apache/2.2.15 (CentOS) PHP/5.6.40"
    r.headers["X-Powered-By"] = "PHP/5.6.40"
    return r


@app.exception_handler(Exception)
async def boom(request, exc):
    return HTMLResponse("<h1>Internal Server Error</h1><pre>Traceback (most recent call last):\n" + html.escape(traceback.format_exc()) + "</pre>", 500)


@app.get("/")
def index():
    r = page("Lab Home", "<h1>Welcome to the lab</h1><p>Test target.</p>")
    r.set_cookie("PHPSESSID", "abc123", httponly=False)
    r.set_cookie("prefs", "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA")
    r.set_cookie("auth_token", _jwt({"sub": "guest", "role": "user"}), httponly=True)  # HS256 with the secret "secret"
    return r


@app.get("/static/js/app.js")
def appjs():
    return Response("var k='AKIAIOSFODNN7EXAMPLE'; document.getElementById('x').innerHTML = location.hash; fetch('/api/v1/profile');",
                    media_type="application/javascript")


@app.get("/api/v1/profile")
def profile(request: Request):
    origin = request.headers.get("origin")
    r = JSONResponse({"user": "alice", "email": "alice@example.com"})
    if origin:
        r.headers["Access-Control-Allow-Origin"] = origin
        r.headers["Access-Control-Allow-Credentials"] = "true"
    return r


@app.post("/api/v1/profile")
async def profile_post(request: Request):
    import json
    data = json.loads(await request.body())  # unhandled on malformed JSON
    return {"ok": True, "data": str(data)[:50]}


@app.get("/search")
def search(q: str = ""):
    return page("Search", f"<h2>Results for {q}</h2><form action='/search'><input name='q' value=\"{html.escape(q)}\"></form>")


@app.get("/product")
def product(id: str = "1"):
    try:
        rows = db.execute(f"SELECT id,name,price FROM products WHERE id = {id}").fetchall()
    except sqlite3.Error as e:
        return page("Error", f"<p>sqlite3.OperationalError: {html.escape(str(e))}</p>", 500)
    body = "".join(f"<div>{r[1]} - ${r[2]}</div>" for r in rows) or "<p>No product</p>"
    return page("Product", body)


@app.get("/view")
def view(file: str = "about.txt"):
    if "passwd" in file and ".." in file:
        return PlainTextResponse("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
    return page("About", "<p>About us page content.</p>")


@app.get("/go")
def go(url: str = "/"):
    return RedirectResponse(url, 302)


@app.get("/ping")
def ping(host: str = ""):
    # SIMULATED command injection: evaluates the scanner's echo/arithmetic canary only.
    out = f"PING {html.escape(host)}: 56 data bytes"
    m = re.search(r"[;|`]\s*echo (\w+)\$\(\((\d+)\+(\d+)\)\)", host)
    if m:
        out += "\n" + m.group(1) + str(int(m.group(2)) + int(m.group(3)))
    return page("Ping", f"<pre>{out}</pre>")


@app.get("/order")
def order(id: int = 1001):
    return page("Order", f"<h2>Order #{id}</h2><p>Customer: user{id % 7}</p><p>Total: ${id % 97}.00</p>")


@app.get("/login")
def login_page():
    return page("Login", """<form method="post" action="/login"><input name="username"><input type="password" name="password">
    <input type="hidden" name="role" value="user"><button>Sign in</button></form>""")


@app.post("/login")
def login(username: str = Form(""), password: str = Form("")):
    return page("Login", "<p>Invalid username or password</p>")


@app.get("/guestbook")
def guestbook():
    items = "".join(f"<li>{c}</li>" for c in COMMENTS[-20:])
    return page("Guestbook", f"<ul>{items}</ul><form method='post' action='/guestbook'><textarea name='comment'></textarea><button>Post</button></form>")


@app.post("/guestbook")
def guestbook_post(comment: str = Form("")):
    COMMENTS.append(comment)
    return RedirectResponse("/guestbook", 303)


@app.get("/.env")
def env():
    return PlainTextResponse("APP_ENV=production\nDB_PASSWORD=SuperSecret123\nAWS_SECRET_ACCESS_KEY=abcdEFGHijkl\n")


@app.get("/.git/HEAD")
def githead():
    return PlainTextResponse("ref: refs/heads/main\n")


UPLOADS = {}


@app.get("/avatar")
def avatar_form():
    return page("Avatar", '<h1>Upload avatar</h1><form method="POST" action="/avatar" enctype="multipart/form-data">'
                          '<input type="text" name="caption" value="me"><input type="file" name="avatar" accept="image/*">'
                          '<button>Upload</button></form>')


@app.post("/avatar")
async def avatar_upload(request: Request):
    """Vulnerable: no type validation, original name kept, served inline from the web root."""
    form = await request.form()
    f = form.get("avatar")
    if f is None or not getattr(f, "filename", None):
        return page("Avatar", "<p>No file</p>", 400)
    name = re.sub(r"[^\w.-]", "_", f.filename)[:80]
    UPLOADS[name] = (await f.read())[:100_000]
    return page("Avatar", f'<p>Saved. <a href="/uploads/{html.escape(name)}">View your file</a></p>')


@app.get("/uploads/{name}")
def uploaded(name: str):
    if name not in UPLOADS:
        return PlainTextResponse("not found", 404)
    body = UPLOADS[name]
    if name.endswith(".php"):  # simulates a PHP handler executing the upload: tags are interpreted, nothing runs
        return HTMLResponse(re.sub(rb"<\?php.*?\?>", b"", body, flags=re.S))
    ctype = {"html": "text/html", "htm": "text/html", "svg": "image/svg+xml"}.get(name.rsplit(".", 1)[-1], "application/octet-stream")
    return Response(body, media_type=ctype)


@app.get("/uploads/")
def uploads():
    return HTMLResponse("<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><a href='a.pdf'>a.pdf</a></body></html>")


@app.get("/robots.txt")
def robots():
    return PlainTextResponse("User-agent: *\nDisallow: /secret-admin/\n")


@app.get("/secret-admin/")
def secret_admin():
    return page("Admin", "<h1>Admin panel</h1><p>Users: 42</p><table><tr><td>alice</td><td>delete</td></tr></table>")


# ---------------------------------------------------------------- weaknesses beyond the classic list
def _jwt(claims, secret="secret"):
    import base64, hashlib, hmac, json
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
    msg = enc({"alg": "HS256", "typ": "JWT"}) + "." + enc(claims)
    sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), msg.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return msg + "." + sig


PRODUCTS = [{"name": "Hammer", "category": "tools"}, {"name": "Saw", "category": "tools"},
            {"name": "Rose", "category": "garden"}, {"name": "Hose", "category": "garden"}, {"name": "Lamp", "category": "home"}]


@app.get("/catalog")
def catalog(request: Request):
    """Simulates Express + MongoDB: qs turns category[$ne]=x into {"$ne": "x"}, passed straight into find()."""
    q = request.query_params
    if "category[$ne]" in q:
        rows = [p for p in PRODUCTS if p["category"] != q["category[$ne]"]]
    elif "category[$eq]" in q:
        rows = [p for p in PRODUCTS if p["category"] == q["category[$eq]"]]
    else:
        rows = [p for p in PRODUCTS if p["category"] == q.get("category", "")]
    items = "".join(f"<li>{html.escape(r['name'])}</li>" for r in rows) or "<li>No products</li>"
    return page("Catalog", f"<h1>Catalog</h1><ul>{items}</ul>")


@app.get("/members")
def members(name: str = ""):
    """Simulates a $where query built from the input: a quote breaks the server-side JavaScript."""
    if "'" in name or '"' in name:
        return HTMLResponse("<pre>MongoServerError: SyntaxError: unterminated string literal in $where</pre>", 500)
    return page("Members", f"<p>Members named {html.escape(name)}: 1</p>")


@app.get("/import")
def import_page():
    return page("Import", '<form method="post" action="/import"><input name="q" value="items"><button>Import</button></form>')


@app.post("/import")
async def import_post(request: Request):
    """Accepts XML with DTD entity expansion on (expat expands internal entities; external ones are never fetched)."""
    body = await request.body()
    if "xml" in request.headers.get("content-type", ""):
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(body)
        except ET.ParseError as e:
            return PlainTextResponse(f"bad xml: {e}", 400)
        return page("Import", "<p>Imported: " + html.escape(" ".join(t for t in root.itertext())) + "</p>")
    return page("Import", "<p>Imported 0 rows</p>")
