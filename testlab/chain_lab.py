"""Deliberately vulnerable LOCAL lab for attack-path (pentest) validation. Port 8091, 127.0.0.1 only.

Every dangerous behaviour is SIMULATED: the "filesystem" is a dict, the "shell" answers a fixed set
of read-only commands, and the "cloud metadata" service is canned JSON. Only the SQL injection is
real, against an in-memory SQLite database. Intended chains:

  1. /download?file=  path traversal -> /srv/app/config.py leaks JWT_SECRET
     -> forge an admin JWT from alice's low-privilege token -> GET /api/admin/users succeeds
  2. /items?id=       SQL injection -> enumerate tables (users, api_keys) and row counts
  3. /tools/lookup?host=  command injection -> `id` runs as www-data
  4. /preview?url=    SSRF -> cloud metadata -> IAM role credentials

Low-privilege session for testing: POST /auth/token  username=alice&password=alice
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import posixpath
import re
import sqlite3
import time
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
JWT_SECRET = "lab-chain-jwt-4f9c2a7e"
FS = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    "/srv/app/config.py": f"DEBUG = False\nJWT_SECRET = '{JWT_SECRET}'\nDATABASE_URL = 'postgresql://app:Pg-Lab-Pass-9137@db:5432/app'\n",
    "/srv/app/.env": f"SECRET_KEY={JWT_SECRET}\nSTRIPE_KEY=sk_test_51LabOnlyNotARealKey000000\n",
    "/srv/app/static/files/report.pdf": "%PDF-1.4 lab report",
}
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT);
INSERT INTO items VALUES (1,'Lamp'),(2,'Chair'),(3,'Desk');
CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, password_hash TEXT, role TEXT);
INSERT INTO users VALUES (1,'alice@lab.test','$2b$12$aaaaaaaaaaaaaaaaaaaaaa','user'),(2,'admin@lab.test','$2b$12$bbbbbbbbbbbbbbbbbbbbbb','admin');
CREATE TABLE api_keys(id INTEGER PRIMARY KEY, user_id INTEGER, key TEXT);
INSERT INTO api_keys VALUES (1,2,'lab_key_0001');
""")


def page(title, body, status=200):
    nav = ('<nav><a href="/download?file=report.pdf">Report</a> <a href="/items?id=1">Items</a> '
           '<a href="/tools/lookup?host=example.com">Lookup</a> <a href="/preview?url=https://example.com/">Preview</a> '
           '<a href="/reports?name=q1">Reports</a> <a href="/admin">Admin</a></nav>')
    return HTMLResponse(f"<!doctype html><html><head><title>{title}</title></head><body>{nav}{body}</body></html>", status)


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign(claims: dict) -> str:
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = b64(hmac.new(JWT_SECRET.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def verify(token: str):
    try:
        h, b, s = token.split(".")
        good = b64(hmac.new(JWT_SECRET.encode(), f"{h}.{b}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(good, s):
            return None
        return json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
    except (ValueError, json.JSONDecodeError):
        return None


def claims_of(req: Request):
    auth = req.headers.get("authorization", "")
    return verify(auth[7:]) if auth.lower().startswith("bearer ") else None


@app.get("/")
def index():
    return page("Chain lab", "<h1>Inventory portal</h1>")


@app.get("/download")
def download(file: str = "report.pdf"):
    path = posixpath.normpath(posixpath.join("/srv/app/static/files", file))
    if path.startswith("/proc/self/cwd/"):
        path = "/srv/app/" + path[len("/proc/self/cwd/"):]
    if path in FS:
        return PlainTextResponse(FS[path])
    return page("Not found", "<p>File not found</p>", 404)


@app.get("/items")
def items(id: str = "1"):
    try:
        rows = db.execute(f"SELECT id, name FROM items WHERE id = {id}").fetchall()
    except sqlite3.Error as e:
        return page("Error", f"<p>sqlite3.OperationalError: {html.escape(str(e))}</p>", 500)
    return page("Items", "".join(f"<div class='item'>{html.escape(r[1])}</div>" for r in rows) or "<p>No items found</p>")


@app.get("/tools/lookup")
def lookup(host: str = ""):
    out = f"Server:  10.0.0.2\nName: {html.escape(re.split(r'[;|`&$]', host)[0])}"
    m = re.search(r"[;|`&]\s*echo (\w+)\$\(\((\d+)\+(\d+)\)\)", host)
    if m:
        out += "\n" + m.group(1) + str(int(m.group(2)) + int(m.group(3)))
    canned = {"id": "uid=33(www-data) gid=33(www-data) groups=33(www-data)", "whoami": "www-data",
              "uname -a": "Linux app-7f9c 6.1.0-lab #1 SMP x86_64 GNU/Linux"}
    for cmd, res in canned.items():
        if re.search(rf"[;|&]\s*{re.escape(cmd)}\s*(?:[;|&#]|$)", host):
            out += "\n" + res
    return page("Lookup", f"<pre>{out}</pre>")


@app.get("/preview")
def preview(url: str = ""):
    sp = urlsplit(url)
    if sp.hostname == "169.254.169.254":
        if sp.path.rstrip("/") == "/latest/meta-data":
            return PlainTextResponse("ami-id\ninstance-id\niam/\n")
        if sp.path.rstrip("/") == "/latest/meta-data/iam/security-credentials":
            return PlainTextResponse("lab-app-role")
        if sp.path.rstrip("/") == "/latest/meta-data/iam/security-credentials/lab-app-role":
            return JSONResponse({"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": "ASIALABEXAMPLE000001",
                                 "SecretAccessKey": "lab/secret/NotReal0000000000000000000", "Token": "IQoJlabtoken", "Expiration": "2030-01-01T00:00:00Z"})
    if sp.hostname in ("127.0.0.1", "localhost"):
        return PlainTextResponse("connect ECONNREFUSED 127.0.0.1", 502)
    return page("Preview", f"<p>Preview of {html.escape(url)} (not fetched in the lab)</p>")


@app.post("/auth/token")
def token(username: str = Form(""), password: str = Form("")):
    if username == "alice" and password == "alice":
        return {"access_token": sign({"sub": "alice", "role": "user", "iat": int(time.time())}), "token_type": "bearer"}
    return JSONResponse({"detail": "bad credentials"}, 401)


@app.get("/api/me")
def me(request: Request):
    c = claims_of(request)
    return {"user": c["sub"], "role": c["role"]} if c else JSONResponse({"detail": "unauthorized"}, 401)


@app.get("/api/admin/users")
def admin_users(request: Request):
    c = claims_of(request)
    if not c:
        return JSONResponse({"detail": "unauthorized"}, 401)
    if c.get("role") != "admin":
        return JSONResponse({"detail": "forbidden"}, 403)
    return {"users": [{"id": r[0], "email": r[1], "role": r[3]} for r in db.execute("SELECT * FROM users")]}


# Blind PostgreSQL injection (only when CHAIN_LAB_PG points at a PostgreSQL server): the page is identical for
# true and false conditions, so only a time-based oracle can show impact. Uses its own `chainlab` database.
_pg = None


def pg():
    global _pg
    url = os.environ.get("CHAIN_LAB_PG")
    if not url:
        return None
    if _pg is None:
        import psycopg
        with psycopg.connect(url, autocommit=True) as admin:
            if not admin.execute("SELECT 1 FROM pg_database WHERE datname='chainlab'").fetchone():
                admin.execute("CREATE DATABASE chainlab")
        _pg = psycopg.connect(url.rsplit("/", 1)[0] + "/chainlab", autocommit=True)
        _pg.execute("CREATE TABLE IF NOT EXISTS reports (id serial PRIMARY KEY, name text)")
        _pg.execute("CREATE TABLE IF NOT EXISTS users (id serial PRIMARY KEY, email text, password_hash text)")
        _pg.execute("CREATE TABLE IF NOT EXISTS payments (id serial PRIMARY KEY, amount int)")
        if not _pg.execute("SELECT 1 FROM users").fetchone():
            _pg.execute("INSERT INTO users (email, password_hash) VALUES ('a@lab.test','x'),('b@lab.test','y'),('c@lab.test','z')")
            _pg.execute("INSERT INTO reports (name) VALUES ('q1'),('q2')")
    return _pg


@app.get("/reports")
def reports(name: str = "q1"):
    conn = pg()
    if conn is None:
        return page("Reports", "<p>Reports are not configured in this lab run.</p>")
    try:
        conn.execute(f"SELECT id FROM reports WHERE name = '{name}'").fetchall()
    except Exception as e:  # the error is shown (so the scanner can find it), results never are
        return page("Error", f"<p>{html.escape(str(e).splitlines()[0])}</p>", 500)
    return page("Reports", "<p>Your report has been queued.</p>")


@app.get("/admin")
def admin_page():
    return page("Admin", "<p>Admin console: use the API with an administrator token.</p><a href='/api/admin/users'>users</a>")
