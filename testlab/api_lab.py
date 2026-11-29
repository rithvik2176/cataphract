"""Deliberately vulnerable LOCAL REST API for validating Cataphract's API security tests.

Bind to 127.0.0.1 only. Contains intentional OWASP API Top 10 flaws AND correctly
implemented negative controls (to measure false positives). Nothing is fetched or
executed for real: the "SSRF" endpoint is simulated.

Run: python -m uvicorn api_lab:app --host 127.0.0.1 --port 8096
Test users: alice / alice-pass-123 (user), bob / bob-pass-123 (user), root / root-pass-123 (admin)
"""
import base64
import hashlib
import hmac
import json
import sqlite3
import traceback
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

app = FastAPI(title="Lab Shop API", version="2.0.0",
              servers=[{"url": "/"}, {"url": "https://staging-api.labshop.internal"}])
SECRET = b"lab-jwt-secret"
bearer = HTTPBearer(auto_error=False)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO products VALUES (1,'Widget',9.99),(2,'Gadget',19.99);
""")
USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@lab.test", "role": "user", "password": "alice-pass-123",
        "password_hash": "$2b$12$alicehashalicehashalicehash", "ssn": "123-45-6789"},
    2: {"id": 2, "username": "bob", "email": "bob@lab.test", "role": "user", "password": "bob-pass-123",
        "password_hash": "$2b$12$bobhashbobhashbobhashbobhash", "ssn": "987-65-4321"},
    3: {"id": 3, "username": "root", "email": "root@lab.test", "role": "admin", "password": "root-pass-123",
        "password_hash": "$2b$12$roothashroothashroothash", "ssn": "000-00-0000"},
}
ORDERS = {101: {"id": 101, "user_id": 1, "item": "Widget", "total": 9.99}, 102: {"id": 102, "user_id": 2, "item": "Gadget", "total": 19.99}}
INVOICES = {501: {"id": 501, "user_id": 1, "amount": 120.0, "iban": "DE89370400440532013000"},
            502: {"id": 502, "user_id": 2, "amount": 80.0, "iban": "GB29NWBK60161331926819"}}


def b64(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def make_token(uid: int) -> str:
    h, p = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()), b64(json.dumps({"sub": uid}).encode())
    sig = b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def decode(tok: str) -> Optional[dict]:
    try:
        h, p, s = tok.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(h + "=="))
        body = json.loads(base64.urlsafe_b64decode(p + "=="))
    except Exception:
        return None
    if hdr.get("alg", "").lower() == "none":  # VULN: unsigned tokens accepted
        return body
    good = b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return body if hmac.compare_digest(good, s) else None


def current_user(cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer)) -> dict:
    claims = decode(cred.credentials) if cred else None
    if not claims or claims.get("sub") not in USERS:
        raise HTTPException(401, "Not authenticated")
    return USERS[claims["sub"]]


def optional_user(cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer)):
    return None  # VULN helper: declares bearer auth in the OpenAPI spec but never enforces it


@app.exception_handler(Exception)
async def boom(request, exc):
    return JSONResponse({"error": "internal", "trace": traceback.format_exc()}, status_code=500)


class Login(BaseModel):
    username: str
    password: str


@app.post("/api/v2/login")
def login(body: Login):
    u = next((u for u in USERS.values() if u["username"] == body.username and u["password"] == body.password), None)
    if not u:
        raise HTTPException(401, "bad credentials")
    return {"access_token": make_token(u["id"]), "token_type": "bearer"}


def public(u):
    return {k: u[k] for k in ("id", "username", "email", "role")}


@app.get("/api/v2/me")
def me(user=Depends(current_user)):
    return public(user)  # negative control: no sensitive fields


@app.get("/api/v2/users/{user_id}")
def get_user(user_id: int, user=Depends(current_user)):
    u = USERS.get(user_id)  # VULN BOLA: no ownership check; VULN excessive data exposure
    if not u:
        raise HTTPException(404, "not found")
    return {k: v for k, v in u.items() if k != "password"}


@app.get("/api/v2/orders")
def my_orders(user=Depends(current_user)):
    return [o for o in ORDERS.values() if o["user_id"] == user["id"]]


@app.get("/api/v2/orders/{order_id}")
def get_order(order_id: int, user=Depends(current_user)):
    o = ORDERS.get(order_id)  # negative control: ownership enforced
    if not o or o["user_id"] != user["id"]:
        raise HTTPException(404, "not found")
    return o


@app.get("/api/v2/invoices")
def my_invoices(user=Depends(current_user)):
    return [i for i in INVOICES.values() if i["user_id"] == user["id"]]


@app.get("/api/v2/invoices/{invoice_id}")
def get_invoice(invoice_id: int, user=Depends(current_user)):
    inv = INVOICES.get(invoice_id)  # VULN BOLA
    if not inv:
        raise HTTPException(404, "not found")
    return inv


@app.get("/api/v2/admin/users")
def admin_users(user=Depends(current_user)):
    return [public(u) for u in USERS.values()]  # VULN BFLA: no role check


@app.get("/api/v2/admin/stats")
def admin_stats(user=Depends(current_user)):
    if user["role"] != "admin":  # negative control: role enforced
        raise HTTPException(403, "admins only")
    return {"users": len(USERS), "orders": len(ORDERS)}


@app.get("/api/v2/reports")
def reports(user=Depends(optional_user)):
    return {"revenue": 29.98, "orders": 2}  # VULN broken auth: spec says bearer, not enforced


@app.get("/api/v2/products")
def products(search: str = "", limit: int = 20):
    rows = db.execute(f"SELECT id,name,price FROM products WHERE name LIKE '%{search}%' LIMIT {limit}").fetchall()  # VULN SQLi
    return [{"id": r[0], "name": r[1], "price": r[2]} for r in rows]


@app.get("/api/v2/preview")
def preview(url: str):
    # SIMULATED SSRF: pretends to fetch server-side and leaks the network error.
    if "127.0.0.1" in url or "localhost" in url:
        return JSONResponse({"error": f"HTTPConnectionPool(host='127.0.0.1', port=1): Max retries exceeded with url: / "
                                      f"(Caused by NewConnectionError: Failed to establish a new connection: [Errno 111] Connection refused)"}, 502)
    if "169.254.169.254" in url:
        return {"content": "ami-id\ninstance-id\nhostname\niam/"}
    return {"content": "<html>preview</html>"}


class Profile(BaseModel):
    email: Optional[str] = None
    model_config = {"extra": "allow"}


@app.patch("/api/v2/me")
def update_me(body: Profile, user=Depends(current_user)):
    for k, v in body.model_dump(exclude_none=True).items():  # VULN mass assignment (role, ...)
        if k != "id":
            user[k] = v
    return public(user)


@app.post("/api/v2/feedback")
def feedback(payload: dict, user=Depends(current_user)):
    return {"received": len(json.dumps(payload))}


# Old API version, not in the spec, still deployed (improper inventory) - and leaks data without auth
@app.get("/api/v1/users/{user_id}", include_in_schema=False)
def old_user(user_id: int):
    u = USERS.get(user_id)
    return {k: v for k, v in u.items() if k != "password"} if u else {}
