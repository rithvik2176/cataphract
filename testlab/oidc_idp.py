"""Minimal mock OpenID Connect provider for testing Cataphract SSO. LOCAL TEST USE ONLY.

Implements discovery, /authorize (auto-approves; ?login_hint=email picks the user),
/token (authorization_code + PKCE S256, client_secret_post/basic) and /jwks.
POST /test/mode {"mode": ...} makes the next tokens malicious, to verify the relying party rejects them:
  normal | wrong_aud | wrong_iss | wrong_nonce | unverified_email | bad_sig | expired | alg_none
Run: python -m uvicorn oidc_idp:app --host 127.0.0.1 --port 8093
"""
import base64
import hashlib
import secrets
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

ISSUER = "http://127.0.0.1:8093"
CLIENTS = {"cataphract-test": {"secret": "test-client-secret-for-lab-only", "redirects": {"http://127.0.0.1:8000/auth/sso/callback"}}}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "lab-key-1"
CODES = {}
STATE = {"mode": "normal"}
app = FastAPI()


def b64u(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


@app.get("/.well-known/openid-configuration")
def discovery():
    return {"issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/authorize", "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks", "response_types_supported": ["code"], "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"]}


@app.get("/jwks")
def jwks():
    n = KEY.public_key().public_numbers()
    return {"keys": [{"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256", "n": b64u(n.n), "e": b64u(n.e)}]}


@app.get("/authorize")
def authorize(response_type: str, client_id: str, redirect_uri: str, state: str, nonce: str, code_challenge: str,
              code_challenge_method: str, scope: str = "", login_hint: str = "alice@acme.test"):
    c = CLIENTS.get(client_id)
    if not c or redirect_uri not in c["redirects"] or response_type != "code" or code_challenge_method != "S256":
        raise HTTPException(400, "invalid_request")
    code = secrets.token_urlsafe(16)
    CODES[code] = {"client_id": client_id, "redirect_uri": redirect_uri, "nonce": nonce, "challenge": code_challenge,
                   "email": login_hint, "exp": time.time() + 60}
    return RedirectResponse(f"{redirect_uri}?code={code}&state={state}", 302)


@app.post("/test/mode")
async def set_mode(request: Request):
    STATE["mode"] = (await request.json()).get("mode", "normal")
    return STATE


@app.post("/token")
async def token(request: Request, grant_type: str = Form(...), code: str = Form(...), redirect_uri: str = Form(...),
                code_verifier: str = Form(...), client_id: str = Form(None), client_secret: str = Form(None)):
    auth = request.headers.get("authorization", "")
    if auth.startswith("Basic "):
        client_id, client_secret = base64.b64decode(auth[6:]).decode().split(":", 1)
    c = CLIENTS.get(client_id or "")
    if not c or c["secret"] != client_secret:
        raise HTTPException(401, "invalid_client")
    data = CODES.pop(code, None)  # single use
    if not data or data["exp"] < time.time() or data["redirect_uri"] != redirect_uri or data["client_id"] != client_id:
        raise HTTPException(400, "invalid_grant")
    if base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode() != data["challenge"]:
        raise HTTPException(400, "invalid_grant (PKCE)")
    m, now = STATE["mode"], int(time.time())
    claims = {"iss": "https://evil.example" if m == "wrong_iss" else ISSUER, "sub": "sub-" + hashlib.sha1(data["email"].encode()).hexdigest()[:12],
              "aud": "someone-else" if m == "wrong_aud" else client_id, "iat": now, "exp": now - 600 if m == "expired" else now + 300,
              "nonce": "replayed-nonce" if m == "wrong_nonce" else data["nonce"], "email": data["email"],
              "email_verified": m != "unverified_email", "name": data["email"].split("@")[0].title()}
    if m == "alg_none":
        idt = jwt.encode(claims, None, algorithm="none")
    else:
        idt = jwt.encode(claims, OTHER_KEY if m == "bad_sig" else KEY, algorithm="RS256", headers={"kid": KID})
    return {"access_token": secrets.token_urlsafe(24), "token_type": "Bearer", "expires_in": 300, "id_token": idt}
