"""Unit tests for OIDC ID-token verification (offline: local keys, patched JWKS)."""
import asyncio
import sys
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import sso  # noqa: E402

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISS, CID, NONCE = "https://idp.example", "client-1", "n-123"
CFG = {"issuer": ISS, "client_id": CID, "domains": ["acme.test"]}
DOC = {"jwks_uri": "https://idp.example/jwks"}


@pytest.fixture(autouse=True)
def fake_jwks(monkeypatch):
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key(), as_dict=True) | {"kid": "k1", "alg": "RS256"}

    async def _jwks(uri, refresh=False):
        return {"keys": [jwk]}
    monkeypatch.setattr(sso, "_jwks", _jwks)


def token(key=KEY, alg="RS256", **over):
    now = int(time.time())
    claims = {"iss": ISS, "aud": CID, "sub": "u1", "iat": now, "exp": now + 300, "nonce": NONCE, "email": "Alice@ACME.test", "email_verified": True}
    claims.update(over)
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": "k1"})


def verify(t):
    return asyncio.run(sso.verify_id_token(t, DOC, CFG, NONCE))


def test_valid_token_accepted_and_email_normalised():
    assert verify(token())["email"] == "alice@acme.test"


@pytest.mark.parametrize("tok,msg", [
    (lambda: token(aud="other"), "audience"),
    (lambda: token(iss="https://evil"), "issuer"),
    (lambda: token(nonce="replay"), "nonce"),
    (lambda: token(exp=int(time.time()) - 600), "expired"),
    (lambda: token(email_verified=False), "verified"),
    (lambda: token(email="eve@evil.test"), "domain"),
    (lambda: token(key=OTHER), "rejected"),
    (lambda: jwt.encode({"iss": ISS, "aud": CID, "sub": "x", "nonce": NONCE}, None, algorithm="none"), "not allowed"),
    (lambda: jwt.encode({"iss": ISS, "aud": CID, "sub": "x", "nonce": NONCE, "exp": int(time.time()) + 60, "iat": int(time.time())},
                        "secret-that-is-long-enough-for-hs256-32b", algorithm="HS256"), "not allowed"),  # HMAC key-confusion
])
def test_malicious_tokens_rejected(tok, msg):
    with pytest.raises(sso.SsoError, match=msg):
        verify(tok())


def test_jit_provisioning_respects_the_seat_limit(monkeypatch):
    """SSO must not add members past the plan's seats (it used to bypass the limit that manual adds enforce)."""
    import secrets
    from app import config, entitlements, store
    store.init()
    monkeypatch.setattr(config, "BILLING", True)
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, "Seats", time.time(), "{}"))
    seats = entitlements.entitlements(org)["seats"]                 # free plan
    for i in range(seats):
        uid = store.new_id("usr")
        store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)", (uid, f"{uid}@seats.test", "", "x", time.time()))
        store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, "member", time.time()))
    newcomer = f"new{secrets.token_hex(4)}@seats.test"
    with pytest.raises(sso.SsoError, match="no free seats"):
        sso.provision(org, {"email": newcomer}, "203.0.113.9")
    assert store.q("SELECT 1 AS x FROM users WHERE email=?", (newcomer,), one=True) is None      # nothing left behind
    existing = store.q("SELECT u.email FROM users u JOIN memberships m ON m.user_id=u.id WHERE m.org_id=?", (org,), one=True)["email"]
    assert sso.provision(org, {"email": existing}, "203.0.113.9")                                  # current members still sign in
    entitlements.set_subscription(org, "business", "active", provider="manual")                     # more seats
    assert sso.provision(org, {"email": newcomer}, "203.0.113.9")
