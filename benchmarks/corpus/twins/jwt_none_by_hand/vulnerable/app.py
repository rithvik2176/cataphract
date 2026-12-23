import base64
import hashlib
import hmac
import json
import os

from flask import Flask, abort, request

app = Flask(__name__)
KEY = os.environ["TOKEN_KEY"].encode()


def part(text):
    return json.loads(base64.urlsafe_b64decode(text + "=="))


def read_token(token):
    header, claims, signature = token.split(".")
    # SI-EXPECT jwt reach=public exploit=likely
    if part(header)["alg"] == "none":
        return part(claims)
    good = hmac.new(KEY, f"{header}.{claims}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(base64.urlsafe_b64encode(good).rstrip(b"=").decode(), signature):
        return None
    return part(claims)


@app.route("/me")
def me():
    claims = read_token(request.headers.get("Authorization", "")[7:])
    if not claims:
        abort(401)
    return {"user": claims["sub"]}
