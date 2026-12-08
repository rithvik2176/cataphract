import jwt

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/me")
def me():
    token = request.headers.get("Authorization", "")[7:]
    # SI-EXPECT jwt reach=public exploit=likely
    claims = jwt.decode(token, options={"verify_signature": False})
    return {"user": claims.get("sub")}
