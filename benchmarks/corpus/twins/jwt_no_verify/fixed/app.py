import os

import jwt

from flask import Flask, abort, request

app = Flask(__name__)
JWT_KEY = os.environ["JWT_KEY"]


@app.route("/me")
def me():
    token = request.headers.get("Authorization", "")[7:]
    claims = jwt.decode(token, JWT_KEY, algorithms=["HS256"])
    return {"user": claims.get("sub")}
