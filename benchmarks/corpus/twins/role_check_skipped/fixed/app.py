from flask import Flask, abort, session

app = Flask(__name__)
USERS = {}


@app.route("/reports/revenue")
def revenue():
    user = USERS.get(session.get("uid"))
    if user is None or user["role"] != "manager":
        abort(403)
    return {"revenue": 120000}
