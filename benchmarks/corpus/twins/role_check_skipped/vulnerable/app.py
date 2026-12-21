from flask import Flask, abort, session

app = Flask(__name__)
USERS = {}


# SI-EXPECT authz reach=public exploit=likely span=6
@app.route("/reports/revenue")
def revenue():
    user = USERS.get(session.get("uid"))
    if user and user["role"] != "manager":
        abort(403)
    return {"revenue": 120000}
