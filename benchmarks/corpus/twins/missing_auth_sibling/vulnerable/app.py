from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.route("/account")
@login_required
def account():
    return {"ok": True}


@app.route("/account/settings")
@login_required
def settings():
    return {"ok": True}


# SI-EXPECT authz reach=public exploit=likely span=3
@app.route("/admin/export")
def export_users():
    return {"users": ["alice", "bob"]}
