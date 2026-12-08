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


@app.route("/admin/export")
@login_required
def export_users():
    return {"users": ["alice", "bob"]}
