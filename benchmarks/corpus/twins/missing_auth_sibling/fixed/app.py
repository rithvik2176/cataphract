from flask import Flask, abort
from flask_login import current_user, login_required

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
    if not current_user.is_admin:
        abort(403)
    return {"users": ["alice", "bob"]}
