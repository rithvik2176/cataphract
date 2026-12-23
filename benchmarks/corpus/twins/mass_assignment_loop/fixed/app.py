from flask import Flask, request
from flask_login import current_user, login_required

app = Flask(__name__)
EDITABLE = {"name", "bio"}


@app.route("/me", methods=["PATCH"])
@login_required
def update_me():
    for field, value in request.get_json().items():
        if field in EDITABLE:
            setattr(current_user, field, value)
    current_user.save()
    return {"ok": True}
