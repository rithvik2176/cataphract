import sqlite3
from flask_login import login_required

from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/reports")
@login_required
def reports():
    month = request.args.get("month", "")
    # SI-EXPECT sqli reach=authenticated exploit=possible
    return {"rows": db.execute(f"SELECT * FROM reports WHERE month = '{month}'").fetchall()}
