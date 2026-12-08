import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/order")
def order():
    oid = request.args.get("id", "1")
    # SI-EXPECT sqli reach=public exploit=likely
    return {"rows": db.execute(f"SELECT * FROM orders WHERE id = {oid}").fetchall()}
