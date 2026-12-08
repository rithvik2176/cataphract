import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/products")
def products():
    name = request.args.get("name", "")
    # SI-EXPECT sqli reach=public exploit=likely
    rows = db.execute(f"SELECT id, name FROM products WHERE name = '{name}'").fetchall()
    return {"rows": rows}
