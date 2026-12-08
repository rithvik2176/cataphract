import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/items")
def items():
    return {"rows": db.execute("SELECT * FROM items WHERE name = ?", (request.args.get("q", ""),)).fetchall()}
