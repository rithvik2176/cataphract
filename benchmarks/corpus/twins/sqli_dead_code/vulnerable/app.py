import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


def legacy_search(term):
    # Not registered as a route and never called: the weakness exists but nothing reaches it.
    # SI-EXPECT sqli reach=unreachable exploit=theoretical
    return db.execute("SELECT * FROM items WHERE name = '%s'" % term).fetchall()


@app.route("/items")
def items():
    return {"rows": db.execute("SELECT * FROM items WHERE name = ?", (request.args.get("q", ""),)).fetchall()}
