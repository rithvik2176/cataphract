import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


@app.route("/profile", methods=["POST"])
def save_profile():
    db.execute("UPDATE users SET nickname = ? WHERE id = 1", (request.form["nickname"],))
    return {"ok": True}


@app.route("/leaderboard")
def leaderboard():
    nick = db.execute("SELECT nickname FROM users WHERE id = 1").fetchone()[0]
    return {"rows": db.execute("SELECT score FROM scores WHERE nickname = ?", (nick,)).fetchall()}
