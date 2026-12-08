import sqlite3
from flask import Flask, abort, request

app = Flask(__name__)
from users import find_user

db = sqlite3.connect("users.db", check_same_thread=False)


@app.route("/users/lookup")
def lookup():
    user = find_user(db, request.args["email"])
    return {"found": user is not None}
