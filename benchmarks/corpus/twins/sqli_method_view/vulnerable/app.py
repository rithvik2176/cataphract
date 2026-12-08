import sqlite3
from flask.views import MethodView

from flask import Flask, abort, request

app = Flask(__name__)
db = sqlite3.connect("shop.db", check_same_thread=False)


class ItemAPI(MethodView):
    def get(self):
        q = request.args.get("q", "")
        # SI-EXPECT sqli reach=public exploit=likely
        return {"rows": db.execute(f"SELECT * FROM items WHERE name LIKE '%{q}%'").fetchall()}


app.add_url_rule("/items", view_func=ItemAPI.as_view("items"))
