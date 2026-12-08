from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    # SI-EXPECT xss reach=public exploit=likely
    return f"<h1>Hello {name}</h1>"
