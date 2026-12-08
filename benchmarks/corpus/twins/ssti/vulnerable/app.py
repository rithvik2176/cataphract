from flask import render_template_string

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/card")
def card():
    name = request.args.get("name", "")
    # SI-EXPECT ssti reach=public exploit=likely
    return render_template_string("<p>Dear " + name + "</p>")
