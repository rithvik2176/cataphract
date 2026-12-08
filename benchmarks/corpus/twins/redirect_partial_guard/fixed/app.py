from urllib.parse import urlsplit

from flask import redirect

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/continue")
def go_on():
    nxt = request.args.get("next", "/")
    if urlsplit(nxt).netloc or urlsplit(nxt).scheme:
        nxt = "/"
    return redirect(nxt)
