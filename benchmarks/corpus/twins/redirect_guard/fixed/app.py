from urllib.parse import urlsplit

from flask import redirect

from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED_HOSTS = {"", "shop.example"}


def is_safe_url(url):
    parts = urlsplit(url)
    return parts.scheme in ("", "https") and (parts.hostname or "") in ALLOWED_HOSTS


@app.route("/continue")
def go_on():
    nxt = request.args.get("next", "/")
    if not is_safe_url(nxt):
        nxt = "/"
    return redirect(nxt)
