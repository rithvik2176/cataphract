from urllib.parse import urlsplit

import requests

from flask import Flask, abort, request

app = Flask(__name__)
ALLOWED = {"images.example.com"}


@app.route("/preview")
def preview():
    target = request.args["url"]
    if urlsplit(target).hostname not in ALLOWED:
        abort(400)
    page = requests.get(target, timeout=5, allow_redirects=False)
    return {"status": page.status_code}
