import requests

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    target = request.args["url"]
    # SI-EXPECT ssrf reach=public exploit=likely
    page = requests.get(target, timeout=5)
    return {"status": page.status_code}
