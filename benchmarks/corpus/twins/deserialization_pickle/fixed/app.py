import json

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/import", methods=["POST"])
def import_state():
    state = json.loads(request.get_data())
    return {"keys": sorted(state)}
