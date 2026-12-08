import pickle

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/import", methods=["POST"])
def import_state():
    # SI-EXPECT deserialization reach=public exploit=likely
    state = pickle.loads(request.get_data())
    return {"keys": sorted(state)}
