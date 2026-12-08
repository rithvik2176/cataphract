import yaml

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/config", methods=["POST"])
def upload_config():
    cfg = yaml.safe_load(request.get_data())
    return {"keys": sorted(cfg)}
