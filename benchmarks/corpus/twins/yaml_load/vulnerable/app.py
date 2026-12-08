import yaml

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/config", methods=["POST"])
def upload_config():
    # SI-EXPECT deserialization reach=public exploit=likely
    cfg = yaml.load(request.get_data(), Loader=yaml.Loader)
    return {"keys": sorted(cfg)}
