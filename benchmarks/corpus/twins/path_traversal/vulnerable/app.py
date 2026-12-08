import os

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/files")
def files():
    name = request.args.get("name", "readme.txt")
    # SI-EXPECT path reach=public exploit=likely
    with open(os.path.join("/srv/files", name)) as fh:
        return fh.read()
