from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/srv/files").resolve()


@app.route("/files")
def files():
    name = request.args.get("name", "readme.txt")
    p = (BASE / name).resolve()
    if BASE not in p.parents:
        abort(400)
    return p.read_text()
