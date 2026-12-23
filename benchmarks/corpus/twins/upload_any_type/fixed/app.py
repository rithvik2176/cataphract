from pathlib import Path
from uuid import uuid4

from flask import Flask, abort, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
MEDIA = Path("static/media")


@app.post("/media")
def upload():
    f = request.files["file"]
    name = secure_filename(f.filename)
    if Path(name).suffix.lower() not in {".png", ".jpg"}:
        abort(400)
    name = f"{uuid4().hex}{Path(name).suffix.lower()}"
    f.save(MEDIA / name)
    return {"url": f"/static/media/{name}"}
