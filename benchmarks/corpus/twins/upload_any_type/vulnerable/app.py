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
    # SI-EXPECT upload reach=public exploit=likely
    f.save(MEDIA / name)
    return {"url": f"/static/media/{name}"}
