import logging
import traceback

from flask import Flask, jsonify

app = Flask(__name__)


@app.errorhandler(Exception)
def failed(error):
    detail = traceback.format_exc()
    logging.error("request failed: %s", detail)
    # SI-EXPECT debug reach=public exploit=likely
    return jsonify(error="internal", detail=detail), 500
