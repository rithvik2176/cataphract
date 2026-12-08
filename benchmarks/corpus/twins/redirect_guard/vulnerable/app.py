from flask import redirect

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/continue")
def go_on():
    # SI-EXPECT redirect reach=public exploit=likely
    return redirect(request.args.get("next", "/"))
