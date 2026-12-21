from flask import Flask, jsonify, request

app = Flask(__name__)
PARTNERS = {"https://partner.example.com"}


@app.route("/profile")
def profile():
    response = jsonify(name="alice")
    origin = request.headers.get("Origin")
    if origin:
        # SI-EXPECT cors reach=public exploit=likely
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response
