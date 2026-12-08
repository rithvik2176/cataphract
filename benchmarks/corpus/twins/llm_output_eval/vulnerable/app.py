import json

from openai import OpenAI

from flask import Flask, abort, request

app = Flask(__name__)
client = OpenAI()


@app.route("/calc", methods=["POST"])
def calc():
    completion = client.chat.completions.create(model="gpt-x", messages=[{"role": "user", "content": request.form["q"]}])
    # SI-EXPECT llm|code reach=public exploit=likely
    result = eval(completion.choices[0].message.content)
    return json.dumps({"result": result})
