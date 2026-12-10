"""Accepted sanitizers (model extensions): applied only inside model_ext.use(), per language and class, and isolated
between concurrent analyses."""
import threading

import pytest

from cataphract_engine import jsindex, model_ext
from cataphract_engine.pyindex import PyIndex

PY = '''from flask import Flask, request
import sqlite3
from helpers import clean_input

app = Flask(__name__)


@app.route("/user")
def user():
    name = clean_input(request.args.get("name"))
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())
'''

JS = '''const express = require("express");
const app = express();
app.get("/user", (req, res) => {
  const name = cleanInput(req.query.name);
  db.query("SELECT * FROM users WHERE name = '" + name + "'");
});
'''


def sqli(hits):
    return [h for h in hits if h.vclass == "sqli"]


def test_python_sanitizer_applies_only_inside_use():
    texts = {"app.py": PY}
    assert sqli(PyIndex(texts).trace_all())
    with model_ext.use({"python": {"sqli": ["clean_input"]}}):
        assert not sqli(PyIndex(texts).trace_all())
        assert model_ext.active() == [{"language": "python", "class": "sqli", "function": "clean_input"}]
    assert sqli(PyIndex(texts).trace_all()) and model_ext.active() == []


def test_class_and_language_matter():
    texts = {"app.py": PY}
    with model_ext.use({"python": {"xss": ["clean_input"]}}):          # a sanitizer for another class
        assert sqli(PyIndex(texts).trace_all())
    with model_ext.use({"javascript": {"sqli": ["clean_input"]}}):     # for another language
        assert sqli(PyIndex(texts).trace_all())


@pytest.mark.skipif(not jsindex.available(), reason="tree-sitter is optional")
def test_javascript_sanitizer():
    texts = {"app.js": JS}
    assert sqli(jsindex.trace_all(texts))
    with model_ext.use({"javascript": {"sqli": ["cleanInput"]}}):
        assert not sqli(jsindex.trace_all(texts))


def test_concurrent_analyses_do_not_share_extensions():
    texts = {"app.py": PY}
    out = {}
    gate = threading.Barrier(2)

    def run(key, ext):
        with model_ext.use(ext):
            gate.wait()
            out[key] = bool(sqli(PyIndex(texts).trace_all()))
    ts = [threading.Thread(target=run, args=("with", {"python": {"sqli": ["clean_input"]}})),
          threading.Thread(target=run, args=("without", None))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert out == {"with": False, "without": True}


def test_malformed_names_and_languages_are_dropped():
    assert model_ext.normalize({"python": {"sqli": ["ok_name", "x; import os", "", "a.b.c", 7]}, "ruby": {"sqli": ["x"]}}) \
        == {"python": {"sqli": {"ok_name", "a.b.c"}}}
    assert not model_ext.valid_name("__import__('os').system") and model_ext.valid_name("validators.clean_input")
