"""Phase 4C: one engine, two places. The server's analysis and the CLI's local scan must agree on every finding the
local engines (rules, secrets, IaC) can produce: same fingerprint, file, line, severity and title. This is what
stops the drift that P8 found between the old pre-commit script and the server."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cataphract_engine  # noqa: E402
from cataphract_engine import code_findings, files, local  # noqa: E402

from app.codeintel import engine, inventory, sast, secrets_scan  # noqa: E402
from app.checks import signatures  # noqa: E402

FIXTURE = {
    "app/views.py": '''from flask import Flask, request
import sqlite3, jwt

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())


def verify(token):
    return jwt.decode(token, options={"verify_signature": False})
''',
    "app/settings.py": 'AWS_KEY = "AKIAQWERTYUIOPASDFGH"\nGITHUB = "ghp_' + "b" * 36 + '"\nDEBUG = True\n',
    "web/server.js": '''const express = require("express");
const app = express();
app.get("/r", (req, res) => { res.redirect(req.query.next); });
app.get("/e", (req, res) => { eval(req.query.code); });
''',
    "infra/main.tf": '''resource "aws_s3_bucket" "logs" {
  bucket = "logs"
  acl    = "public-read"
}
''',
    "k8s/deploy.yaml": '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: web:latest
          securityContext:
            privileged: true
''',
    "Dockerfile": "FROM python:3.12\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n",
    "tests/fixture_keys.py": 'TOKEN = "ghp_' + "c" * 36 + '"\n',
}
LOCAL = set(code_findings.LOCAL_ENGINES)


def tree(tmp_path):
    root = tmp_path / "repo"
    for path, text in FIXTURE.items():
        p = root.joinpath(*path.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode())
    return root


def key(f):
    return (f["fingerprint"], f["file"], f["line"], f["severity"], f["title"])


def test_the_server_uses_the_engine_package_itself():
    # Old import paths are the engine modules, not copies.
    from cataphract_engine import sast as e_sast, secrets_scan as e_secrets, signatures as e_sig
    assert sast is e_sast and secrets_scan is e_secrets and signatures is e_sig
    assert Path(cataphract_engine.__file__).resolve().parents[2] == Path(__file__).resolve().parents[2] / "packages" / "engine"


def test_both_sides_read_the_same_files(tmp_path):
    root = tree(tmp_path)
    assert inventory.build(root)["_texts"] == files.code_texts(root)


def test_local_and_server_findings_agree(tmp_path):
    root = tree(tmp_path)
    server = engine.analyze_tree(root, {"history": False, "custom_rules": [], "previous": None})["code_findings"]["findings"]
    mine = local.scan(root)["findings"]
    by_engine = {e: sum(1 for f in mine if e in f["engines"]) for e in LOCAL}
    assert all(by_engine.values()), by_engine  # the fixture exercises every local engine
    assert any("taint" in f["engines"] for f in server)  # ... and a line the server's taint tracer also reports

    shared = {key(f) for f in server if set(f["engines"]) <= LOCAL}
    local_keys = {key(f) for f in mine}
    assert shared and shared <= local_keys, sorted(shared - local_keys)
    # Anything only the local side reports sits on a line where the server's taint or Semgrep finding took the
    # identity (documented in cataphract_engine.local).
    server_only_engines = {(f["file"], f["line"]) for f in server if not set(f["engines"]) <= LOCAL}
    for f in mine:
        if key(f) not in shared:
            assert (f["file"], f["line"]) in server_only_engines, f


def test_restricting_to_changed_files_keeps_fingerprints(tmp_path):
    root = tree(tmp_path)
    full = {key(f) for f in local.scan(root)["findings"] if f["file"] == "app/settings.py"}
    only = {key(f) for f in local.scan(root, only=["app/settings.py"])["findings"]}
    assert only == full and only


def test_engine_version_is_advertised():
    from fastapi.testclient import TestClient
    from app.main import app
    meta = TestClient(app).get("/api/v1/meta").json()
    assert meta["features"]["local_engine"] is True and meta["engine"]["version"] == cataphract_engine.ENGINE_VERSION


def test_sarif_is_the_same_writer(tmp_path):
    from app.report import code_sarif
    from cataphract_engine.sarif import code_sarif as engine_sarif
    mine = local.scan(tree(tmp_path))["findings"]
    a, b = json.loads(code_sarif(mine)), json.loads(engine_sarif(mine))
    assert a["runs"][0]["results"] == b["runs"][0]["results"] and a["version"] == "2.1.0"


def test_aws_keys_are_fully_masked_and_old_remnants_are_scrubbed(tmp_path):
    """Regression: the AWS signature captured only "AKIA", so 16 characters of every key stayed in stored findings
    and every AWS key hashed the same. Migration 8 masks what was stored before the fix."""
    import time
    from app import db, migrations, store
    found = secrets_scan.scan_text('a = "AKIAQWERTYUIOPASDFGH"\nb = "AKIAZZZZZZZZZZZZZZZZ"\n', "x.py")
    assert "QWERTYUIOPASDF" not in json.dumps(found) and len({f["secret"]["sha256"] for f in found}) == 2
    store.init()
    org = store.new_id("org")
    leaked = json.dumps({"code": 'k = "****QWERTYUIOPASDFGH"', "secret": {"masked": "****"}})
    store.x("""INSERT INTO findings (id, org_id, source, fingerprint, title, severity, sev_rank, status, detail, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""", (store.new_id("fnd"), org, "code", "r|fp-aws", "AWS", "high", 1, "open", leaked,
                                                    time.time(), time.time()))
    migrations._m8_scrub_aws_key_remnants(db.database())
    row = store.q("SELECT detail FROM findings WHERE org_id=?", (org,), one=True)
    assert json.loads(row["detail"])["code"] == 'k = "' + "*" * 16 + 'DFGH"'
