"""cataphract_engine on its own (no server): the pieces the CLI's local mode and the pre-commit checker rely on."""
import builtins
import json

import pytest

import cataphract_engine
from cataphract_engine import iac, local, sarif, secrets_scan


def write(root, files):
    for path, text in files.items():
        p = root.joinpath(*path.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode())
    return root


def test_version():
    assert cataphract_engine.ENGINE_VERSION == cataphract_engine.__version__


def test_scan_text_masks_and_honours_suppression_markers():
    text = ('a = "AKIAQWERTYUIOPASDFGH"\n'
            'b = "AKIAQWERTYUIOPASDFGJ"  # cataphract: ignore\n'
            'c = "AKIAQWERTYUIOPASDFGK"  # cataphract:allow\n'
            'd = "AKIAQWERTYUIOPASDFGL"  # gitleaks:allow\n')
    found = secrets_scan.scan_text(text, "src/x.py")
    assert [f["line"] for f in found] == [1]
    assert "QWERTYUIOPASDFGH" not in json.dumps(found) and found[0]["secret"]["sha256"]


def test_scan_text_matches_scan_tree(tmp_path):
    text = 'TOKEN = "ghp_' + "a" * 36 + '"\n'
    write(tmp_path, {"src/t.py": text})
    tree = secrets_scan.scan_tree(tmp_path)
    assert [(f["fingerprint"] if "fingerprint" in f else f["secret"]["sha256"], f["line"]) for f in tree] == \
           [(f["fingerprint"] if "fingerprint" in f else f["secret"]["sha256"], f["line"]) for f in secrets_scan.scan_text(text, "src/t.py")]


def test_history_runner_is_injectable(tmp_path):
    calls = []

    def fake(args, cwd, timeout):
        calls.append(args)
        return '@@COMMIT abc123\n+++ b/old.py\n+key = "AKIAQWERTYUIOPASDFGH"\n'
    found, stats = secrets_scan.scan_history(tmp_path, [], git=fake)
    assert stats["commits"] == 1 and found[0]["secret"]["commit"] == "abc123"
    assert "--no-textconv" in calls[0] and "--no-ext-diff" in calls[0]


def test_local_scan_covers_rules_secrets_and_iac(tmp_path):
    write(tmp_path, {"app.py": 'import jwt\nk = "AKIAQWERTYUIOPASDFGH"\njwt.decode(t, options={"verify_signature": False})\n',
                     "main.tf": 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'})
    res = local.scan(tmp_path)
    engines = {e for f in res["findings"] for e in f["engines"]}
    assert engines == {"rules", "secrets", "iac"} and res["engines"]["taint"] is True   # SI-S4: the tracer runs locally too
    assert all(f["fingerprint"] for f in res["findings"])
    doc = json.loads(sarif.code_sarif(res["findings"]))
    assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == len(res["findings"])


def test_iac_without_pyyaml_still_runs_terraform_checks(tmp_path, monkeypatch):
    real_import = builtins.__import__

    def no_yaml(name, *a, **k):
        if name == "yaml":
            raise ImportError("no yaml")
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_yaml)
    write(tmp_path, {"main.tf": 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
                     "k8s/d.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n        privileged: true\n"})
    kinds = {f["file"] for f in iac.scan(tmp_path)["findings"]}
    assert kinds == {"main.tf"}


@pytest.mark.parametrize("only", [["app.py"], []])
def test_only_restricts_reporting(tmp_path, only):
    write(tmp_path, {"app.py": 'k = "AKIAQWERTYUIOPASDFGH"\n', "b.py": 'k = "AKIAQWERTYUIOPASDFGJ"\n'})
    assert {f["file"] for f in local.scan(tmp_path, only=only)["findings"]} == set(only)
