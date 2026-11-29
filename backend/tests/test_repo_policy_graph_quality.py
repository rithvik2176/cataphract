"""Repository policy, dependency graph / blast radius, and introduced-only lint & type checks."""
import ast
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config  # noqa: E402
from app.codeintel.depgraph import DepGraph, is_test  # noqa: E402
from app.remediation import testing  # noqa: E402
from app.repos import policy  # noqa: E402


# ------------------------------------------------------------------ policy
def test_policy_defaults_validation_and_roles():
    p = policy.get({"meta": {"policy": {"delivery": "patch_only", "bogus": 1}}})
    assert p["delivery"] == "patch_only" and p["run_min_role"] == "member" and "bogus" not in p
    assert policy.validate({"protected_paths": ["infra/**", "/.github/**"]})["protected_paths"] == ["infra/**", ".github/**"]
    for bad in ({"delivery": "force_push"}, {"approve_min_role": "member"}, {"protected_paths": ["../etc/**"]},
                {"run_min_role": "viewer"}, {"protected_paths": ["a;rm -rf"]}):
        with pytest.raises(ValueError):
            policy.validate(bad)
    assert policy.role_allows("owner", "admin") and not policy.role_allows("member", "admin")
    pol = {"protected_paths": [".github/workflows/**", "**/migrations/**"]}
    assert policy.protected_hits(pol, ["app/db/migrations/0001.py", "migrations/0002.py", ".github/workflows/ci.yml", "app/x.py"]) == \
        ["app/db/migrations/0001.py", "migrations/0002.py", ".github/workflows/ci.yml"]


# ------------------------------------------------------------------ dependency graph
def test_dependency_graph_python_and_js():
    texts = {
        "app/__init__.py": "",
        "app/db.py": "import sqlite3\n",
        "app/models.py": "from .db import connect\n",
        "app/views.py": "from app.models import User\nfrom . import db\n",
        "app/cycle_a.py": "from .cycle_b import x\n",
        "app/cycle_b.py": "from .cycle_a import y\n",
        "tests/test_views.py": "from app import views\n",
        "web/lib/api.ts": "export const x = 1\n",
        "web/main.ts": "import { x } from './lib/api'\nconst m = require('./util')\n",
        "web/util.js": "module.exports = {}\n",
    }
    trees = {p: ast.parse(t) for p, t in texts.items() if p.endswith(".py")}
    g = DepGraph(texts, trees)
    assert g.neighbours("app/models.py") == {"imports": ["app/db.py"], "imported_by": ["app/views.py"]}
    assert set(g.neighbours("web/main.ts")["imports"]) == {"web/lib/api.ts", "web/util.js"}
    dep = g.dependents(["app/db.py"])
    assert dep["app/models.py"] == 1 and dep["app/views.py"] == 1 and dep["tests/test_views.py"] == 2
    assert ["app/cycle_a.py", "app/cycle_b.py"] in g.summary()["cycles"]
    assert is_test("tests/test_views.py") and is_test("web/x.spec.ts") and not is_test("app/views.py")


# ------------------------------------------------------------------ introduced-only quality checks
def _git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


@pytest.mark.skipif(not (Path(config.MYPY_BIN).exists() and Path(config.RUFF_BIN).exists()), reason="mypy/ruff not installed")
def test_quality_checks_count_only_introduced_issues(tmp_path):
    root = tmp_path
    (root / "svc.py").write_bytes(b"def total(a: int, b: int) -> int:\n    return a + b\n\n\nlegacy: int = 'already wrong'\n")
    _git(root, "init", "-q")
    _git(root, "-c", "user.email=t@t.test", "-c", "user.name=t", "add", "-A")
    _git(root, "-c", "user.email=t@t.test", "-c", "user.name=t", "commit", "-qm", "base")
    patched = (b"import os\n\n\ndef total(a: int, b: int) -> int:\n    return str(a + b)\n\n\nlegacy: int = 'already wrong'\n")
    (root / "svc.py").write_bytes(patched)
    (root / "new_mod.py").write_bytes(b"x: int = 1\n")
    res = {c["check"]: c for c in testing.quality_checks(root, ["svc.py", "new_mod.py"])}
    my = res["mypy (type check)"]
    assert not my["ok"] and my["severity"] == "blocking" and my["baseline_issues"] == 1
    assert len(my["introduced"]) == 1 and "return value" in my["introduced"][0]["msg"].lower()  # the pre-existing error is not blamed on the patch
    lint = res["ruff (lint)"]
    assert not lint["ok"] and any("F401" in i["msg"] for i in lint["introduced"]) and lint["severity"] == "blocking"
    assert (root / "svc.py").read_bytes() == patched and (root / "new_mod.py").exists()  # patch restored byte-for-byte


def test_case_classification():
    assert testing.classify_cases({"tests.test_api::test_x": "passed", "tests.integration.test_db::t": "passed",
                                   "tests/e2e/test_flow::t": "failed"}) == {"unit": 1, "integration": 2}
