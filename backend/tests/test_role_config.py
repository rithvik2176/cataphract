"""Production defaults and which role holds which credentials."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
KEY = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
PROD = {"CATAPHRACT_ENV": "production", "CATAPHRACT_MASTER_KEY": KEY, "CATAPHRACT_PUBLIC_URL": "https://app.example.test"}


def check(**env):
    """Run the real configuration check in its own process: the defaults are decided when config is imported."""
    base = {k: v for k, v in os.environ.items() if not k.startswith(("CATAPHRACT_", "SENTINEL_", "OWASPSCAN_", "ANTHROPIC_", "AWS_"))}
    r = subprocess.run([sys.executable, "-m", "app.checkconfig"], cwd=ROOT / "backend", capture_output=True, text=True, timeout=60,
                       env={**base, "CATAPHRACT_DATA_DIR": os.environ["CATAPHRACT_DATA_DIR"], **env})
    return r.returncode, r.stdout + r.stderr


def on(out, name):
    return re.search(rf"^\s+{name}\s+(\w+)", out, re.M).group(1) == "True"


def test_production_verifies_targets_unless_told_otherwise():
    rc, out = check(**PROD)
    assert rc == 0 and on(out, "verified_targets") and not on(out, "open_signup")
    rc, out = check(**PROD, CATAPHRACT_REQUIRE_VERIFIED_TARGETS="0")
    assert rc == 0 and not on(out, "verified_targets") and "WARNING  CATAPHRACT_REQUIRE_VERIFIED_TARGETS=0" in out
    rc, out = check()
    assert rc == 0 and not on(out, "verified_targets")


@pytest.mark.parametrize("name", ["CATAPHRACT_REQUIRE_VERIFIED_TARGETS", "CATAPHRACT_EMAIL_VERIFICATION"])
def test_a_misspelt_protection_is_refused_not_turned_off(name):
    rc, out = check(**PROD, **{name: "true"})
    assert rc == 1 and f"{name} must be 0 or 1" in out


SECRETS = {"CATAPHRACT_STRIPE_SECRET_KEY": "sk_test_x", "CATAPHRACT_STRIPE_WEBHOOK_SECRET": "whsec_x", "ANTHROPIC_API_KEY": "key-x",
           "CATAPHRACT_DATABASE_URL": "postgresql://u:p@db/x"}


def test_each_role_warns_about_credentials_it_never_uses():
    _, worker = check(**PROD, **SECRETS, CATAPHRACT_ROLE="worker")
    assert "worker node never uses CATAPHRACT_STRIPE_SECRET_KEY, CATAPHRACT_STRIPE_WEBHOOK_SECRET:" in worker
    _, api = check(**PROD, **SECRETS, CATAPHRACT_ROLE="api")
    assert "api node never uses ANTHROPIC_API_KEY:" in api and "never uses CATAPHRACT_STRIPE" not in api
    _, single = check(**PROD, **SECRETS)
    assert "never uses" not in single
    for out in (worker, api):
        assert not any(v in out for v in ("sk_test_x", "whsec_x", "key-x"))


def test_web_nodes_offer_ai_without_holding_the_key():
    role = {**PROD, "CATAPHRACT_DATABASE_URL": "postgresql://u:p@db/x", "HOME": "/nowhere", "USERPROFILE": "C:/nowhere"}
    assert on(check(**role, CATAPHRACT_ROLE="api", CATAPHRACT_LLM_ON_WORKERS="1")[1], "llm")
    assert not on(check(**role, CATAPHRACT_ROLE="api", CATAPHRACT_LLM_ON_WORKERS="")[1], "llm")
    assert not on(check(**role, CATAPHRACT_ROLE="worker", CATAPHRACT_LLM_ON_WORKERS="1")[1], "llm")


def test_compose_blanks_what_each_role_never_uses():
    src = (ROOT / "backend/app/deploy.py").read_text(encoding="utf-8").split("def misplaced_secrets")[1].split("def ")[0]
    services = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for role, service in (("worker", "\n  worker:\n"), ("api", "\n  cataphract:\n")):
        block = re.split(r"\n  \w[\w-]*:\n", services.split(service)[1])[0]
        names = re.findall(r'\("([A-Z_]+)", ', src.split(f'"{role}": [')[1].split("],")[0])
        assert len(names) >= 3
        for n in names:
            assert re.search(rf'^      {n}: ""$', block, re.M), f"{service.strip()} still gets {n}"
