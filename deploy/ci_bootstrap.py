"""CI and throwaway stacks only: create the operator account on an EMPTY server and print a new organization API key.

    docker compose exec -T cataphract python - < deploy/ci_bootstrap.py

The first account on a server becomes its operator, and the server refuses a second sign-up unless open sign-up is
on, so this does nothing on a server that already has users. Never run it against staging or production: create
the operator in the console and the key under Settings > API keys there. The password is random and never printed;
the key is printed once, on stdout.
"""
from __future__ import annotations

import http.cookiejar
import json
import secrets
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def post(path: str, body: dict) -> dict:
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-Cataphract-CSRF": "1"})
    with opener.open(req, timeout=20) as r:
        return json.loads(r.read())


with opener.open(BASE + "/api/auth/state", timeout=20) as r:
    if not json.loads(r.read()).get("signup_open"):
        sys.exit("this server already has an operator: create a key in the console instead")
post("/api/auth/register", {"email": "operator@ci.invalid", "password": secrets.token_urlsafe(24),
                            "name": "CI operator", "org_name": "CI"})
print(post("/api/org/api-keys", {"name": "ci-rehearsal"})["key"])
