"""Post-deployment smoke check (roadmap 4.1). Standard library only.

From outside, through Caddy, the way a customer sees the deployment:

    python deploy/smoke.py --url https://staging.example.com

  HTTPS with a valid certificate, plain HTTP redirected to HTTPS, HSTS and the console's security headers, the health
  probes and /metrics hidden (Caddy answers 404), and sign-up closed once the operator account exists (an open
  sign-up on a fresh server lets the first visitor become the operator).

From inside an API container, where the probes are reachable:

    docker compose exec -T cataphract python - --internal --url http://127.0.0.1:8000 < deploy/smoke.py

  /healthz, /readyz reporting every check ok, and /metrics refusing a request without the metrics token.

Either way, with an organization API key (Settings > API keys) in CATAPHRACT_SMOKE_KEY, it also signs in with the
key and lists scans. Add --target with a site you own to run one scan end to end (the passive "basic" profile by
default, which needs no domain verification): the scan must finish as completed and its JSON and SARIF reports must
download. The key is read from the environment only, so it never appears in shell history or a process list.

Every check prints ok or FAIL. Exit code 0 means all passed.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

TIMEOUT = 20
failures: List[str] = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_plain = urllib.request.build_opener(NoRedirect)


def trust(ca_file: str) -> None:
    """Verify HTTPS against this CA bundle instead of the system store (a private CA, or Caddy's local CA in CI)."""
    global _plain
    ctx = ssl.create_default_context(cafile=ca_file)
    _plain = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))


def fetch(url: str, key: str = "", method: str = "GET", body: Optional[dict] = None,
          extra: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
    """(status, lower-cased headers, body). Redirects are not followed; HTTP errors are returned, not raised."""
    headers = {"User-Agent": "cataphract-smoke/1", "Accept": "application/json", **(extra or {})}
    data = None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _plain.open(req, timeout=TIMEOUT) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def check(name: str, ok: bool, detail: str = "") -> bool:
    print(f"{'ok  ' if ok else 'FAIL'} {name}{': ' + detail if detail else ''}", flush=True)
    if not ok:
        failures.append(name)
    return ok


def attempt(name: str, fn) -> None:
    """Run one check; a network error or a malformed reply fails that check instead of ending the run."""
    try:
        fn()
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError, KeyError) as e:
        check(name, False, f"{type(e).__name__}: {str(e)[:200]}")


def as_json(body: bytes):
    return json.loads(body.decode("utf-8", "replace"))


# ------------------------------------------------------------------ outside, through the proxy
def public_checks(base: str, http_url: str = "") -> None:
    parts = urlsplit(base)

    def tls():
        if parts.scheme != "https":
            check("HTTPS", False, f"{base} is not an https:// URL (use --internal for a direct check)")
            return
        status, _, _ = fetch(base + "/")  # urllib verifies the certificate chain and host name by default
        check("HTTPS with a valid certificate", status == 200, f"GET / returned {status}")

    def redirect():
        status, h, _ = fetch(http_url or f"http://{parts.hostname}/")
        loc = h.get("location", "")
        check("plain HTTP redirects to HTTPS", status in (301, 302, 307, 308) and loc.startswith("https://"),
              f"{status} {loc[:80]}")

    def headers():
        status, h, _ = fetch(base + "/")
        hsts = h.get("strict-transport-security", "")
        age = re.search(r"max-age=(\d+)", hsts)
        check("HSTS for at least 180 days", bool(age) and int(age.group(1)) >= 15552000, hsts or "missing")
        csp = h.get("content-security-policy", "")
        check("Content-Security-Policy with frame-ancestors", "frame-ancestors" in csp, csp[:80] or "missing")
        check("X-Content-Type-Options nosniff", h.get("x-content-type-options", "").lower() == "nosniff")
        check("no Server version banner", not any(ch.isdigit() for ch in h.get("server", "")), h.get("server", "absent"))

    def probes_hidden():
        for path in ("/healthz", "/readyz", "/metrics"):
            status, _, _ = fetch(base + path)
            check(f"{path} hidden from the internet", status == 404, f"returned {status}")

    def signup():
        status, _, body = fetch(base + "/api/auth/state")
        if not check("console API answers", status == 200, f"/api/auth/state returned {status}"):
            return
        state = as_json(body)
        check("sign-up closed (operator account exists)", not state.get("signup_open"),
              "sign-up is open: create the operator account now, or set CATAPHRACT_OPEN_SIGNUP=0" if state.get("signup_open") else "")

    for name, fn in (("HTTPS", tls), ("redirect", redirect), ("headers", headers), ("probes", probes_hidden), ("sign-up", signup)):
        attempt(name, fn)


# ------------------------------------------------------------------ inside, next to the app
def internal_checks(base: str) -> None:
    def health():
        status, _, _ = fetch(base + "/healthz")
        check("/healthz", status == 200, f"returned {status}")

    def ready():
        status, _, body = fetch(base + "/readyz")
        checks = as_json(body).get("checks", {}) if body else {}
        bad = {k: v for k, v in checks.items() if v != "ok"}
        check("/readyz", status == 200 and not bad, f"{status} {bad or checks}")

    def metrics():
        status, _, _ = fetch(base + "/metrics", extra={"X-Forwarded-For": "203.0.113.9"})
        check("/metrics refused to proxied requests", status == 404, f"returned {status}")
        token = os.environ.get("CATAPHRACT_METRICS_TOKEN", "")
        if token:  # set in the API container's environment when Prometheus scrapes with a token
            status, _, _ = fetch(base + "/metrics")
            check("/metrics needs the metrics token", status == 404, f"returned {status} without it")
        status, _, body = fetch(base + "/metrics", extra={"Authorization": f"Bearer {token}"} if token else None)
        live = re.search(rb"^cataphract_workers_live (\S+)$", body, re.M) if status == 200 else None
        check("/metrics served to the scraper", status == 200 and bool(live), f"returned {status}")
        if live and os.environ.get("CATAPHRACT_ROLE", "all") == "all":
            print("skip live workers (CATAPHRACT_ROLE=all runs the work in this process)")
        elif live:
            check("at least one worker is live", float(live.group(1)) >= 1, f"cataphract_workers_live {live.group(1).decode()}")

    for name, fn in (("/healthz", health), ("/readyz", ready), ("/metrics", metrics)):
        attempt(name, fn)


# ------------------------------------------------------------------ with an API key
def key_checks(base: str, key: str, target: str, profile: str, wait: int, fail_on: str) -> None:
    def whoami():
        status, _, body = fetch(base + "/api/v1/auth/whoami", key)
        check("API key accepted", status == 200, f"/api/v1/auth/whoami returned {status}")
        status, _, body = fetch(base + "/api/scans", key)
        check("scans listed", status == 200 and isinstance(as_json(body), (list, dict)), f"/api/scans returned {status}")
        status, _, _ = fetch(base + "/api/org/members", key)
        check("API key refused outside the CI allow-list", status in (401, 403), f"/api/org/members returned {status}")

    attempt("API key", whoami)
    if target:
        attempt("scan", lambda: run_scan(base, key, target, profile, wait, fail_on))


def run_scan(base: str, key: str, target: str, profile: str, wait: int, fail_on: str) -> Optional[str]:
    status, _, body = fetch(base + "/api/scans", key, "POST", {"target": target, "authorized": True, "profile": profile})
    if not check("scan started", status == 201, f"{status} {body[:200].decode('utf-8', 'replace')}"):
        return None
    scan_id = as_json(body)["id"]
    print(f"     scan {scan_id} of {target} ({profile})", flush=True)
    deadline, gate, last = time.time() + wait, {}, ""
    while time.time() < deadline:
        status, _, body = fetch(f"{base}/api/ci/scans/{scan_id}/gate?fail_on={fail_on}", key)
        if status == 200:
            gate = as_json(body)
            if gate.get("status") != last:
                last = gate.get("status") or ""
                print(f"     {int(time.time() - (deadline - wait))}s: {last}", flush=True)
            if gate.get("done"):
                break
        time.sleep(3)
    if not check("scan finished in time", bool(gate.get("done")),
                 "" if gate.get("done") else f"still {gate.get('status') or 'unknown'} after {wait}s"):
        return scan_id
    detail = "" if gate["status"] == "completed" else fetch(f"{base}/api/scans/{scan_id}", key)[2][:300].decode("utf-8", "replace")
    check("scan completed", gate["status"] == "completed", f"{gate['status']} {detail}")
    if gate.get("incomplete"):
        print(f"     checks not completed: {gate['incomplete']}", flush=True)
    for fmt in ("json", "sarif"):
        status, _, body = fetch(f"{base}/api/scans/{scan_id}/report.{fmt}", key)
        ok = status == 200
        if ok:
            try:
                as_json(body)
            except ValueError:
                ok = False
        check(f"{fmt.upper()} report downloads", ok, f"returned {status}")
    return scan_id


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", required=True, help="deployment URL, e.g. https://staging.example.com")
    ap.add_argument("--internal", action="store_true", help="run from inside an API container: probes and /metrics")
    ap.add_argument("--target", default="", help="a site you own and may scan; runs one scan end to end (needs the key)")
    ap.add_argument("--profile", default="basic", help="scan profile (default basic: passive, no domain verification)")
    ap.add_argument("--fail-on", default="critical", help="gate threshold reported for the scan (default critical)")
    ap.add_argument("--wait", type=int, default=900, help="seconds to wait for the scan (default 900)")
    ap.add_argument("--ca-file", default="", help="CA bundle to verify HTTPS with, for a private CA (default: system store)")
    ap.add_argument("--http-url", default="", help="plain-HTTP address for the redirect check (default: port 80 of --url's host)")
    a = ap.parse_args(argv)
    if a.ca_file:
        trust(a.ca_file)
    base = a.url.rstrip("/")
    key = os.environ.get("CATAPHRACT_SMOKE_KEY", "").strip()
    if a.target and not key:
        ap.error("--target needs an organization API key in CATAPHRACT_SMOKE_KEY")
    if a.internal:
        internal_checks(base)
    else:
        public_checks(base, a.http_url)
    if key:
        key_checks(base, key, a.target, a.profile, a.wait, a.fail_on)
    else:
        print("skip API key checks (CATAPHRACT_SMOKE_KEY not set)")
    print(f"\n{'PASS' if not failures else 'FAIL'}: {len(failures)} failed{': ' + ', '.join(failures) if failures else ''}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
