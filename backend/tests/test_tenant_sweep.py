"""Tenant isolation, over every route the API has.

The routes come from the app itself, so a new one is swept without touching this file. A new ID parameter or ID field in a
request body that is not mapped below fails the test until somebody says what it refers to.

A 404 alone proves little (the ID may simply not exist), so there are three checks:
  attacker   an owner of another organization, calling every route with the victim's real IDs, gets 403 or 404, sees
             nothing of the victim's, and changes none of the victim's rows. For nested IDs every mix of their own and the
             victim's IDs is tried, because a check on the parent alone would miss the child.
  control    the same call from the victim's own owner does find the object.
  lists      no route without an ID shows the victim's data to anyone else.
"""
import itertools
import json
import re
import secrets
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config, db, deploy, security, store, taskqueue  # noqa: E402
from app.main import app  # noqa: E402

MARK = "VICTIMONLY"
NOW = time.time()

# Path parameters that name something public or shared, not a tenant's object.
NOT_TENANT_IDS = {
    "cve": "public CVE number", "framework": "compliance framework name", "fmt": "report format", "guide": "public documentation page",
    "slug": "public site page", "path": "public site page", "addon_key": "product catalog key",
    "token": "unguessable link, public by design (trust page, canary)",
    "user_code": "one-time code shown in the user's own terminal; belongs to no organization until it is approved",
}
# Routes whose "not found" for the owner as well is correct.
NO_CONTROL = {
    "/api/admin/orgs/{org_id}": "platform admins only", "/api/admin/orgs/{org_id}/credits": "platform admins only",
    "/api/admin/orgs/{org_id}/subscription": "platform admins only",
    "/api/monitoring/monitors/{mid}/findings/{fp}/reopen": "only an accepted finding can be reopened; /accept takes the same two IDs",
}
# Keyed by a fingerprint, which two organizations can legitimately share: the answer is the caller's own (empty) list.
OWN_LIST = {"/api/findings/{fingerprint}/tickets", "/api/findings/{fingerprint}/verifications"}

BODIES = {
    "CreditGrantIn": {"amount": 5, "reason": "x"}, "SubscriptionIn": {"plan": "enterprise_unified"}, "DecisionIn": {"approve": True},
    "TrustIn": {"enabled": True}, "Accept": {"reason": "because"}, "SetRole": {"role": "viewer"}, "AssetPatch": {"name": "renamed"},
    "AssetRepositories": {"repositories": []}, "AcceptSanitizer": {"function": "app.clean"}, "ConsentIn": {"mode": "full"},
    "PentestIn": {"authorized": True}, "MonitorPatch": {"name": "renamed"}, "AccountPatch": {"name": "renamed"},
    "UpdateRepo": {"branch": "main"}, "PolicyIn": {"allow_llm": False}, "SettingsIn": {"use_ct": False},
    "AppliedIn": {"grant_id": "none", "result": "applied"},
    "ScheduleIn": {"interval_minutes": 60, "channel_ids": []},
}


@pytest.fixture(autouse=True)
def web_node(monkeypatch):
    monkeypatch.setattr(config, "ROLE", "api")   # jobs are queued, never run: a sweep must not start real work
    store.init()
    taskqueue.init()
    yield
    # The suite shares one database: leave no queued work or due records behind for another test's scheduler to find.
    marks = [f"{m} org" for m in (MARK, "ATTACKER", "CONTROL", "MAP")]
    orgs = f"(SELECT id FROM orgs WHERE name IN ({','.join('?' * len(marks))}))"
    for table in ("finding_tickets", "tasks", "monitors", "asm_domains", "agent_runs", "pentests", "sessions"):
        store.x(f"DELETE FROM {table} WHERE org_id IN {orgs}", tuple(marks))


# ------------------------------------------------------------------ two organizations with one of everything
def columns(table):
    d = db.database()
    if d.dialect == "postgres":
        return [(r["name"], r["type"], r["nullable"] == "NO" and r["dflt"] is None and r["ident"] == "NO") for r in d.query(
            "SELECT column_name AS name, data_type AS type, is_nullable AS nullable, column_default AS dflt, is_identity AS ident "
            "FROM information_schema.columns WHERE table_name=? AND table_schema='public'", (table,))]
    return [(r["name"], r["type"], bool(r["notnull"]) and r["dflt_value"] is None) for r in d.query(f"PRAGMA table_info({table})")]


_cols = {}
PREFIX = {"findings": "fnd_"}   # a finding is looked up by a prefix in its own format


def add(table, org, **row):
    cols = _cols.setdefault(table, columns(table))
    names = {c[0] for c in cols}
    if "org_id" in names:
        row.setdefault("org_id", org)
    if "id" in names and "id" not in row:
        row["id"] = f"{PREFIX.get(table, 'x')}{secrets.token_hex(6)}"
    if "created" in names:
        row.setdefault("created", NOW)
    for name, typ, needed in cols:
        if needed and name not in row:
            row[name] = 0 if re.search("int|double|real|float", typ, re.I) else "{}"
    store.x(f"INSERT INTO {table} ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
            tuple(json.dumps(v) if isinstance(v, (dict, list)) else v for v in row.values()))
    return row.get("id")


def seed(mark):
    """An organization with one row behind every ID a route can take. Returns {parameter: id}."""
    org = store.new_id("org")
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (org, f"{mark} org", NOW, "{}"))
    owner, other = store.new_id("usr"), store.new_id("usr")
    for uid, role in ((owner, "owner"), (other, "member")):
        store.x("INSERT INTO users (id, email, name, pw_hash, created, created_by_org) VALUES (?,?,?,?,?,?)",
                (uid, f"{uid}@{mark.lower()}.test", mark, "x", NOW, org))
        store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (org, uid, role, NOW))
    cred = security.put_secret(org, "x", "{}", {})
    fp = f"fp-{store.new_id('f')}"
    target = f"https://{mark.lower()}.test/"
    asset = add("assets", org, division="web", kind="web_app", name=mark, target=target, origin="manual", meta={}, business_importance="medium", attested_by=owner)
    cloud = add("assets", org, division="cloud", kind="aws_account", name=mark, target=f"aws:{store.new_id('a')}", origin="manual",
                meta={"regions": ["us-east-1"], "role_arn": "arn:aws:iam::123456789012:role/x"}, business_importance="medium", attested_by=owner)
    sid, web_finding = store.new_id("scn"), store.new_id("fnd")
    db.save({"id": sid, "org_id": org, "asset_id": asset, "target": target, "status": "completed", "created": NOW, "started": NOW, "finished": NOW,
             "kind": "web", "division": "web", "config": {}, "summary": {"severity_counts": {}, "grade": "A", "risk_score": 1}, "modules": [], "extra": {}, "site": {}, "target_info": {},
             "events": [], "findings": [{"id": web_finding, "check_id": "A05-SQLI", "owasp": "A05", "status": "confirmed", "severity": "high", "title": mark,
                                         "fingerprint": fp, "url": target, "parameter": "q", "evidence": {}}]})
    integration = add("integrations", org, provider="github", external_id=str(secrets.randbelow(10**12)), account=mark, credential_id=cred, meta={})
    repo = add("repositories", org, integration_id=integration, provider="cli", full_name=f"{mark}/shop", clone_url="", default_branch="main",
               targets=[], meta={}, source="cli", consent="full")
    snapshot = add("snapshots", org, repo_id=repo, scope="full", sha256="0" * 64, path="none", expires=NOW + 9999, files=1, bytes=1, uncompressed=1)
    finding = add("findings", org, repo_id=repo, source="code", engine="sast", fingerprint=f"{repo}|{fp}", check_id="SAST-SQLI", title=mark, severity="high",
                  sev_rank=3, status="open", location={"file": "app.py", "line": 1}, detail={"fingerprint": fp, "check_id": "SAST-SQLI", "title": mark, "severity": "high", "file": "app.py", "line": 1},
                  first_seen=NOW, last_seen=NOW)
    job = store.new_id("job")
    store.save_job({"id": job, "org_id": org, "repo_id": repo, "repo_name": f"{mark}/shop", "branch": "main", "provider": "cli", "scan_id": sid, "finding_id": web_finding, "status": "ready", "created": NOW, "mode": "fix",
                    "finding": {"check_id": "A05-SQLI", "title": mark, "severity": "high", "url": target}, "patch": {"diff": f"--- a/{mark}\n+++ b/{mark}\n", "files": []}, "events": [], "steps": []})
    run = add("agent_runs", org, asset_id=asset, target=target, status="awaiting_approval", options={}, created_by=owner, state={}, plan=[])
    channel = add("alert_channels", org, kind="slack", name=mark, credential_id=cred, min_severity="high", events=["new"], enabled=1)
    monitor = add("monitors", org, name=mark, target=target, config={}, interval_minutes=1440, enabled=0, alert_min_severity="high", channel_ids=[], attested_by=owner, attested_at=NOW)
    add("finding_state", org, monitor_id=monitor, fingerprint=fp, status="open", title=mark, severity="high", first_seen=NOW, last_seen=NOW)
    domain = add("asm_domains", org, domain=f"{store.new_id('d').replace('_', '')}.{mark.lower()}.test", token="t", verified=1,
                 settings={"channel_ids": [], "interval_hours": 0, "use_ct": True, "use_wordlist": True, "ports": [443], "seeds": [], "max_hosts": 5, "alert_min_severity": "high", "alert_new_hosts": True})
    ticketing = add("ticket_integrations", org, provider="jira", name=mark, config={}, credential_id=cred)
    device = add("cli_devices", org, user_id=owner, name=mark, scopes="read", approved_method="password")
    ids = {
        "org_id": org, "user_id": other, "asset_id": asset, "cloud_asset_id": cloud, "scan_id": sid, "web_finding_id": web_finding, "fingerprint": fp, "fp": fp,
        "integration_id": integration, "repo_id": repo, "project_id": repo, "snapshot_id": snapshot, "finding_id": finding, "job_id": job, "run_id": run,
        "approval_id": add("agent_approvals", org, run_id=run, action="x", detail=mark, status="pending", requested=NOW),
        "cid": channel, "mid": monitor, "did": domain, "iid": ticketing, "device_id": device,
        "monitor_run_id": add("monitor_runs", org, monitor_id=monitor, scan_id=sid, status="completed", started=NOW, summary={"error": mark}, diff={}),
        "pid": add("pentests", org, scan_id=sid, target=target, status="running", options={}, log=[], summary={}, doc={"paths": [mark]}),
        "cloud_aid": add("cloud_assessments", org, asset_id=cloud, status="completed", categories=[], summary={}, doc={"findings": [], "note": mark}),
        "dep_sid": add("dep_scans", org, repo_id=repo, status="completed", branch="main", summary={}, doc={"findings": [], "note": mark}),
        "image_sid": add("image_scans", org, image=f"{mark.lower()}/img:1", status="completed", summary={}, doc={"findings": []}),
        "kid": add("api_keys", org, name=mark, secret_hash=store.new_id("h"), scopes="[]", created_by=owner),
        "analysis_id": add("code_analyses", org, repo_id=repo, scope="full", status="completed", summary={}, result={"findings": [], "note": mark}),
        "verification_id": add("finding_verifications", org, scan_id=sid, finding_id=web_finding, fingerprint=fp, status="completed", result="fixed", detail={}, source="code", finding_index_id=finding),
        "reasoning_id": add("finding_reasoning", org, finding_id=finding, status="completed", tasks=[], tokens=0,
                            doc={"adjudications": [{"function": "app.clean", "vclass": "sqli"}]}),
        "extension_id": add("model_extensions", org, language="python", vclass="sqli", function=f"{mark}.clean", status="accepted"),
        "grant_id": add("apply_grants", org, job_id=job, user_id=owner, diff_sha256="0"),
        "credential": cred, "other_user": owner,
    }
    sides = {"verdict": "unknown", "rule": "x", "why": mark}
    add("finding_assessments", org, finding_id=finding, version=1, model_version="1", inputs_hash="x", exploitability="unknown", reachability="unknown",
        computed_at=NOW, doc={"version": 1, "computed_at": NOW, "exploitability": sides, "reachability": sides, "confidence": {"detection": 1, "assessment": 1},
                              "priority": {"score": 1, "tier": "P3"}, "explanation": {"text": mark}, "missing": []})
    path = {"id": secrets.token_hex(8), "title": mark, "severity": "high", "nodes": [], "edges": [], "steps": []}
    add("attack_graphs", org, scope="project", scope_id=repo, inputs="x", nodes=[], edges=[], paths={"paths": [path]}, model_version="1")
    ids["path_id"] = path["id"]
    add("finding_tickets", org, integration_id=ticketing, scan_id=sid, finding_id=web_finding, fingerprint=fp, provider="jira", external_id="X-1", url=target, status="open")
    tc = TestClient(app, raise_server_exceptions=False)
    tc.cookies.set(security.SESSION_COOKIE, security.create_session(owner, org, "127.0.0.1", "pytest"))
    tc.headers[security.CSRF_HEADER] = "1"
    return ids, tc


def key_for(path, name):
    """Which seeded ID a path parameter refers to: the same name means different things under different prefixes."""
    if name == "asset_id" and "/cloud/" in path:
        return "cloud_asset_id"
    if name == "run_id" and "/monitoring/" in path:
        return "monitor_run_id"
    if name == "finding_id" and path.startswith("/api/scans/"):
        return "web_finding_id"
    if name == "aid":
        return "cloud_aid"
    if name == "sid":
        return "image_sid" if "image-scans" in path else "dep_sid"
    return name


def routes():
    spec = app.openapi()
    for path, methods in sorted(spec["paths"].items()):
        for method, op in methods.items():
            names = re.findall(r"{(\w+)", path)
            schema = ""
            if op.get("requestBody"):
                schema = next(iter(op["requestBody"]["content"].values()))["schema"].get("$ref", "").split("/")[-1]
            yield method.upper(), path, names, schema


def call(tc, method, path, schema=None, body=None):
    for t in (deploy._anon, deploy._api, deploy._starts):   # the sweep is not a rate-limit test
        t.hits.clear()
    store.x("DELETE FROM rate_counters")
    if body is None and schema:
        body = BODIES.get(schema, {})
    return tc.request(method, path, **({"json": body} if body is not None else {}))


def rows_of(org):
    """Everything stored for an organization, to show that nothing changed."""
    out = {}
    d = db.database()
    tables = ([r["t"] for r in d.query("SELECT table_name AS t FROM information_schema.tables WHERE table_schema='public'")] if d.dialect == "postgres"
              else [r["t"] for r in d.query("SELECT name AS t FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")])
    for t in tables:
        names = {c[0] for c in _cols.setdefault(t, columns(t))}
        if "org_id" in names and t != "sessions":
            out[t] = sorted(repr(sorted((k, bytes(v) if isinstance(v, memoryview) else v) for k, v in r.items())) for r in d.query(f"SELECT * FROM {t} WHERE org_id=?", (org,)))
    out["orgs"] = repr(d.query("SELECT * FROM orgs WHERE id=?", (org,)))
    out["users"] = repr(d.query("SELECT u.* FROM users u JOIN memberships m ON m.user_id=u.id WHERE m.org_id=? ORDER BY u.id", (org,)))
    return out


def leaks(text, victim, sent=""):
    """Anything of the victim's in a response that the caller did not send itself."""
    return [v for v in {MARK, MARK.lower(), *victim.values()} if v in text and v not in sent]


# ------------------------------------------------------------------ the sweep
def test_every_id_parameter_is_mapped():
    ids, _ = seed("MAP")
    unknown = {f"{path}: {n}" for _, path, names, _ in routes() for n in names if n not in NOT_TENANT_IDS and key_for(path, n) not in ids}
    assert not unknown, "say in key_for()/seed() what these refer to, or in NOT_TENANT_IDS why they are no tenant's"


def test_another_organization_cannot_reach_anything_by_id():
    victim, _ = seed(MARK)
    own, attacker = seed("ATTACKER")
    before, bad, n = rows_of(victim["org_id"]), [], 0
    for method, path, names, schema in routes():
        names = [x for x in names if x not in NOT_TENANT_IDS]
        if not names:
            continue
        for mix in itertools.product((victim, own), repeat=len(names)):
            if all(m is own for m in mix):
                continue
            url = path
            for name, ids in zip(names, mix):
                url = url.replace("{%s}" % name, ids[key_for(path, name)])
            url = url.replace("{fmt}", "json")
            r = call(attacker, method, url, schema)
            n += 1
            whose = "/".join("victim" if m is victim else "own" for m in mix)
            if path in OWN_LIST and method == "GET":
                ok = r.status_code == 200
            else:
                ok = r.status_code in (403, 404)
            if not ok:
                bad.append(f"{method} {path} [{whose}] -> {r.status_code} {r.text[:120]}")
            found = leaks(r.text, victim, url)
            if found:
                bad.append(f"{method} {path} [{whose}] shows {found[:3]}")
    assert n > 90
    assert not bad, "\n" + "\n".join(bad)
    after = rows_of(victim["org_id"])
    assert [t for t in before if before[t] != after[t]] == []


def test_the_owner_does_reach_those_objects(monkeypatch):
    """Without this, a wrong ID in the map would make the sweep above pass for nothing."""
    from app.monitoring import alerts
    from app.repos import providers

    async def delivered(*a, **k):
        return {"ok": True}
    monkeypatch.setattr(alerts, "deliver", delivered)                      # these two would call Slack and GitHub
    monkeypatch.setattr(providers, "github_list_repos", lambda *a, **k: [])
    bad = []
    for method, path, names, schema in routes():
        names = [x for x in names if x not in NOT_TENANT_IDS]
        if not names or path in NO_CONTROL:
            continue
        ids, owner = seed("CONTROL")   # a fresh organization each time: some of these calls delete things
        url = path
        for name in names:
            url = url.replace("{%s}" % name, ids[key_for(path, name)])
        body = {"grant_id": ids["grant_id"], "result": "applied"} if schema == "AppliedIn" else None
        r = call(owner, method, url.replace("{fmt}", "json"), schema, body)
        if r.status_code in (401, 403, 404, 422, 429, 500):
            bad.append(f"{method} {path} -> {r.status_code} {r.text[:160]}")
    assert not bad, "\n" + "\n".join(bad)


def test_no_list_or_summary_shows_another_organization():
    victim, _ = seed(MARK)
    _, attacker = seed("ATTACKER")
    bad, n = [], 0
    for method, path, names, _ in routes():
        if method != "GET" or any(x not in NOT_TENANT_IDS for x in names) or names:
            continue
        r = call(attacker, method, path)
        n += 1
        if leaks(r.text, victim):
            bad.append(f"{path} shows {leaks(r.text, victim)[:3]}")
    r = call(attacker, "GET", f"/api/cloud/assessments?asset_id={victim['cloud_asset_id']}")
    assert not leaks(r.text, victim, r.request.url.__str__())
    assert n > 50 and not bad, "\n" + "\n".join(bad)


# ------------------------------------------------------------------ IDs inside request bodies
NOT_OURS = {("CodeRule", "id"): "name of the caller's own rule", ("SsoConfigIn", "client_id"): "the identity provider's ID",
            ("GithubComplete", "installation_id"): "GitHub's ID; tied to the caller by the signed state and GitHub's own check"}


def body_cases(v, o):
    start = {"scan_id": o["scan_id"], "finding_id": o["web_finding_id"], "repo_id": o["repo_id"]}
    ticket = {"integration_id": o["iid"], "scan_id": o["scan_id"], "finding_id": o["web_finding_id"]}
    ch = [v["cid"]]
    monitor = {"name": "m", "target": "https://attacker.test/", "authorized": True, "run_now": False, "channel_ids": ch}
    return [
        ("StartJob", "scan_id", "POST", "/api/remediation/jobs", {**start, "scan_id": v["scan_id"], "finding_id": v["web_finding_id"]}),
        ("StartJob", "finding_id", "POST", "/api/remediation/jobs", {**start, "finding_id": v["web_finding_id"]}),
        ("StartJob", "repo_id", "POST", "/api/remediation/jobs", {**start, "repo_id": v["repo_id"]}),
        ("TicketIn", "integration_id", "POST", "/api/tickets", {**ticket, "integration_id": v["iid"]}),
        ("TicketIn", "scan_id", "POST", "/api/tickets", {**ticket, "scan_id": v["scan_id"], "finding_id": v["web_finding_id"]}),
        ("TicketIn", "finding_id", "POST", "/api/tickets", {**ticket, "finding_id": v["web_finding_id"]}),
        ("AddRepo", "integration_id", "POST", "/api/repos", {"provider": "github", "integration_id": v["integration_id"], "full_name": "a/b"}),
        ("AnalysisIn", "snapshot_id", "POST", f"/api/v1/projects/{o['project_id']}/analyses", {"snapshot_id": v["snapshot_id"]}),
        ("JobStart", "snapshot_id", "POST", f"/api/v1/findings/{o['finding_id']}/verifications", {"snapshot_id": v["snapshot_id"]}),
        ("JobStart", "snapshot_id", "POST", f"/api/v1/findings/{o['finding_id']}/remediations", {"snapshot_id": v["snapshot_id"]}),
        ("JobStart", "snapshot_id", "POST", f"/api/v1/findings/{o['finding_id']}/investigations", {"snapshot_id": v["snapshot_id"]}),
        ("AppliedIn", "grant_id", "POST", f"/api/v1/remediations/{o['job_id']}/applied", {"grant_id": v["grant_id"], "result": "applied"}),
        ("RetestIn", "job_id", "POST", f"/api/scans/{o['scan_id']}/findings/{o['web_finding_id']}/retest", {"job_id": v["job_id"]}),
        ("SwitchOrg", "org_id", "POST", "/api/auth/switch-org", {"org_id": v["org_id"]}),
        ("MonitorIn", "channel_ids", "POST", "/api/monitoring/monitors", monitor),
        ("MonitorPatch", "channel_ids", "PUT", f"/api/monitoring/monitors/{o['mid']}", {"channel_ids": ch}),
        ("ScheduleIn", "channel_ids", "PUT", f"/api/cloud/accounts/{o['cloud_asset_id']}/schedule", {"interval_minutes": 60, "channel_ids": ch}),
        ("SettingsIn", "channel_ids", "PUT", f"/api/asm/domains/{o['did']}", {"channel_ids": ch}),
        ("AssetRepositories", "repositories", "PUT", f"/api/v1/assets/{o['asset_id']}/repositories", {"repositories": [v["repo_id"]]}),
    ]


def test_every_id_in_a_request_body_is_covered():
    covered = {(c[0], c[1]) for c in body_cases(*[dict.fromkeys(seed("MAP")[0], "x")] * 2)} | set(NOT_OURS)
    found = {(name, k) for name, s in app.openapi()["components"]["schemas"].items() for k in s.get("properties", {})
             if k in ("id", "ids") or k.endswith(("_id", "_ids"))}
    assert found - covered == set(), "add a case to body_cases()"


def test_another_organizations_ids_in_a_body_are_refused():
    victim, _ = seed(MARK)
    own, attacker = seed("ATTACKER")
    paths = {(m, p) for m, p, _, _ in routes()}
    before, bad = rows_of(victim["org_id"]), []
    for schema, field, method, url, body in body_cases(victim, own):
        assert any(m == method and re.fullmatch(re.sub(r"{\w+}", "[^/]+", p), url) for m, p in paths), f"no such route: {method} {url}"
        r = call(attacker, method, url, body=body)
        if not 400 <= r.status_code < 500 or r.status_code in (401, 422, 429):
            bad.append(f"{schema}.{field}: {method} {url} -> {r.status_code} {r.text[:160]}")
        found = leaks(r.text, victim, json.dumps(body))
        if found:
            bad.append(f"{schema}.{field}: {method} {url} shows {found[:3]}")
    assert not bad, "\n" + "\n".join(bad)
    after = rows_of(victim["org_id"])
    assert [t for t in before if before[t] != after[t]] == []
