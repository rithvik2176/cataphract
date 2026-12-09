"""Correlation and attack graphs (SI-S5, design section 3.2 C7 and C8).

  asset ↔ repository   an explicit, owner/admin-set association (PUT /api/v1/assets/{id}/repositories). Correlation
                       never links on names: no association, no link.
  correlate()          web ↔ code for one repository: a web finding of a linked asset and a code taint finding of the
                       same class, whose route matches the web finding's URL path and whose traced parameters include
                       the web finding's parameter. A link is `corroborates` evidence; a confirmed web finding gives its
                       code finding runtime proof (a new assessment version, assessment_service.apply_runtime_proof).
  refresh()            correlate, then build the project's attack graph (cataphract_engine.graph_model) from its open
                       code findings, the linked assets' open web findings, the links, and what attack-path validation
                       proved; persist it when its inputs changed; and give every assessed finding on a path its path
                       term. Never raises (refresh_safe): it runs after analyses, scans and link changes.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from fastapi import HTTPException

from .. import entitlements, store

log = logging.getLogger("cataphract.graph")
CAPABILITY = "intel.attack_graph"

SCHEMA = """
CREATE TABLE IF NOT EXISTS attack_graphs (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, scope TEXT NOT NULL, scope_id TEXT,
  inputs TEXT NOT NULL, nodes TEXT NOT NULL, edges TEXT NOT NULL, paths TEXT NOT NULL, model_version TEXT, created {FLOAT} NOT NULL);
CREATE INDEX IF NOT EXISTS ix_graph_scope ON attack_graphs(org_id, scope, scope_id, created);
CREATE TABLE IF NOT EXISTS asset_repositories (org_id TEXT NOT NULL, asset_id TEXT NOT NULL, repo_id TEXT NOT NULL,
  created_by TEXT NOT NULL, created {FLOAT} NOT NULL, PRIMARY KEY (org_id, asset_id, repo_id));
CREATE TABLE IF NOT EXISTS finding_links (org_id TEXT NOT NULL, web_id TEXT NOT NULL, code_id TEXT NOT NULL, repo_id TEXT NOT NULL,
  kind TEXT NOT NULL, detail TEXT NOT NULL, created {FLOAT} NOT NULL, PRIMARY KEY (org_id, web_id, code_id));
CREATE INDEX IF NOT EXISTS ix_links_repo ON finding_links(org_id, repo_id)
"""
INJECTION = {"sqli", "xss", "cmdi", "path", "redirect", "ssti", "deser", "code", "ssrf"}


# ------------------------------------------------------------------ asset ↔ repository
def asset_repositories(org_id: str, asset_id: str) -> List[str]:
    return [r["repo_id"] for r in store.q("SELECT repo_id FROM asset_repositories WHERE org_id=? AND asset_id=? ORDER BY repo_id",
                                          (org_id, asset_id))]


def set_asset_repositories(org_id: str, asset_id: str, repo_ids: List[str], user_id: str) -> List[str]:
    from .. import assets, projects
    if not assets.get(org_id, asset_id):
        raise HTTPException(404, "Asset not found")
    wanted = sorted(set(repo_ids))
    for rid in wanted:
        projects.load(org_id, rid)                       # 404 for another org's repository
    before = set(asset_repositories(org_id, asset_id))
    store.x("DELETE FROM asset_repositories WHERE org_id=? AND asset_id=?", (org_id, asset_id))
    now = time.time()
    for rid in wanted:
        store.x("INSERT INTO asset_repositories (org_id, asset_id, repo_id, created_by, created) VALUES (?,?,?,?,?)",
                (org_id, asset_id, rid, user_id, now))
    store.audit(org_id, user_id, "asset.repositories", asset_id, {"repositories": wanted})
    for rid in sorted(before | set(wanted)):
        refresh_safe(org_id, rid)
    return wanted


def _linked_hosts(org_id: str, repo_id: str) -> List[Tuple[str, str]]:
    """(asset id, host) of every asset linked to the repository."""
    out = []
    for r in store.q("""SELECT a.id, a.target FROM asset_repositories l JOIN assets a ON a.id = l.asset_id AND a.org_id = l.org_id
                        WHERE l.org_id=? AND l.repo_id=? ORDER BY a.id""", (org_id, repo_id)):
        host = (urlsplit(r["target"] or "").hostname or r["target"] or "").lower()
        if host:
            out.append((r["id"], host))
    return out


def repos_for_host(org_id: str, host: str) -> List[str]:
    rows = store.q("""SELECT DISTINCT l.repo_id, a.target FROM asset_repositories l JOIN assets a ON a.id = l.asset_id AND a.org_id = l.org_id
                      WHERE l.org_id=?""", (org_id,))
    return sorted({r["repo_id"] for r in rows if (urlsplit(r["target"] or "").hostname or r["target"] or "").lower() == host.lower()})


# ------------------------------------------------------------------ correlation (C7)
def _route_regex(path: str) -> re.Pattern:
    parts = []
    for seg in (path or "/").strip("/").split("/"):
        if re.fullmatch(r"<[^>]+>|\{[^}]+\}|:\w+|\[[^\]]+\]", seg):
            parts.append(r"[^/]+")
        else:
            parts.append(re.escape(seg))
    return re.compile("^/" + "/".join(parts) + "/?$")


def _params(detail: Dict) -> List[str]:
    if detail.get("params") is not None:
        return list(detail["params"])
    m = re.search(r"HTTP request \(([^)]*)\)", detail.get("description") or "")   # findings stored before SI-S5
    return [p.strip() for p in m.group(1).split(",")] if m else []


def match(web: Dict, code: Dict) -> Optional[Dict]:
    """The correlation of one web finding with one code finding, or None. Deterministic; route and parameter only."""
    from ..remediation.mapping import vclass_of
    vcls = vclass_of(web.get("check_id") or "")
    if not vcls or vcls != (code.get("vclass") or "") or not (code.get("route") or {}).get("path"):
        return None
    path = urlsplit(web.get("url") or "").path or "/"
    if not _route_regex(code["route"]["path"]).match(path.rstrip("/") or "/"):
        return None
    param = (web.get("parameter") or "").strip()
    params = _params(code)
    if param and params and param.lower() not in {p.lower() for p in params}:
        return None
    return {"vclass": vcls, "url_path": path, "route": code["route"]["path"], "parameter": param or None,
            "code_params": params, "file": code.get("file"), "line": code.get("line")}


def correlate(org_id: str, repo_id: str) -> List[Dict]:
    """Rebuild the repository's web ↔ code links. Returns the links."""
    hosts = _linked_hosts(org_id, repo_id)
    store.x("DELETE FROM finding_links WHERE org_id=? AND repo_id=?", (org_id, repo_id))
    if not hosts:
        return []                                        # zero links without an asset ↔ repository association
    code = [r for r in store.q("SELECT id, detail FROM findings WHERE org_id=? AND repo_id=? AND source='code' AND status='open'",
                               (org_id, repo_id))]
    code = [(r["id"], store.jload(r["detail"], {})) for r in code]
    code = [(i, d) for i, d in code if d.get("engine") == "taint" or "taint" in (d.get("engines") or [])]
    links, now = [], time.time()
    for _aid, host in hosts:
        for w in store.q("SELECT id, detail FROM findings WHERE org_id=? AND source='web' AND asset=? AND status='open' ORDER BY id",
                         (org_id, host)):
            wd = store.jload(w["detail"], {})
            if wd.get("status") not in ("confirmed", "potential"):
                continue
            for cid, cd in code:
                m = match(wd, cd)
                if not m:
                    continue
                m["web_status"] = wd.get("status")
                store.x("""INSERT INTO finding_links (org_id, web_id, code_id, repo_id, kind, detail, created) VALUES (?,?,?,?,?,?,?)
                           ON CONFLICT (org_id, web_id, code_id) DO NOTHING""",
                        (org_id, w["id"], cid, repo_id, "corroborates", json.dumps(m), now))
                links.append({"web": w["id"], "code": cid, **m})
                if wd.get("status") == "confirmed":
                    from . import assessment_service
                    assessment_service.apply_runtime_proof(org_id, cid, {**wd, "id": w["id"]})
    return links


# ------------------------------------------------------------------ attack graph (C8)
def _weaknesses(org_id: str, repo_id: str, hosts: List[Tuple[str, str]]) -> Tuple[List[Dict], Dict[str, str], List[str]]:
    """Graph weaknesses for the repository's open code findings and its linked assets' open web findings, a map from
    web scan finding id to index id, and the scans those web findings came from."""
    from cataphract_engine import graph_model
    from ..remediation.mapping import vclass_of
    out: List[Dict] = []
    scan_ids: Dict[str, str] = {}
    scans: List[str] = []
    for r in store.q("""SELECT f.id, f.detail, f.title, f.severity, a.doc FROM findings f LEFT JOIN finding_assessments a
                        ON a.org_id = f.org_id AND a.finding_id = f.id AND a.version =
                           (SELECT MAX(version) FROM finding_assessments b WHERE b.org_id = f.org_id AND b.finding_id = f.id)
                        WHERE f.org_id=? AND f.repo_id=? AND f.source='code' AND f.status='open' ORDER BY f.id""", (org_id, repo_id)):
        d, a = store.jload(r["detail"], {}), store.jload(r["doc"], {}) if r["doc"] else {}
        reach = (a.get("reachability") or {}).get("verdict") or ""
        route = (d.get("route") or {}).get("path")
        entry = None
        if reach.startswith("reachable_"):
            entry = {"route": route or (a.get("reachability") or {}).get("function") or d.get("file"), "access": reach[len("reachable_"):],
                     "evidence": {"reachability": reach, "rule": (a.get("exploitability") or {}).get("rule")}}
        fam = (d.get("vclass") or ("secrets" if "secrets" in (d.get("engines") or [d.get("engine")]) else "")).lower()
        ex = (a.get("exploitability") or {}).get("verdict")
        out.append(graph_model.weakness(r["id"], fam, r["title"] or "", r["severity"] or "medium", domain="code", entry=entry,
                                        proven=ex == "proven", exploitability=ex, detection=(a.get("confidence") or {}).get("detection"),
                                        code=d.get("code") or "", location={"file": d.get("file"), "line": d.get("line")}))
    for _aid, host in hosts:
        for r in store.q("""SELECT id, detail, title, severity, last_ref FROM findings
                            WHERE org_id=? AND source='web' AND asset=? AND status='open' ORDER BY id""", (org_id, host)):
            d = store.jload(r["detail"], {})
            if d.get("status") not in ("confirmed", "potential"):
                continue
            fam = vclass_of(d.get("check_id") or "") or ""
            fam = {"massassign": "mass_assignment", "cookie": "session", "secret": "secrets", "exposed": "path"}.get(fam, fam)
            path = urlsplit(d.get("url") or "").path or "/"
            out.append(graph_model.weakness(r["id"], fam, r["title"] or "", r["severity"] or "medium", domain="web",
                                            entry={"route": f"{host}{path}", "access": "public",
                                                   "evidence": {"url": d.get("url"), "parameter": d.get("parameter"), "scan": r["last_ref"]}},
                                            proven=d.get("status") == "confirmed", detection=95 if d.get("status") == "confirmed" else 60,
                                            location={"url": d.get("url")}))
            if d.get("id"):
                scan_ids[d["id"]] = r["id"]
            if r["last_ref"] and r["last_ref"] not in scans:
                scans.append(r["last_ref"])
    return out, scan_ids, scans


def build(org_id: str, repo_id: str) -> Dict:
    from cataphract_engine import graph_model
    from .. import graph as org_graph
    hosts = _linked_hosts(org_id, repo_id)
    weaknesses, scan_ids, scans = _weaknesses(org_id, repo_id, hosts)
    links = [(r["web_id"], r["code_id"]) for r in store.q("SELECT web_id, code_id FROM finding_links WHERE org_id=? AND repo_id=?",
                                                          (org_id, repo_id))]
    pentest_paths = []
    for sid in sorted(scans):
        pt = org_graph._latest_pentest(org_id, sid)
        pentest_paths += (pt or {}).get("doc", {}).get("paths", [])
    proofs = graph_model.proofs_from_pentest(pentest_paths)
    for evs in proofs["capabilities"].values():           # pentest paths name scan finding IDs; the graph uses index IDs
        for e in evs:
            e["entry_finding"] = scan_ids.get(e.get("entry_finding"), e.get("entry_finding"))
    return graph_model.build(weaknesses, links, proofs)


def _inputs_hash(doc: Dict) -> str:
    return hashlib.sha256(json.dumps({k: doc[k] for k in ("nodes", "edges", "paths")}, sort_keys=True, default=str).encode()).hexdigest()


def refresh(org_id: str, repo_id: str) -> Dict:
    from cataphract_engine import graph_model
    from . import assessment_service
    links = correlate(org_id, repo_id)
    doc = build(org_id, repo_id)
    h = _inputs_hash(doc)
    prev = store.q("SELECT id, inputs FROM attack_graphs WHERE org_id=? AND scope='project' AND scope_id=? ORDER BY created DESC LIMIT 1",
                   (org_id, repo_id), one=True)
    stored = False
    if not prev or prev["inputs"] != h:
        store.x("""INSERT INTO attack_graphs (id, org_id, scope, scope_id, inputs, nodes, edges, paths, model_version, created)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (store.new_id("agr"), org_id, "project", repo_id, h, json.dumps(doc["nodes"]), json.dumps(doc["edges"]),
                 json.dumps({"paths": doc["paths"], "groups": doc["groups"], "stats": doc["stats"],
                             "rules_version": doc["rules_version"]}), doc["model_version"], time.time()))
        stored = True
    member = graph_model.memberships(doc["paths"])
    code_ids = [r["id"] for r in store.q("SELECT id FROM findings WHERE org_id=? AND repo_id=? AND source='code'", (org_id, repo_id))]
    for fid in code_ids:
        assessment_service.reprioritize(org_id, fid, member.get(fid, []))
    return {"links": len(links), "paths": len(doc["paths"]), "stored": stored}


def refresh_safe(org_id: Optional[str], repo_id: Optional[str]) -> Optional[Dict]:
    if not org_id or not repo_id:
        return None
    try:
        return refresh(org_id, repo_id)
    except Exception:
        log.exception("attack graph refresh failed (org %s, repository %s)", org_id, repo_id)
        return None


def refresh_for_web_scan(org_id: Optional[str], target: str) -> None:
    host = (urlsplit(target or "").hostname or target or "").lower()
    if not org_id or not host:
        return
    try:
        repos = repos_for_host(org_id, host)
    except Exception:
        log.exception("looking up linked repositories failed")
        return
    for rid in repos:
        refresh_safe(org_id, rid)


def delete_for_repo(org_id: str, repo_id: str) -> None:
    store.x("DELETE FROM attack_graphs WHERE org_id=? AND scope='project' AND scope_id=?", (org_id, repo_id))
    store.x("DELETE FROM finding_links WHERE org_id=? AND repo_id=?", (org_id, repo_id))
    store.x("DELETE FROM asset_repositories WHERE org_id=? AND repo_id=?", (org_id, repo_id))


# ------------------------------------------------------------------ read
def allowed(org_id: str) -> bool:
    return entitlements.has(org_id, CAPABILITY)


def _gate(org_id: str) -> None:
    if not allowed(org_id):
        raise HTTPException(402, "Attack graphs are not included in your plan. See Settings → Plan & usage.")


def _row_doc(r: Dict) -> Dict:
    extra = store.jload(r["paths"], {}) or {}
    return {"id": r["id"], "scope": r["scope"], "scope_id": r["scope_id"], "model_version": r["model_version"], "created": r["created"],
            "nodes": store.jload(r["nodes"], []), "edges": store.jload(r["edges"], []), "paths": extra.get("paths", []),
            "groups": extra.get("groups", []), "stats": extra.get("stats", {}), "rules_version": extra.get("rules_version")}


def latest_for_project(org_id: str, repo_id: str) -> Optional[Dict]:
    r = store.q("SELECT * FROM attack_graphs WHERE org_id=? AND scope='project' AND scope_id=? ORDER BY created DESC LIMIT 1",
                (org_id, repo_id), one=True)
    return _row_doc(r) if r else None


def project_graph(org_id: str, repo_id: str) -> Dict:
    _gate(org_id)
    g = latest_for_project(org_id, repo_id)
    if not g:
        raise HTTPException(404, "No attack graph yet: one is built when the project's code is analysed")
    return g


def path(org_id: str, path_id: str) -> Dict:
    """One path with the evidence of every edge, from the latest graph of each project that holds it."""
    _gate(org_id)
    for r in store.q("""SELECT g.* FROM attack_graphs g WHERE g.org_id=? AND g.created =
                        (SELECT MAX(created) FROM attack_graphs h WHERE h.org_id=g.org_id AND h.scope=g.scope AND h.scope_id=g.scope_id)
                        ORDER BY g.created DESC""", (org_id,)):
        doc = _row_doc(r)
        for p in doc["paths"]:
            if p["id"] == path_id:
                index = {(e["from"], e["to"], e["kind"]): e for e in doc["edges"]}
                return {**p, "project": doc["scope_id"], "graph": doc["id"],
                        "edges": [index.get((e["from"], e["to"], e["kind"]), e) for e in p["edges"]]}
    raise HTTPException(404, "Attack path not found")


def code_paths(org_id: str) -> List[Dict]:
    """Every project's latest code attack paths, for the organization graph (graph.py)."""
    if not allowed(org_id):
        return []
    out = []
    for r in store.q("""SELECT g.* FROM attack_graphs g WHERE g.org_id=? AND g.scope='project' AND g.created =
                        (SELECT MAX(created) FROM attack_graphs h WHERE h.org_id=g.org_id AND h.scope='project' AND h.scope_id=g.scope_id)""",
                     (org_id,)):
        for p in (store.jload(r["paths"], {}) or {}).get("paths", []):
            out.append({"title": p["title"], "severity": p["severity"], "status": p["status"], "domains": ["code"],
                        "steps": [{"label": s["label"], "proven": None} for s in p["steps"]], "source": r["id"], "path_id": p["id"]})
    return out
