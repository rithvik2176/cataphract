"""Attack graph (SI-S5, design section 3.2 C8): how weaknesses combine into a path from an entry point to a sensitive
asset. Deterministic, declarative (rules.json) and explainable.

Nodes
  entry       a route an attacker can call (public, authenticated or internal)
  weakness    a finding (code or web)
  capability  what an attacker gains (read_file, exec_code, sql_read, forge_session, act_as_admin, ...)
  asset       what the capability reaches (database, secret_store, admin_function, host, ...)
Edges
  reaches       entry -> weakness       evidence: the reachability verdict or the scanned URL
  exploits      weakness -> capability  rule `grants`
  enables       capability -> weakness  rule `requires` (a committed secret is read through a file read)
  derives       capability -> capability rule `derives`
  accesses      capability -> asset     rule `accesses`
  corroborates  web weakness -> code weakness (the correlator's link)

Honesty rules (kept from chains.py):
  * every edge carries `evidence` or `inferred: true` with a `reason`;
  * an edge is `proven` only on runtime evidence: a confirmed finding plus an attack-path validation (pentest) step of
    the matching MITRE technique, or a harvested secret whose name is in the weakness's code;
  * a path is `proven` only if every edge on it is proven, otherwise it is a `hypothesis`, and a hypothesis is never
    rated critical (capped to high).
Weaknesses whose family has `requires` (committed secrets) are never reached from an entry directly: only through a
capability that exposes them.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

RULES = json.loads(Path(__file__).with_name("rules.json").read_text(encoding="utf-8"))
RULES_VERSION = RULES["version"]
MODEL_VERSION = "attack-graph@v1"
SIGNING = re.compile(RULES["signing"]["pattern"], re.I)
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MAX_DEPTH = 9            # steps past the first capability
MAX_PATHS = 50
PROVEN_EXPLOIT = ("proven",)
SECRET_NAME = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\s*[:=]")


def _h(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:10]


def secret_names(code: str) -> List[str]:
    """Upper-case identifiers assigned on a finding's line (JWT_SECRET = ..., SECRET_KEY: ...)."""
    return sorted(set(SECRET_NAME.findall(code or "")))


def weakness(fid: str, family: str, title: str, severity: str, *, domain: str = "code", entry: Optional[Dict] = None,
             proven: bool = False, exploitability: Optional[str] = None, detection: Optional[int] = None,
             code: str = "", location: Optional[Dict] = None) -> Dict:
    """The graph's view of one finding. `entry`: {"route", "access" (public|authenticated|internal), "evidence"} when
    an entry point reaches it; `proven`: runtime evidence (a confirmed web finding, or a code finding a runtime test
    proved)."""
    names = secret_names(code)
    return {"id": fid, "family": (family or "").lower(), "title": title, "severity": severity, "domain": domain, "entry": entry,
            "proven": bool(proven), "exploitability": exploitability, "detection": detection, "secret_names": names,
            "signing": any(SIGNING.search(n) for n in names), "location": location or {}}


def grants(w: Dict) -> List[str]:
    out = list(RULES["grants"].get(w["family"], []))
    if w["family"] == "secrets" and w["signing"]:
        out += [g for g in RULES["signing"]["grants"] if g not in out]
    return out


def proofs_from_pentest(paths: Iterable[Dict]) -> Dict:
    """What attack-path validation proved: {capability: [evidence]} for proven steps of a known technique, keyed by
    the finding the path started from, and the names of harvested secrets."""
    caps: Dict[str, List[Dict]] = {}
    secrets: Set[str] = set()
    tech = RULES["techniques"]
    for p in paths or []:
        entry = (p.get("entry") or {}).get("finding_id")
        for s in p.get("steps") or []:
            if not s.get("proven"):
                continue
            cap = tech.get(s.get("technique") or "")
            if cap:
                caps.setdefault(cap, []).append({"pentest_path": p.get("id"), "step": s.get("title"), "entry_finding": entry})
            for sec in (s.get("evidence") or {}).get("secrets") or []:
                if sec.get("name"):
                    secrets.add(str(sec["name"]).upper())
    return {"capabilities": caps, "secrets": sorted(secrets)}


def build(weaknesses: List[Dict], links: Optional[List[Tuple[str, str]]] = None, proofs: Optional[Dict] = None) -> Dict:
    """The graph and its attack paths. `links`: (web weakness id, code weakness id) pairs from the correlator."""
    proofs = proofs or {"capabilities": {}, "secrets": []}
    proven_caps = proofs.get("capabilities") or {}
    harvested = set(proofs.get("secrets") or [])
    nodes: Dict[str, Dict] = {}
    edges: List[Dict] = []
    by_id = {w["id"]: w for w in weaknesses}

    def node(nid: str, kind: str, label: str, **kw) -> str:
        nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label, **kw})
        return nid

    def edge(a: str, b: str, kind: str, proven: bool, evidence: Optional[Dict] = None, reason: Optional[str] = None):
        e = {"from": a, "to": b, "kind": kind, "proven": bool(proven)}
        if evidence:
            e["evidence"] = evidence
        else:
            e.update(inferred=True, reason=reason or "rule")
        edges.append(e)

    requires = RULES["requires"]
    for w in sorted(weaknesses, key=lambda w: w["id"]):
        wn = node(f"weakness:{w['id']}", "weakness", w["title"], finding=w["id"], family=w["family"], severity=w["severity"],
                  domain=w["domain"], proven=w["proven"], exploitability=w.get("exploitability"), detection=w.get("detection"),
                  location=w.get("location"))
        if w.get("entry") and w["family"] not in requires:
            en = w["entry"]
            eid = node(f"entry:{en.get('access') or 'unknown'}:{en.get('route') or '?'}", "entry", en.get("route") or "?",
                       access=en.get("access"))
            edge(eid, wn, "reaches", w["proven"], evidence=en.get("evidence") or {"route": en.get("route"), "access": en.get("access")})
        # a committed secret that attack-path validation harvested is proven to be in the attacker's hands
        w_proven = w["proven"] or bool(harvested & set(w["secret_names"]))
        for cap in grants(w):
            cn = node(f"capability:{cap}", "capability", cap)
            proof = [p for p in proven_caps.get(cap, [])
                     if w["family"] in requires or p.get("entry_finding") in (None, w["id"])] if w_proven else []
            if proof:
                edge(wn, cn, "exploits", True, evidence={"rule": RULES_VERSION, "proven_by": proof[0]})
            else:
                edge(wn, cn, "exploits", False, reason=f"{RULES_VERSION}: a {w['family']} weakness grants {cap}"
                     + ("" if w_proven else " (the weakness itself is not proven at runtime)"))
        for cap in requires.get(w["family"], []):
            cn = node(f"capability:{cap}", "capability", cap)
            read = sorted(harvested & set(w["secret_names"]))
            if read:
                edge(cn, wn, "enables", True, evidence={"harvested_secrets": read, "rule": RULES_VERSION})
            else:
                edge(cn, wn, "enables", False, reason=f"{RULES_VERSION}: {cap} exposes a committed {w['family']} value"
                     + (f" ({', '.join(w['secret_names'])})" if w["secret_names"] else ""))
    for d in RULES["derives"]:
        a, b = f"capability:{d['from']}", f"capability:{d['to']}"
        if a in nodes:
            node(b, "capability", d["to"])
            if d["to"] in proven_caps:
                edge(a, b, "derives", True, evidence={"proven_by": proven_caps[d["to"]][0], "rule": RULES_VERSION})
            else:
                edge(a, b, "derives", False, reason=d["reason"])
    for cid in [n for n in list(nodes) if n.startswith("capability:")]:
        cap = cid.split(":", 1)[1]
        for asset in RULES["accesses"].get(cap, []):
            an = node(f"asset:{asset}", "asset", asset, severity=RULES["asset_severity"].get(asset, "medium"))
            edge(cid, an, "accesses", cap in proven_caps, evidence={"proven_by": proven_caps[cap][0]} if cap in proven_caps else None,
                 reason=f"{RULES_VERSION}: {cap} reaches the {asset.replace('_', ' ')}")
    for web_id, code_id in sorted(set(links or [])):
        if web_id in by_id and code_id in by_id:
            edge(f"weakness:{web_id}", f"weakness:{code_id}", "corroborates", True,
                 evidence={"correlation": "route and parameter match", "web": web_id, "code": code_id})
    paths = search(nodes, edges)
    corro = {}
    for web_id, code_id in links or []:
        corro.setdefault(web_id, []).append(code_id)
    for p in paths:
        p["findings"] = sorted(set(p["findings"] + [c for f in p["findings"] for c in corro.get(f, [])]))
    return {"model_version": MODEL_VERSION, "rules_version": RULES_VERSION, "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": edges, "paths": paths, "groups": root_causes(weaknesses),
            "stats": {"nodes": len(nodes), "edges": len(edges), "paths": len(paths)}}


def search(nodes: Dict[str, Dict], edges: List[Dict]) -> List[Dict]:
    """The best path from every entry to every asset it can reach, then the best MAX_PATHS overall by (proven, severity,
    weakest step confidence, length). Entries reach weaknesses; past the first capability, the continuation to each
    asset is the cheapest one (fewest inferred steps, then fewest steps, then node IDs: deterministic), computed once
    per capability, so the search is linear in the graph rather than in the number of simple paths."""
    import heapq
    adj: Dict[str, List[Dict]] = {}
    for e in edges:
        if e["kind"] in ("corroborates", "reaches"):
            continue
        adj.setdefault(e["from"], []).append(e)
    for k in adj:
        adj[k].sort(key=lambda e: e["to"])

    def continuations(cap: str) -> Dict[str, List[Dict]]:
        """{asset node: edges from cap to it} by cost (inferred steps, steps)."""
        best: Dict[str, Tuple[int, int]] = {cap: (0, 0)}
        back: Dict[str, Dict] = {}
        heap = [(0, 0, cap)]
        while heap:
            inf, hops, at = heapq.heappop(heap)
            if (inf, hops) > best.get(at, (inf, hops)) or hops >= MAX_DEPTH:
                continue
            for e in adj.get(at, []):
                cost = (inf + (not e["proven"]), hops + 1)
                if e["to"] not in best or cost < best[e["to"]]:
                    best[e["to"]] = cost
                    back[e["to"]] = e
                    heapq.heappush(heap, (cost[0], cost[1], e["to"]))
        out = {}
        for n in best:
            if nodes[n]["kind"] != "asset":
                continue
            trail, at = [], n
            while at != cap:
                trail.append(back[at])
                at = back[at]["from"]
            out[n] = trail[::-1]
        return out

    conts: Dict[str, Dict[str, List[Dict]]] = {}
    cands: List[Tuple[tuple, List[Dict]]] = []
    for r in sorted((e for e in edges if e["kind"] == "reaches"), key=lambda e: (e["from"], e["to"])):
        w = nodes[r["to"]]
        for x in adj.get(r["to"], []):
            if x["kind"] != "exploits":
                continue
            if x["to"] not in conts:
                conts[x["to"]] = continuations(x["to"])
            for asset, cont in conts[x["to"]].items():
                trail = [r, x] + cont
                if any(nodes[e["to"]].get("finding") == w.get("finding") for e in cont):
                    continue                                   # a simple path never revisits its weakness
                proven = all(e["proven"] for e in trail)
                sev = nodes[asset].get("severity", "medium")
                sev = "high" if sev == "critical" and not proven else sev
                conf = [nodes[e["to"]].get("detection") for e in trail if nodes[e["to"]]["kind"] == "weakness"]
                weakest = min((c for c in conf if c is not None), default=0)
                cands.append(((not proven, -SEV_RANK[sev], -weakest, len(trail), r["from"], r["to"], asset), trail))
    cands.sort(key=lambda c: c[0])
    out: List[Dict] = []
    seen: Set[str] = set()
    for _key, trail in cands:
        p = _path(nodes, trail)
        if p["id"] in seen:
            continue
        ws = set(p["findings"])
        if any(q["asset"] == p["asset"] and set(q["findings"]) < ws for q in out):
            continue                                           # a shorter path to the same asset already explains it
        seen.add(p["id"])
        out.append(p)
        if len(out) >= MAX_PATHS:
            break
    return out


def _path(nodes: Dict[str, Dict], trail: List[Dict]) -> Dict:
    seq = [trail[0]["from"]] + [e["to"] for e in trail]
    asset = nodes[seq[-1]]
    findings = [nodes[n]["finding"] for n in seq if nodes[n]["kind"] == "weakness"]
    proven = all(e["proven"] for e in trail)
    sev = asset.get("severity", "medium")
    if not proven and sev == "critical":
        sev = "high"
    conf = [nodes[n].get("detection") for n in seq if nodes[n]["kind"] == "weakness"]
    steps = [{"node": n, "kind": nodes[n]["kind"], "label": nodes[n]["label"],
              **({"finding": nodes[n]["finding"]} if nodes[n]["kind"] == "weakness" else {})} for n in seq]
    return {"id": "ap-" + _h(*seq), "title": f"{nodes[seq[0]]['label']} → {asset['label'].replace('_', ' ')}",
            "entry": seq[0], "asset": asset["label"], "severity": sev, "status": "proven" if proven else "hypothesis",
            "steps": steps, "edges": [{k: e[k] for k in ("from", "to", "kind", "proven")} | ({"reason": e["reason"]} if e.get("inferred") else {})
                                      for e in trail],
            "findings": findings, "weakest": min((c for c in conf if c is not None), default=None),
            "inferred_steps": sum(1 for e in trail if not e["proven"])}


def root_causes(weaknesses: List[Dict]) -> List[Dict]:
    """Findings that share one sink location: one root cause, referenced (never merged)."""
    by: Dict[Tuple[str, int], List[str]] = {}
    for w in weaknesses:
        loc = w.get("location") or {}
        if loc.get("file") and loc.get("line"):
            by.setdefault((loc["file"], int(loc["line"])), []).append(w["id"])
    return [{"id": "rc-" + _h(f, str(ln)), "file": f, "line": ln, "findings": sorted(set(ids))}
            for (f, ln), ids in sorted(by.items()) if len(set(ids)) > 1]


def memberships(paths: List[Dict]) -> Dict[str, List[Dict]]:
    """{finding id: [{path, title, severity, status}]} for every path a finding is on (the prioritizer takes the best)."""
    out: Dict[str, List[Dict]] = {}
    for p in paths:
        for f in p["findings"]:
            out.setdefault(f, []).append({"path": p["id"], "title": p["title"], "severity": p["severity"], "status": p["status"]})
    return out
