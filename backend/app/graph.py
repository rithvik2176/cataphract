"""Unified attack-path intelligence across Web, API, Cloud and AI.

The graph is rebuilt from the organization's latest results on every request (latest completed scan per asset,
latest attack-path validation per scan, latest cloud assessment per account), so it always reflects rescans.

Rules:
  * every edge carries `evidence` (what was observed, with the record it came from) or is marked `inferred: true`
    with the reason; nothing is linked on name similarity
  * cross-domain links are made only on hard facts:
      hosted_on      a website/API/AI app resolved (at scan time) to the public IP of an EC2 instance in a connected
                     AWS account (IP equality between the scan's DNS resolution and ec2:DescribeInstances)
      same_host      an AI application and a website share a host name
      credential_for an AWS access key harvested during attack-path validation, in an org with a connected AWS
                     account; INFERRED (Cataphract never uses harvested keys to check which account they belong to)
  * cross-domain attack paths chain a web/API weakness that reaches the network (SSRF) with a cloud path that starts
    from the same instance; the step that needs the SSRF to reach the metadata service is inferred unless attack-path
    validation proved metadata access
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from . import db, store

SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF_W = {"confirmed": 1.0, "potential": 0.6}


def _latest_scans(org_id: str) -> List[Dict]:
    rows = db.database().query("SELECT id, asset_id, created FROM scans WHERE org_id=? AND status='completed' AND asset_id IS NOT NULL "
                               "ORDER BY created DESC", (org_id,))
    seen, out = set(), []
    for r in rows:
        if r["asset_id"] in seen:
            continue
        seen.add(r["asset_id"])
        doc = db.get(r["id"], org_id)
        if doc:
            out.append(doc)
    return out


def _latest_cloud(org_id: str) -> List[Dict]:
    out, seen = [], set()
    for r in store.q("SELECT id, asset_id, doc FROM cloud_assessments WHERE org_id=? AND status='completed' ORDER BY finished DESC", (org_id,)):
        if r["asset_id"] not in seen:
            seen.add(r["asset_id"])
            out.append({"id": r["id"], "asset_id": r["asset_id"], "doc": store.jload(r["doc"], {})})
    return out


def _latest_pentest(org_id: str, scan_id: str) -> Optional[Dict]:
    r = store.q("SELECT id, doc FROM pentests WHERE org_id=? AND scan_id=? AND status='completed' ORDER BY finished DESC LIMIT 1",
                (org_id, scan_id), one=True)
    return {"id": r["id"], "doc": store.jload(r["doc"], {})} if r else None


def risk(findings: List[Dict]) -> float:
    """Node risk 0-100: the worst open finding, weighted by evidence (confirmed > potential), plus a small breadth term.
    Counting is capped so repeating scans or duplicate findings cannot inflate it."""
    vals = sorted((SEV.get(f.get("severity"), 0) * 25 * CONF_W.get(f.get("status"), 0) for f in findings), reverse=True)
    if not vals:
        return 0.0
    return round(min(100.0, vals[0] + sum(vals[1:6]) * 0.05), 1)


def build(org_id: str, cross_domain: bool = True) -> Dict:
    from . import assets
    nodes: Dict[str, Dict] = {}
    edges: List[Dict] = []

    def node(nid, kind, label, division, **kw):
        nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label, "division": division, **kw})
        return nid

    def edge(a, b, kind, evidence=None, inferred=None):
        e = {"from": a, "to": b, "kind": kind}
        if inferred:
            e.update(inferred=True, reason=inferred)
        else:
            e["evidence"] = evidence or {}
        edges.append(e)

    asset_rows = {a["id"]: a for a in assets.list_assets(org_id)}
    ip_index: Dict[str, List[str]] = {}                       # public IP -> asset node ids
    host_index: Dict[str, List[str]] = {}
    ssrf: Dict[str, Dict] = {}                                 # asset node id -> SSRF finding
    harvested_keys: List[Tuple[str, Dict]] = []
    paths: List[Dict] = []
    for scan in _latest_scans(org_id):
        a = asset_rows.get(scan.get("asset_id"))
        if not a:
            continue
        an = node(f"asset:{a['id']}", a["kind"], a["name"], a["division"], target=a["target"], scan_id=scan["id"],
                  importance=a["business_importance"])
        open_f = [f for f in scan.get("findings", []) if f.get("status") in ("confirmed", "potential")]
        nodes[an]["risk"] = risk(open_f)
        nodes[an]["open_findings"] = len(open_f)
        for f in sorted(open_f, key=lambda f: -SEV.get(f.get("severity"), 0))[:15]:
            fn = node(f"finding:{f['id']}", "finding", f.get("title", ""), a["division"], severity=f.get("severity"), status=f.get("status"),
                      check_id=f.get("check_id"))
            edge(an, fn, "has_weakness", {"scan": scan["id"], "check_id": f.get("check_id"), "url": f.get("url"), "status": f.get("status")})
            if "SSRF" in (f.get("check_id") or "").upper() and f.get("status") == "confirmed":
                ssrf.setdefault(an, f)
        for ip in (scan.get("target_info") or {}).get("ips") or []:
            ip_index.setdefault(ip, []).append(an)
        host = ((scan.get("target_info") or {}).get("host") or "").lower()
        if host:
            host_index.setdefault(host, []).append(an)
        pt = _latest_pentest(org_id, scan["id"])
        for p in (pt or {}).get("doc", {}).get("paths", []):
            pn = node(f"path:{pt['id']}:{p['id']}", "attack_path", p["title"], a["division"], severity=p.get("severity"), status=p.get("status"))
            edge(an, pn, "attack_path", {"pentest": pt["id"], "status": p.get("status"), "steps": len(p.get("steps", []))})
            paths.append({"title": p["title"], "severity": p.get("severity"), "status": p.get("status"), "domains": [a["division"]],
                          "steps": [{"label": s.get("title"), "proven": s.get("proven")} for s in p.get("steps", [])], "source": pt["id"]})
            for s in p.get("steps", []):
                for sec in (s.get("evidence") or {}).get("secrets") or []:
                    if "aws" in (sec.get("kind") or "").lower() or "AKIA" in (sec.get("masked") or ""):
                        harvested_keys.append((an, {"name": sec.get("name"), "masked": sec.get("masked"), "pentest": pt["id"]}))
            if any("metadata" in (s.get("title") or "").lower() and s.get("proven") for s in p.get("steps", [])):
                nodes[an]["metadata_proven"] = True

    cloud_paths: List[Dict] = []
    for ca in _latest_cloud(org_id):
        a = asset_rows.get(ca["asset_id"])
        if not a:
            continue
        cn = node(f"asset:{a['id']}", "cloud_account", a["name"], "cloud", target=a["target"], assessment=ca["id"])
        doc = ca["doc"]
        nodes[cn]["risk"] = risk(doc.get("findings", []))
        nodes[cn]["open_findings"] = len(doc.get("findings", []))
        for inst in (doc.get("inventory") or {}).get("instances", []):
            if not inst.get("public_ip"):
                continue
            iid = f"ec2:{inst['id']}"
            node(iid, "ec2_instance", inst["id"], "cloud", public_ip=inst["public_ip"], imds=inst.get("imds_tokens"))
            edge(cn, iid, "contains", {"api": "ec2:DescribeInstances", "assessment": ca["id"]})
            for an in ip_index.get(inst["public_ip"], []):
                if cross_domain:
                    edge(an, iid, "hosted_on", {"scan_resolved_ip": inst["public_ip"], "ec2_public_ip": inst["public_ip"],
                                                "assessment": ca["id"]})
        for p in doc.get("paths", []):
            pn = node(f"cpath:{ca['id']}:{p['id']}", "attack_path", p["title"], "cloud", severity=p["severity"])
            edge(cn, pn, "attack_path", {"assessment": ca["id"], "inferred_steps": p.get("inferred_steps")})
            cloud_paths.append({**p, "assessment": ca["id"]})
            paths.append({"title": p["title"], "severity": p["severity"], "status": "proven" if not p.get("inferred_steps") else "partially inferred",
                          "domains": ["cloud"], "steps": [{"label": s["label"], "proven": not s["inferred"]} for s in p["steps"]],
                          "source": ca["id"]})
        if cross_domain:
            for an, key in harvested_keys:
                edge(an, cn, "credential_for", inferred="An AWS access key was harvested from this application during attack-path "
                                                        "validation; Cataphract never uses harvested keys to confirm which account they open.")

    cross: List[Dict] = []
    if cross_domain:
        for host, ans in host_index.items():
            ai = [x for x in ans if nodes[x]["kind"] == "ai_app"]
            web = [x for x in ans if nodes[x]["kind"] in ("website", "api")]
            for x in ai:
                for y in web:
                    edge(x, y, "same_host", {"host": host})
        # web SSRF -> instance it runs on -> cloud path from that instance
        for an, f in ssrf.items():
            for e in [e for e in edges if e["from"] == an and e["kind"] == "hosted_on"]:
                inst_id = nodes[e["to"]]["label"]
                for cp in cloud_paths:
                    if not any(inst_id in s["node"] for s in cp["steps"]):
                        continue
                    proven_meta = bool(nodes[an].get("metadata_proven"))
                    steps = [{"label": f"SSRF in {nodes[an]['label']}: {f.get('title')}", "domain": nodes[an]["division"], "proven": True,
                              "evidence": {"finding": f["id"], "url": f.get("url"), "parameter": f.get("parameter")}},
                             {"label": f"The application runs on EC2 instance {inst_id}", "domain": "cloud", "proven": True,
                              "evidence": e["evidence"]},
                             {"label": "SSRF reaches the instance metadata service and obtains the role's credentials", "domain": "cloud",
                              "proven": proven_meta, "inferred": not proven_meta,
                              "evidence": {"proven_by": "attack-path validation"} if proven_meta else
                              {"reason": "IMDSv1 is allowed on the instance, but metadata access was not demonstrated"}}]
                    steps += [{"label": s["label"], "domain": "cloud", "proven": not s["inferred"], "inferred": s["inferred"],
                               "evidence": s["evidence"]} for s in cp["steps"] if s["kind"] in ("iam_role", "s3_bucket", "rds", "account_admin")]
                    cross.append({"title": f"{nodes[an]['label']} → {cp['title'].split(' can read ')[-1] if ' can read ' in cp['title'] else cp['title']}",
                                  "severity": "critical" if proven_meta else cp["severity"], "domains": [nodes[an]["division"], "cloud"],
                                  "status": "proven" if all(s.get("proven") for s in steps) else "partially inferred", "steps": steps,
                                  "fix_first": f"Fix the SSRF ({f.get('check_id')}) and " + cp.get("fix_first", "").lower()})
    from .services import graph_service       # code attack paths persisted per project (SI-S5)
    try:
        code = graph_service.code_paths(org_id)
    except Exception:
        code = []
    paths = cross + paths + code
    paths.sort(key=lambda p: (-SEV.get(p.get("severity"), 0), p.get("status") != "proven"))
    return {"nodes": list(nodes.values()), "edges": edges, "paths": paths, "cross_domain_paths": len(cross), "code_paths": len(code),
            "cross_domain_enabled": cross_domain,
            "rules": "Edges cite evidence or are marked inferred; cross-domain links require IP or host equality."}
