"""GraphQL security checks (called from A01 for every GraphQL endpoint found).

All probes are read-only. Mutation probes only ever select `__typename` on the mutation root, which
executes no resolver, so "mutations are accepted over GET" is proven without changing any data.
Data-exposure checks request at most a handful of scalar fields and store only field names, item
counts and masked samples.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional
from urllib.parse import quote, urlencode, urlsplit

from .base import CONFIRMED, POTENTIAL
from .signatures import mask

REF = ["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html", "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"]
PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/api/v1/graphql", "/query", "/gql")
TYPE_REF = "kind name ofType{kind name ofType{kind name ofType{kind name}}}"
INTROSPECTION = ("query{__schema{queryType{name} mutationType{name} types{name kind fields{name args{name type{" + TYPE_REF + "}} type{"
                 + TYPE_REF + "}}}}}")
SENSITIVE_TYPE = re.compile(r"user|account|customer|member|profile|employee|admin|order|payment|invoice|card|patient|staff", re.I)
SECRET_FIELD = re.compile(r"password|passwd|hash|token|secret|api_?key|ssn|card_?number|cvv|private", re.I)
PREFERRED = re.compile(r"^(?:id|email|name|username|role|login)$", re.I)
TYPOS = ("usr", "user1", "produc", "accoun", "ordr", "seach")


def _unwrap(t: Optional[Dict]) -> Dict:
    while t and t.get("kind") in ("NON_NULL", "LIST") and t.get("ofType"):
        t = t["ofType"]
    return t or {}


def _is_list(t: Optional[Dict]) -> bool:
    while t:
        if t.get("kind") == "LIST":
            return True
        t = t.get("ofType")
    return False


def _json(r) -> Optional[object]:
    try:
        return json.loads(r.text)
    except (ValueError, AttributeError):
        return None


class GraphQLTester:
    def __init__(self, ctx, owasp: str, vectors: Dict[str, str]):
        self.ctx, self.ow, self.V = ctx, owasp, vectors

    async def discover(self) -> List[str]:
        site = self.ctx.site
        cands = [self.ctx.url(p) for p in PATHS]
        for u in sorted(getattr(site, "js_endpoints", set()) or set()):
            if "graphql" in u.lower() and urlsplit(u).hostname == urlsplit(self.ctx.target_url).hostname:
                cands.append(u.split("?")[0])
        found = []
        for u in dict.fromkeys(cands):
            r = await self.post(u, {"query": "query{__typename}"})
            d = _json(r) if r else None
            if isinstance(d, dict) and isinstance(d.get("data"), dict) and "__typename" in d["data"]:
                found.append(u)
            if len(found) >= 3:
                break
        return found

    async def post(self, url, body, ctype="application/json", anonymous: bool = False, **kw):
        content = body if isinstance(body, str) else json.dumps(body)
        anon = getattr(self.ctx, "anonymous", dict)() if anonymous else {}
        return await self.ctx.req("POST", url, content=content, headers={"Content-Type": ctype, **anon.get("headers", {})},
                                  follow_redirects=False, **{k: v for k, v in anon.items() if k != "headers"}, **kw)

    async def run(self):
        for url in await self.discover():
            schema = await self.introspection(url)
            if schema is None:
                await self.suggestions(url)
            await self.csrf(url, schema)
            await self.batching(url)
            if schema is not None:
                await self.depth(url)
                await self.unauth_data(url, schema)

    # ------------------------------------------------------------------ checks
    async def introspection(self, url) -> Optional[Dict]:
        r = await self.post(url, {"query": INTROSPECTION}, anonymous=True)   # the finding says "unauthenticated"
        d = _json(r) if r else None
        sch = (d or {}).get("data", {}).get("__schema") if isinstance(d, dict) and isinstance(d.get("data"), dict) else None
        if not sch or not sch.get("types"):
            return None
        names = [t["name"] for t in sch["types"] if not t["name"].startswith("__")]
        self.ctx.add(check_id="A01-GQL-INTROSPECTION", owasp=self.ow, url=url, status=CONFIRMED, confidence="certain",
                     vector=self.V["graphql_introspection"], title="GraphQL introspection enabled",
                     description=f"The GraphQL endpoint answered an unauthenticated introspection query, revealing {len(names)} types "
                                 f"(e.g. {', '.join(names[:8])}).",
                     impact="Attackers can enumerate every query, mutation and field, including hidden or administrative operations.",
                     remediation="Disable introspection in production or restrict it to authenticated developers; enforce field-level authorization.",
                     cwe="CWE-200", references=REF, evidence={**r.evidence(), "snippet": r.text[:600]})
        return sch

    async def suggestions(self, url):
        for typo in TYPOS:
            r = await self.post(url, {"query": "query{" + typo + "}"})
            m = re.search(r"Did you mean [^\"\n]{0,120}", r.text) if r else None
            if m:
                self.ctx.add(check_id="A01-GQL-SUGGESTIONS", owasp=self.ow, url=url, status=CONFIRMED, confidence="certain",
                             vector=self.V["version_disclosure"], title="GraphQL field suggestions leak the schema",
                             description=f"Introspection is disabled, but a misspelled field ('{typo}') returned \"{m.group(0)}\": the schema can be "
                                         "reconstructed field by field (e.g. with Clairvoyance).",
                             impact="Disabling introspection gives a false sense of security while the schema stays recoverable.",
                             remediation="Disable field suggestions in production (most servers have a flag), in addition to introspection.",
                             cwe="CWE-200", references=REF, evidence={**r.evidence(m.group(0))})
                return

    async def csrf(self, url, schema):
        has_mutation = bool(schema and (schema.get("mutationType") or {}).get("name")) if schema is not None else True
        probe = "mutation{__typename}" if has_mutation else "query{__typename}"
        hits = []
        r = await self.ctx.get(url + "?query=" + quote(probe), follow_redirects=False)
        d = _json(r) if r else None
        if isinstance(d, dict) and isinstance(d.get("data"), dict) and d["data"].get("__typename"):
            hits.append(("GET", r))
        r = await self.post(url, urlencode({"query": probe}), ctype="application/x-www-form-urlencoded")
        d = _json(r) if r else None
        if isinstance(d, dict) and isinstance(d.get("data"), dict) and d["data"].get("__typename"):
            hits.append(("form-encoded POST", r))
        if not hits:
            return
        what = "mutations" if probe.startswith("mutation") else "queries"
        self.ctx.add(check_id="A01-GQL-CSRF", owasp=self.ow, url=url, status=CONFIRMED if what == "mutations" else POTENTIAL,
                     confidence="certain" if what == "mutations" else "firm", vector=self.V["csrf"],
                     title=f"GraphQL {what} accepted via {' and '.join(h for h, _ in hits)} (CSRF)",
                     description=f"The endpoint executed `{probe}` sent as {' and as '.join(h for h, _ in hits)}. Browsers send these as "
                                 "'simple' cross-site requests with the victim's cookies and without a CORS preflight.",
                     impact="Any website a logged-in user visits can trigger GraphQL " + what + " on their behalf.",
                     remediation="Accept GraphQL only as POST with Content-Type: application/json, reject GET for mutations, and require a CSRF token or SameSite cookies.",
                     cwe="CWE-352", references=REF, evidence={**hits[0][1].evidence(), "payload": probe})

    async def batching(self, url):
        r = await self.post(url, [{"query": "query{__typename}"}] * 3)
        d = _json(r) if r else None
        if isinstance(d, list) and len(d) == 3 and all(isinstance(x, dict) and x.get("data") for x in d):
            self.ctx.add(check_id="A06-GQL-BATCHING", owasp="A06", url=url, status=POTENTIAL, confidence="firm",
                         vector=self.V["no_rate_limit"], title="GraphQL query batching enabled",
                         description="An array of 3 operations in one HTTP request returned 3 results. Per-request rate limits "
                                     "therefore do not limit the number of operations (e.g. login or OTP attempts).",
                         impact="Brute force of credentials or one-time codes in a single request; amplified resource consumption.",
                         remediation="Disable batching or cap operations per request, and rate-limit per operation, not per HTTP request.",
                         cwe="CWE-770", references=REF, evidence={**r.evidence(), "payload": json.dumps([{"query": "query{__typename}"}] * 3)})

    async def depth(self, url):
        q = "query{__schema{queryType{fields{type{ofType{ofType{ofType{ofType{ofType{ofType{ofType{name}}}}}}}}}}}}"
        r = await self.post(url, {"query": q})
        d = _json(r) if r else None
        if isinstance(d, dict) and d.get("data") and not d.get("errors"):
            self.ctx.add(check_id="A06-GQL-NO-DEPTH-LIMIT", owasp="A06", url=url, status=POTENTIAL, confidence="tentative",
                         vector=self.V["availability_low"], title="GraphQL query depth not limited",
                         description="A 12-level nested query was executed without a depth or complexity error (tested on introspection "
                                     "types only, which costs the server nothing).",
                         impact="Deeply nested queries over cyclic relations (user → friends → user …) can exhaust server resources.",
                         remediation="Enforce maximum query depth and cost/complexity limits, and paginate list fields.",
                         cwe="CWE-770", references=REF, evidence={**r.evidence(), "payload": q})

    async def unauth_data(self, url, schema):
        if getattr(self.ctx.cfg, "custom_headers", None) or getattr(self.ctx.cfg, "login", None):
            return  # authenticated scan: returned data would not prove anonymous access
        types = {t["name"]: t for t in schema["types"]}
        root = types.get((schema.get("queryType") or {}).get("name") or "Query") or {}
        tested = 0
        for fld in root.get("fields") or []:
            if tested >= 5:
                break
            if any(a["type"].get("kind") == "NON_NULL" for a in fld.get("args") or []):
                continue
            t = _unwrap(fld["type"])
            if t.get("kind") != "OBJECT" or not SENSITIVE_TYPE.search(t.get("name", "")):
                continue
            scal = [f["name"] for f in types.get(t["name"], {}).get("fields") or [] if _unwrap(f["type"]).get("kind") in ("SCALAR", "ENUM")
                    and not any(a["type"].get("kind") == "NON_NULL" for a in f.get("args") or [])]
            pick = ([f for f in scal if SECRET_FIELD.search(f)] + [f for f in scal if PREFERRED.match(f)])[:6] or scal[:3]
            if not pick:
                continue
            tested += 1
            q = "query{" + fld["name"] + "{" + " ".join(dict.fromkeys(pick)) + "}}"
            r = await self.post(url, {"query": q}, send_cookies=False)
            d = _json(r) if r else None
            data = (d or {}).get("data", {}).get(fld["name"]) if isinstance(d, dict) and isinstance(d.get("data"), dict) else None
            items = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
            items = [i for i in items if isinstance(i, dict) and any(v not in (None, "") for v in i.values())]
            if not items:
                continue
            secrets = sorted({k for i in items for k, v in i.items() if SECRET_FIELD.search(k) and v not in (None, "")})
            sample = {k: (mask(str(v)) if SECRET_FIELD.search(k) or "@" in str(v) else str(v)[:40]) for k, v in items[0].items()}
            self.ctx.add(check_id="A01-GQL-UNAUTH-DATA", owasp=self.ow, url=url, parameter=fld["name"], status=CONFIRMED, confidence="certain",
                         vector=self.V["secret_critical"] if secrets else self.V["secret_exposure"], severity="critical" if secrets else "high",
                         title=f"Unauthenticated GraphQL access to {t['name']} data via '{fld['name']}'" + (f" including {', '.join(secrets)}" if secrets else ""),
                         description=f"Without any credentials, `{q}` returned {len(items)} {t['name']} record(s) with fields "
                                     f"{', '.join(items[0].keys())}." + (f" Secret-bearing fields ({', '.join(secrets)}) contain values." if secrets else ""),
                         impact="Anyone can read user or business records through the API" + ("; leaked hashes or tokens enable account takeover." if secrets else "."),
                         remediation="Require authentication on the resolver, enforce object- and field-level authorization, and never expose secret fields in the schema.",
                         cwe="CWE-862", references=REF, evidence={**r.evidence(), "snippet": json.dumps(sample), "payload": q, "records": len(items)})
