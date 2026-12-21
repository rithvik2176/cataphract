"""OWASP API Security Top 10 (2023) testing engine.

Safety model
------------
* Only the user-supplied base URL is contacted (spec `servers` are never followed).
* By default only GET/HEAD requests are replayed. State-changing methods are exercised
  only when `allow_write_tests` is enabled, and never DELETE. How write authorization is
  tested without changing records: writes.py.
* Identity credentials are attached per request; the scanner's cookie jar is never shared
  between identities.
* Object ownership is *learned* from each identity's own responses, so authorization
  findings are evidence-based (identity B read an object identity A owns).
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlencode


from ..checks.base import CONFIRMED, INFORMATIONAL, NOT_ASSESSABLE, POTENTIAL, ScanContext, rand_token, similarity
from ..checks.signatures import SQL_ERRORS, mask
from ..net import Resp
from ..risk import V
from . import writes
from .spec import ApiSpec, Operation, example_for

REF = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/"
SENSITIVE_KEYS = re.compile(r"^(?:password|passwd|pwd|password_?hash|hashed_?password|pass_?hash|secret|client_?secret|api_?key|private_?key|"
                            r"ssn|social_?security(?:_number)?|credit_?card|card_?number|cc_?number|cvv|cvc|pin|iban|account_?number|"
                            r"otp|otp_?secret|mfa_?secret|totp_?secret|reset_?token|refresh_?token|session_?id|dob|date_?of_?birth|salary)$", re.I)
ADMIN_RX = re.compile(r"/(?:admin|administrator|internal|manage|management|staff|superuser|root|ops|backoffice|debug)(?:/|$)|/(?:roles|permissions)(?:/|$)", re.I)
URL_PARAM_RX = re.compile(r"^(?:url|uri|link|href|src|source|target|dest|destination|callback|callback_?url|webhook|webhook_?url|"
                          r"image_?url|avatar_?url|feed|fetch|proxy|redirect|next|domain|host|endpoint|path)$", re.I)
PAGE_PARAM_RX = re.compile(r"^(?:limit|size|page_?size|per_?page|count|max|max_?results|top|take|first|batch)$", re.I)
SSRF_SIGS = re.compile(r"Connection refused|ECONNREFUSED|Max retries exceeded|Failed to establish a new connection|urlopen error|"
                       r"No route to host|Name or service not known|getaddrinfo|connect ETIMEDOUT|cURL error|"
                       r"ami-id|instance-id|iam/security-credentials|computeMetadata", re.I)
MASS_ASSIGN = {"role": "admin", "is_admin": True, "isAdmin": True, "admin": True, "is_staff": True, "permissions": ["*"]}
SAFE_METHODS = {"get", "head"}


class Identity:
    def __init__(self, name: str, role: str, headers: Dict[str, str], live=None):
        self.name, self.role, self.headers, self.live = name, (role or "user").lower(), headers, live

    @property
    def is_admin(self) -> bool:
        return self.role in ("admin", "administrator", "superuser", "staff")

    def bearer(self) -> Optional[str]:
        auth = next((v for k, v in self.headers.items() if k.lower() == "authorization"), "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else None


class ApiTester:
    def __init__(self, ctx: ScanContext, spec: ApiSpec, base_url: str, identities: List[Identity], allow_writes: bool):
        self.ctx, self.spec, self.base, self.ids, self.writes = ctx, spec, base_url.rstrip("/"), identities, allow_writes
        self.owned: Dict[str, Dict[str, Set[str]]] = {i.name: {} for i in identities}
        self.ok_responses: Dict[Tuple[str, str], Resp] = {}  # (identity, op key) -> successful response
        self.json_seen: List[Tuple[Operation, str, Any, Resp]] = []
        self.soft404: Optional[Resp] = None

    # ---------------------------------------------------------------- request helpers
    def url_for(self, op: Operation, path_values: Optional[Dict[str, Any]] = None, query: Optional[Dict[str, Any]] = None,
                path_override: Optional[str] = None) -> str:
        path = path_override or op.path
        values = dict(path_values or {})
        for p in op.path_params:
            v = values.get(p.name, p.example if p.example not in (None, "") else 1)
            path = path.replace("{" + p.name + "}", quote(str(v), safe=""))
        q = {p.name: p.example for p in op.params if p.location == "query" and p.required}
        q.update(query or {})
        q = {k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in q.items() if v is not None}
        return self.base + self.spec.base_path + path + (("?" + urlencode(q, doseq=True)) if q else "")

    async def call(self, op: Operation, ident: Optional[Identity], *, method: Optional[str] = None, path_values=None, query=None,
                   body: Any = None, raw_body: Optional[str] = None, extra_headers=None, path_override=None) -> Optional[Resp]:
        m = (method or op.method).lower()
        if m == "delete" or (m not in SAFE_METHODS and not self.writes and raw_body is None):
            return None
        headers = {"Accept": "application/json"}
        if ident:
            headers.update(ident.headers)
        headers.update(extra_headers or {})
        for p in op.params:
            if p.location == "header" and p.required and p.name.lower() != "authorization":
                headers.setdefault(p.name, str(p.example))
        content = None
        if raw_body is not None:
            content = raw_body
            headers["Content-Type"] = "application/json"
        elif body is not None:
            content = json.dumps(body)
            headers["Content-Type"] = "application/json"
        live = ident.live if ident else None
        generation = live.generation if live else 0
        target = self.url_for(op, path_values, query, path_override)
        kw = dict(content=content, follow_redirects=False, send_cookies=False, max_body=1_000_000)
        r = await self.ctx.req(m.upper(), target, headers=headers, **kw)
        if live and await live.renewed(r, generation):
            r = await self.ctx.req(m.upper(), target, headers={**headers, **ident.headers}, **kw)
        if r is not None and r.status < 300 and "json" in r.content_type:
            try:
                data = json.loads(r.text)
                self.json_seen.append((op, ident.name if ident else "anonymous", data, r))
            except ValueError:
                pass
        return r

    @staticmethod
    def ok(r: Optional[Resp]) -> bool:
        return r is not None and 200 <= r.status < 300

    def soft404_like(self, r: Resp) -> bool:
        """True when a 2xx response looks like the API's catch-all page for unknown paths."""
        s = self.soft404
        return bool(s and s.status < 400 and similarity(s.text, r.text) >= 0.9)

    def j(self, r: Resp) -> Any:
        try:
            return json.loads(r.text)
        except ValueError:
            return None

    # ---------------------------------------------------------------- ownership learning
    async def learn(self):
        """Call every parameter-free GET as each identity and harvest the object IDs it owns."""
        self.soft404 = await self.ctx.get(f"{self.base}/cataphract-{rand_token(8)}-missing", send_cookies=False)
        simple = [o for o in self.spec.operations if o.method == "get" and not o.path_params]
        for op in simple:
            per: Dict[str, Dict[str, Set[str]]] = {}
            for ident in self.ids:
                r = await self.call(op, ident)
                if self.ok(r):
                    self.ok_responses[(ident.name, op.key())] = r
                    per[ident.name] = {}
                    self._harvest(per[ident.name], op, self.j(r))
            # IDs that every responding identity sees are shared/global data, not ownership
            # (e.g. an over-exposed admin listing) - exclude them.
            shared: Dict[str, Set[str]] = {}
            if len(per) >= 2:
                keys = set().union(*[set(v) for v in per.values()])
                shared = {k: set.intersection(*[v.get(k, set()) for v in per.values()]) for k in keys}
            for name, found in per.items():
                for k, ids in found.items():
                    own = ids - shared.get(k, set())
                    if own:
                        self.owned[name].setdefault(k, set()).update(own)
        for ident in self.ids:
            n = sum(len(v) for v in self.owned[ident.name].values())
            self.ctx.log(f"Identity '{ident.name}' ({ident.role}): learned {n} owned object identifier(s)")

    def _harvest(self, store: Dict[str, Set[str]], op: Operation, data: Any):
        seg = [s for s in op.path.split("/") if s and not s.startswith("{")]
        last = seg[-1].lower() if seg else ""
        singular = last[:-1] if last.endswith("s") else last
        items = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        if isinstance(data, dict):
            for v in data.values():
                if isinstance(v, list) and v and isinstance(v[0], dict):
                    items += v
        for it in items[:200]:
            if not isinstance(it, dict):
                continue
            for k, v in it.items():
                if not isinstance(v, (int, str)) or isinstance(v, bool) or str(v) == "":
                    continue
                kl = k.lower()
                if kl == "id":
                    store.setdefault(f"{singular}_id", set()).add(str(v))
                    store.setdefault(f"{singular}id", set()).add(str(v))
                    if last in ("me", "self", "profile", "account", "whoami", "user"):
                        for alias in ("user_id", "userid", "account_id", "profile_id"):
                            store.setdefault(alias, set()).add(str(v))
                elif kl.endswith("_id") or kl.endswith("id") and len(kl) > 2:
                    store.setdefault(kl, set()).add(str(v))

    def owned_ids(self, ident: Identity, op: Operation, param: str) -> Set[str]:
        store = self.owned[ident.name]
        p = param.lower()
        if p in store:
            return store[p]
        if p in ("id", "pk", "uuid"):
            seg = [s for s in op.path.split("/") if s and not s.startswith("{")]
            last = seg[-1].lower() if seg else ""
            return store.get(f"{last[:-1] if last.endswith('s') else last}_id", set())
        return set()

    # ---------------------------------------------------------------- API1 BOLA
    async def api1_bola(self):
        targets = [o for o in self.spec.operations if o.method == "get" and len(o.path_params) == 1]
        users = [i for i in self.ids if not i.is_admin] or self.ids
        for op in targets:
            param = op.path_params[0].name
            tested = False
            for a in users:
                ids_a = self.owned_ids(a, op, param)
                for b in users:
                    if a is b:
                        continue
                    foreign = sorted(ids_a - self.owned_ids(b, op, param))
                    if not foreign:
                        continue
                    oid = foreign[0]
                    ra = await self.call(op, a, path_values={param: oid})
                    if not self.ok(ra):
                        continue
                    tested = True
                    rb = await self.call(op, b, path_values={param: oid})
                    op.results.setdefault("authz", {})[f"{b.name}→{a.name}'s {oid}"] = rb.status if rb else None
                    if self.ok(rb) and similarity(ra.text, rb.text) > 0.9:
                        self.ctx.add(check_id="API1-BOLA", owasp="API1", url=self.url_for(op, {param: oid}).split("?")[0], parameter=param,
                                     status=CONFIRMED, confidence="certain", vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                                     title=f"Broken object level authorization: {op.key()}",
                                     description=f"Identity '{b.name}' retrieved object {param}={oid}, which belongs to identity '{a.name}' "
                                                 f"(learned from {a.name}'s own responses). The responses for both identities are identical "
                                                 f"(similarity {similarity(ra.text, rb.text):.2f}).",
                                     impact="Any authenticated user can read other users' objects by changing the identifier.",
                                     remediation="Enforce object-level authorization in the handler: load the object scoped to the caller "
                                                 "(e.g. WHERE id = ? AND owner_id = current_user.id) and return 404 otherwise.",
                                     cwe="CWE-639", references=[REF + "../0xa1-broken-object-level-authorization/"],
                                     evidence={**rb.evidence(), "notes": f"Owner request ({a.name}) HTTP {ra.status}; foreign request ({b.name}) HTTP {rb.status}"})
                        break
                if tested:
                    break
            if not tested and len(users) < 2:
                await self._bola_single(op, param)
        if self.writes:
            await writes.ownership(self)

    async def _bola_single(self, op: Operation, param: str):
        if not self.ids:
            return
        a = self.ids[0]
        own = sorted(self.owned_ids(a, op, param))
        if not own or not own[0].isdigit():
            return
        mine = int(own[0])
        ra = await self.call(op, a, path_values={param: mine})
        for other in (mine + 1, mine - 1):
            if other < 1 or str(other) in own:
                continue
            rb = await self.call(op, a, path_values={param: other})
            if self.ok(ra) and self.ok(rb) and 0.3 < similarity(ra.text, rb.text) < 0.995:
                self.ctx.add(check_id="API1-BOLA-ENUM", owasp="API1", url=self.url_for(op, {param: other}).split("?")[0], parameter=param,
                             status=POTENTIAL, confidence="tentative", severity="medium",
                             title=f"Possible BOLA: sequential identifiers readable ({op.key()})",
                             description=f"Identity '{a.name}' owns {param}={mine} but could also read {param}={other}. Supply a second identity to confirm.",
                             remediation="Enforce per-object ownership checks.", cwe="CWE-639", references=[REF], evidence=rb.evidence())
                return

    # ---------------------------------------------------------------- API2 broken authentication
    async def api2_auth(self):
        for op in self.spec.operations:
            if not op.requires_auth or op.method not in SAFE_METHODS:
                continue
            r = await self.call(op, None)
            op.results["unauthenticated"] = r.status if r else None
            if self.ok(r) and len(r.body) > 2:
                self.ctx.add(check_id="API2-NO-AUTH", owasp="API2", url=self.url_for(op).split("?")[0], status=CONFIRMED, confidence="certain",
                             vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                             title=f"Authentication not enforced: {op.key()}",
                             description=f"The specification declares this operation as requiring authentication ({', '.join(k for req in op.security for k in req)}), "
                                         f"but it returned HTTP {r.status} with data to a request without credentials.",
                             impact="Unauthenticated attackers can access data or functionality intended for logged-in users.",
                             remediation="Apply the authentication dependency/middleware to every protected route and fail closed (401) when it is missing.",
                             cwe="CWE-306", references=[REF + "../0xa2-broken-authentication/"], evidence=r.evidence())
        await self._jwt()

    async def _jwt(self):
        for ident in self.ids:
            tok = ident.bearer()
            if not tok or tok.count(".") != 2:
                continue
            probe = next((o for (n, k), r in self.ok_responses.items() if n == ident.name
                          for o in self.spec.operations if o.key() == k and o.requires_auth), None)
            if not probe:
                continue
            legit = self.ok_responses[(ident.name, probe.key())]
            h, p, s = tok.split(".")
            none_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            tampered_sig = (s[:-2] + ("AA" if not s.endswith("AA") else "BB")) if len(s) > 4 else "AAAA"
            for label, forged, vec in (("alg:none (unsigned) token", f"{none_hdr}.{p}.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                                       ("token with an invalid signature", f"{h}.{p}.{tampered_sig}", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")):
                r = await self.call(probe, None, extra_headers={"Authorization": f"Bearer {forged}"})
                if self.ok(r) and similarity(legit.text, r.text) > 0.9:
                    self.ctx.add(check_id="API2-JWT-FORGERY", owasp="API2", url=self.url_for(probe).split("?")[0], parameter="Authorization",
                                 status=CONFIRMED, confidence="certain", vector=vec, title=f"JWT signature not verified: server accepts {label}",
                                 description=f"A {label} derived from identity '{ident.name}' was accepted by {probe.key()} and returned the same data as the genuine token.",
                                 impact="Attackers can forge tokens for any user (change the 'sub'/role claims) and take over accounts.",
                                 remediation="Verify JWT signatures with a fixed allow-list of algorithms (never 'none'), and reject tokens failing verification.",
                                 cwe="CWE-347", references=[REF + "../0xa2-broken-authentication/"],
                                 evidence={**r.evidence(), "notes": f"Forged token: {mask(forged)}"})
                    break
            break  # one identity is enough

    # ---------------------------------------------------------------- API3 BOPLA
    async def api3_properties(self):
        reported: Set[str] = set()
        for op, who, data, r in list(self.json_seen):
            hits = self._sensitive(data)
            if not hits or op.key() in reported:
                continue
            reported.add(op.key())
            keys = sorted({k for k, _ in hits})
            sample = ", ".join(f"{k}={mask(str(v))}" for k, v in hits[:6])
            high = any(re.search(r"pass|secret|key|ssn|card|cvv|iban|account|otp|token", k, re.I) for k in keys)
            self.ctx.add(check_id="API3-EXCESSIVE-DATA", owasp="API3", url=r.url.split("?")[0], status=CONFIRMED, confidence="firm",
                         vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" if high else V["info_disclosure"],
                         title=f"Sensitive properties exposed by {op.key()}: {', '.join(keys[:5])}",
                         description=f"The response to {who} contains sensitive properties ({sample}). Clients should never receive these fields.",
                         impact="Sensitive personal or security data is disclosed to API consumers and anyone who can call the endpoint.",
                         remediation="Return explicit response models (allow-list serialisation) instead of raw database objects.",
                         cwe="CWE-213", references=[REF + "../0xa3-broken-object-property-level-authorization/"],
                         evidence={**r.evidence(), "snippet": sample})
        if self.writes:
            await self._mass_assignment()

    def _sensitive(self, data: Any, depth: int = 0) -> List[Tuple[str, Any]]:
        out = []
        if depth > 4:
            return out
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(k, str) and SENSITIVE_KEYS.match(k) and v not in (None, "", [], {}):
                    out.append((k, v))
                elif isinstance(v, (dict, list)):
                    out += self._sensitive(v, depth + 1)
        elif isinstance(data, list):
            for v in data[:20]:
                out += self._sensitive(v, depth + 1)
        return out

    async def _mass_assignment(self):
        users = [i for i in self.ids if not i.is_admin]
        if not users:
            return
        a = users[0]
        for op in self.spec.operations:
            if op.method not in ("patch", "put") or op.path_params or not op.body_schema:
                continue
            reader = next((o for o in self.spec.operations if o.method == "get" and o.path == op.path), None)
            if not reader:
                continue
            before = await self.call(reader, a)
            if not self.ok(before) or not isinstance(self.j(before), dict):
                continue
            orig = self.j(before)
            body = example_for(op.body_schema) if op.method == "put" else {}
            body = body if isinstance(body, dict) else {}
            if op.method == "put":
                body.update({k: orig[k] for k in body if k in orig})
            body.update(MASS_ASSIGN)
            w = await self.call(op, a, body=body)
            after = await self.call(reader, a)
            changed = {k: self.j(after).get(k) for k in MASS_ASSIGN if self.ok(after) and isinstance(self.j(after), dict)
                       and k in self.j(after) and self.j(after).get(k) != orig.get(k)}
            if changed:
                revert = {k: orig.get(k) for k in changed if k in orig}
                rv = await self.call(op, a, body=revert) if revert else None
                self.ctx.add(check_id="API3-MASS-ASSIGNMENT", owasp="API3", url=self.url_for(op).split("?")[0], parameter=", ".join(changed),
                             status=CONFIRMED, confidence="certain", vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                             title=f"Mass assignment: {op.key()} accepts privileged properties ({', '.join(changed)})",
                             description=f"Identity '{a.name}' sent {json.dumps(MASS_ASSIGN)} and the server persisted: {json.dumps(changed)}. "
                                         + (f"Cataphract attempted to restore the original values (HTTP {rv.status})." if rv else "Original values could not be restored automatically - review this account.")
                                         + f" Injected properties that the API does not return ({', '.join(k for k in MASS_ASSIGN if k not in changed)}) could not be verified or reverted; check account '{a.name}' manually.",
                             impact="Users can escalate privileges or modify protected fields by adding properties to requests.",
                             remediation="Bind request bodies to explicit input models with only client-writable fields; ignore or reject unknown properties.",
                             cwe="CWE-915", references=[REF + "../0xa3-broken-object-property-level-authorization/"],
                             evidence={**(w.evidence() if w else {}), "payload": json.dumps(body)[:500]})

    # ---------------------------------------------------------------- API4 resource consumption
    async def api4_resources(self):
        target = next((o for o in self.spec.operations if o.method == "get" and not o.path_params), None)
        if target:
            ident = self.ids[0] if (self.ids and target.requires_auth) else None
            limited = False
            last = None
            for _ in range(20):
                last = await self.call(target, ident)
                if last is not None and (last.status == 429 or any(last.h(h) for h in ("ratelimit-limit", "x-ratelimit-limit", "retry-after", "ratelimit-policy"))):
                    limited = True
                    break
            if not limited and last is not None:
                self.ctx.add(check_id="API4-NO-RATE-LIMIT", owasp="API4", url=self.url_for(target).split("?")[0], status=POTENTIAL, confidence="tentative",
                             vector=V["no_rate_limit"], title="No observable API rate limiting",
                             description=f"20 rapid requests to {target.key()} succeeded without HTTP 429 or rate-limit headers.",
                             impact="Clients can exhaust resources, scrape data or brute-force identifiers.",
                             remediation="Apply per-client quotas and rate limits at the gateway; return 429 with Retry-After.",
                             cwe="CWE-770", references=[REF + "../0xa4-unrestricted-resource-consumption/"], evidence=last.evidence())
        for op in self.spec.operations:
            if op.method != "get":
                continue
            for p in op.params:
                if p.location != "query" or not PAGE_PARAM_RX.match(p.name):
                    continue
                if isinstance(p.schema, dict) and p.schema.get("maximum"):
                    continue
                ident = self.ids[0] if (self.ids and op.requires_auth) else None
                base = await self.call(op, ident)
                big = await self.call(op, ident, query={p.name: 100000})
                if self.ok(base) and self.ok(big) and len(big.body) > max(2 * len(base.body), 2000):
                    self.ctx.add(check_id="API4-UNBOUNDED-PAGE", owasp="API4", url=self.url_for(op).split("?")[0], parameter=p.name,
                                 status=CONFIRMED, confidence="firm", severity="medium", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                                 title=f"Unbounded page size accepted: {op.key()} ?{p.name}=100000",
                                 description=f"Requesting {p.name}=100000 returned {len(big.body)} bytes versus {len(base.body)} by default; no maximum is enforced.",
                                 impact="A single request can force the server to load and serialise very large result sets.",
                                 remediation=f"Validate '{p.name}' against a maximum and document it in the schema (maximum).",
                                 cwe="CWE-770", references=[REF + "../0xa4-unrestricted-resource-consumption/"], evidence=big.evidence())

    # ---------------------------------------------------------------- API5 BFLA
    async def api5_functions(self):
        users = [i for i in self.ids if not i.is_admin]
        admins = [i for i in self.ids if i.is_admin]
        if not users:
            return
        for op in self.spec.operations:
            if op.method not in SAFE_METHODS or not (ADMIN_RX.search(op.path) or any(t.lower() in ("admin", "internal") for t in op.tags)):
                continue
            pv = {p.name: next(iter(self.owned_ids(users[0], op, p.name)), p.example) for p in op.path_params}
            ru = await self.call(op, users[0], path_values=pv)
            op.results.setdefault("authz", {})[f"{users[0].name} (non-admin)"] = ru.status if ru else None
            if not self.ok(ru):
                continue
            ra = await self.call(op, admins[0], path_values=pv) if admins else None
            confirmed = bool(ra is not None and self.ok(ra) and similarity(ra.text, ru.text) > 0.9)
            self.ctx.add(check_id="API5-BFLA", owasp="API5", url=self.url_for(op, pv).split("?")[0],
                         status=CONFIRMED if confirmed else POTENTIAL, confidence="certain" if confirmed else "tentative",
                         vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                         title=f"Broken function level authorization: {op.key()} reachable by non-admin",
                         description=f"Identity '{users[0].name}' (role {users[0].role}) received HTTP {ru.status} from an administrative operation"
                                     + (f"; the response matches what admin identity '{admins[0].name}' receives." if confirmed else
                                        ". Provide an admin identity to confirm the data is privileged."),
                         impact="Regular users can invoke administrative functions or read privileged data.",
                         remediation="Enforce role checks on every administrative route (deny by default) rather than relying on obscure paths.",
                         cwe="CWE-285", references=[REF + "../0xa5-broken-function-level-authorization/"], evidence=ru.evidence())
        if self.writes:
            await writes.functions(self, ADMIN_RX)

    # ---------------------------------------------------------------- API7 SSRF
    async def api7_ssrf(self):
        for op in self.spec.operations:
            if op.method not in SAFE_METHODS:
                continue
            for p in op.params:
                if p.location != "query" or not URL_PARAM_RX.match(p.name):
                    continue
                ident = self.ids[0] if (self.ids and op.requires_auth) else None
                base = await self.call(op, ident, query={p.name: "https://example.com/"})
                for probe in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:1/"):  # strongest evidence first
                    r = await self.call(op, ident, query={p.name: probe})
                    if r is None:
                        continue
                    m = SSRF_SIGS.search(r.text)
                    if m and not (base and SSRF_SIGS.search(base.text)):
                        meta = bool(re.search(r"ami-id|instance-id|iam/security-credentials|computeMetadata", r.text))
                        self.ctx.add(check_id="API7-SSRF", owasp="API7", url=self.url_for(op).split("?")[0], parameter=p.name,
                                     status=CONFIRMED if meta else POTENTIAL, confidence="certain" if meta else "firm",
                                     vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N" if meta else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
                                     title=f"Server-side request forgery via '{p.name}' ({op.key()})" + (" - cloud metadata reachable" if meta else ""),
                                     description=f"Supplying {probe} made the server attempt a server-side request: the response contains '{m.group(0)}'.",
                                     impact="Attackers can make the server reach internal services or cloud metadata endpoints (credential theft).",
                                     remediation="Fetch only allow-listed hosts, resolve and block private/link-local addresses, disable redirects, and use an egress proxy.",
                                     cwe="CWE-918", references=[REF + "../0xa7-server-side-request-forgery/"],
                                     evidence={**r.evidence(m.group(0)), "payload": probe})
                        break

    # ---------------------------------------------------------------- API8 misconfiguration + injection
    async def api8_misconfig(self):
        for op in self.spec.operations:
            if op.method not in SAFE_METHODS:
                continue
            ident = self.ids[0] if (self.ids and op.requires_auth) else None
            for p in op.params:
                if p.location not in ("query", "path"):
                    continue
                pv = {pp.name: next(iter(self.owned_ids(ident, op, pp.name)), pp.example) for pp in op.path_params} if ident else {}
                base_val = pv.get(p.name, p.example) if p.location == "path" else (p.example if p.example not in (None, "") else "1")
                base = await self.call(op, ident, path_values=pv, query={p.name: base_val} if p.location == "query" else None)
                inj = f"{base_val}'"
                r = await (self.call(op, ident, path_values={**pv, p.name: inj}) if p.location == "path"
                           else self.call(op, ident, path_values=pv, query={p.name: inj}))
                if r is None:
                    continue
                for db, rx in SQL_ERRORS.items():
                    m = rx.search(r.text)
                    if m and not (base and rx.search(base.text)):
                        self.ctx.add(check_id="API-SQLI-ERROR", owasp="API8", url=self.url_for(op, pv).split("?")[0], parameter=p.name,
                                     status=CONFIRMED, confidence="firm", vector=V["sqli"], title=f"SQL injection in API parameter '{p.name}' ({db})",
                                     description=f"Appending a quote to {p.location} parameter '{p.name}' of {op.key()} produced a {db} error absent from the baseline.",
                                     impact="Attackers can read or modify the database through the API.",
                                     remediation="Use parameterised queries and validate parameter types against the schema.",
                                     cwe="CWE-89", references=[REF, "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
                                     evidence={**r.evidence(m.group(0)), "payload": inj})
                        break
        # CORS on API endpoints
        probe = next((o for o in self.spec.operations if o.method == "get" and not o.path_params), None)
        if probe:
            evil = f"https://cataphract-{rand_token()}.example"
            ident = self.ids[0] if (self.ids and probe.requires_auth) else None
            r = await self.call(probe, ident, extra_headers={"Origin": evil})
            if r and r.h("access-control-allow-origin") in (evil, "null"):
                creds = r.h("access-control-allow-credentials").lower() == "true"
                self.ctx.add(check_id="API8-CORS", owasp="API8", url=self.url_for(probe).split("?")[0], status=CONFIRMED, confidence="certain",
                             vector=V["cors_creds"] if creds else V["info_disclosure"],
                             title="API reflects arbitrary Origin in CORS" + (" with credentials" if creds else ""),
                             description=f"Access-Control-Allow-Origin echoed '{evil}'" + (" with Access-Control-Allow-Credentials: true." if creds else "."),
                             remediation="Use an explicit origin allow-list for browser clients.", cwe="CWE-942", references=[REF], evidence=r.evidence())
        # malformed bodies -> verbose errors are captured by the passive analyser (A10/A09 signatures)
        for op in self.spec.operations:
            if op.method in ("post", "put", "patch") and op.body_type == "application/json":
                ident = self.ids[0] if (self.ids and op.requires_auth) else None
                await self.call(op, ident, raw_body='{"cataphract": [1, 2,')
        if self.base.startswith("http://"):
            self.ctx.add(check_id="API8-CLEARTEXT", owasp="API8", url=self.base, status=CONFIRMED, confidence="certain", vector=V["cleartext_creds"],
                         dedupe="site", title="API served over cleartext HTTP",
                         description="Credentials (bearer tokens / API keys) are transmitted without TLS.",
                         remediation="Serve the API only over HTTPS with HSTS.", cwe="CWE-319", references=[REF])
        for (kind, label), hit in self.ctx.passive_hits.items():
            if kind == "stack":
                self.ctx.add(check_id="API8-VERBOSE-ERROR", owasp="API8", url=hit["url"].split("?")[0], parameter=label, status=CONFIRMED,
                             confidence="certain", vector=V["stack_trace"], title=f"API leaks stack traces ({label})",
                             description=f"An API error response contained a {label}. Triggered by: {hit['trigger']}.",
                             remediation="Return generic error bodies; log details server-side.", cwe="CWE-209", references=[REF], evidence=hit["evidence"])

    # ---------------------------------------------------------------- API9 inventory
    async def api9_inventory(self):
        from urllib.parse import urlsplit
        host = (urlsplit(self.base).hostname or "").lower()
        nonprod = [s for s in self.spec.servers if s.startswith("http") and (urlsplit(s).hostname or "").lower() != host
                   and re.search(r"dev|stag|test|qa|uat|internal|local|sandbox|preprod|beta", s, re.I)]
        if nonprod:
            self.ctx.add(check_id="API9-NONPROD-SERVERS", owasp="API9", url=self.base, status=CONFIRMED, confidence="certain", severity="low",
                         vector=V["version_disclosure"], dedupe="site", title="API specification discloses non-production hosts",
                         description="The spec lists: " + ", ".join(nonprod) + ". These were NOT contacted (out of scope) but should be inventoried and protected.",
                         impact="Non-production environments are often less protected and contain real data.",
                         remediation="Remove internal hosts from public specs; ensure non-production APIs are not internet-reachable.",
                         cwe="CWE-1059", references=[REF + "../0xa9-improper-inventory-management/"])
        if self.spec.source.startswith("discovered"):
            self.ctx.add(check_id="API9-SPEC-PUBLIC", owasp="API9", url=self.spec.source.split(" ", 1)[-1], status=INFORMATIONAL, severity="info",
                         confidence="certain", dedupe="site", title="API specification is publicly accessible",
                         description="The OpenAPI document is served without authentication. Fine for public APIs; for internal APIs it maps the attack surface.",
                         remediation="Restrict documentation endpoints for non-public APIs.", cwe="CWE-200", references=[REF])
        tried: Set[str] = set()
        for op in self.spec.operations:
            m = re.search(r"/v(\d+)/", op.path)
            if op.method != "get" or not m or int(m.group(1)) < 1:
                continue
            documented = {o.path for o in self.spec.operations}
            for old in range(int(m.group(1)) - 1, -1, -1):
                old_path = op.path.replace(m.group(0), f"/v{old}/", 1)
                if old_path in documented or old_path in tried:
                    continue
                tried.add(old_path)
                ident_cur = self.ids[0] if self.ids else None
                pv = {p.name: next(iter(self.owned_ids(ident_cur, op, p.name)), p.example) for p in op.path_params} if ident_cur else {}
                r = await self.call(op, None, path_values=pv, path_override=old_path)
                if self.ok(r) and len(r.body) > 2 and (not self.soft404 or self.soft404.status >= 400 or similarity(self.soft404.text, r.text) < 0.9):
                    unauth = op.requires_auth
                    self.ctx.add(check_id="API9-OLD-VERSION", owasp="API9", url=r.url.split("?")[0], status=CONFIRMED, confidence="firm",
                                 vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if unauth else V["info_disclosure"],
                                 title=f"Undocumented older API version reachable: GET {old_path}" + (" (without authentication)" if unauth else ""),
                                 description=f"The documented operation is {op.key()}, but the previous version {old_path} still responds with data"
                                             + (" to an unauthenticated request, although the current version requires authentication." if unauth else "."),
                                 impact="Legacy versions usually lack newer security fixes and are invisible to monitoring.",
                                 remediation="Inventory all deployed API versions; retire old versions or apply the same controls to them.",
                                 cwe="CWE-1059", references=[REF + "../0xa9-improper-inventory-management/"], evidence=r.evidence())
        for op in self.spec.operations:
            if op.deprecated and op.method == "get":
                r = await self.call(op, self.ids[0] if (self.ids and op.requires_auth) else None)
                if self.ok(r):
                    self.ctx.add(check_id="API9-DEPRECATED-LIVE", owasp="API9", url=self.url_for(op).split("?")[0], status=CONFIRMED,
                                 confidence="certain", severity="low", vector=V["version_disclosure"], title=f"Deprecated operation still live: {op.key()}",
                                 description="The spec marks this operation deprecated, yet it still serves requests.",
                                 remediation="Set a sunset date and remove deprecated operations.", cwe="CWE-1059", references=[REF])

    def not_assessable(self):
        self.ctx.add(check_id="API6-FLOWS", owasp="API6", title="Sensitive business flows require manual abuse-case testing", status=NOT_ASSESSABLE,
                     severity="info", confidence="certain", dedupe="site",
                     description="Automating purchases, sign-ups, reservations or referrals at scale can harm the business without any technical vulnerability. "
                                 "This depends on business context and was not exercised.",
                     remediation="Identify sensitive flows and add device fingerprinting, rate limits per account/IP and bot detection.", references=[REF])
        self.ctx.add(check_id="API10-UNSAFE-CONSUMPTION", owasp="API10", title="Consumption of third-party APIs not externally assessable",
                     status=NOT_ASSESSABLE, severity="info", confidence="certain", dedupe="site",
                     description="How the API validates data received from upstream/third-party APIs cannot be observed from outside.",
                     remediation="Validate and sanitise upstream data, enforce TLS and timeouts on outbound calls, and limit redirects.", references=[REF])
        if len(self.ids) < 2:
            self.ctx.add(check_id="API1-NEEDS-IDENTITIES", owasp="API1", title="Object-level authorization needs two identities", status=NOT_ASSESSABLE,
                         severity="info", confidence="certain", dedupe="site",
                         description="Provide at least two user identities so Cataphract can prove whether one user can read another's objects.",
                         references=[REF])
