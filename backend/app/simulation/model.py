"""The application model the simulation reasons over.

Built *passively* from the crawl summary, the scan's findings, the control assessment and the
configured identities. Building it sends no new requests, so it is the always-available
`web.attack_surface_map` capability. The active probes (probes.py) consume this model.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from urllib.parse import urlsplit

# A path segment that looks like an object identifier: numeric, a uuid, or a long hex/slug id.
_ID_SEG = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", re.I)
_ID_PARAM = re.compile(r"(^|_)(id|uid|uuid|user|account|order|invoice|doc|file|object|record|customer|pid|key|ref)s?($|_)", re.I)
# Only unambiguous administrative path names. Words such as dashboard, console, manage or internal are just as
# often ordinary signed-in pages (a user's own dashboard), so they never make a route "administrative".
_ADMIN_RX = re.compile(r"/(admin|administrator|administration|backoffice|back-office|superuser|sysadmin|staff)(/|$)", re.I)
# Identity roles treated as administrative: never used as the "attacker" in object-level tests, and the
# baseline that vertical-escalation probes compare against.
ADMIN_ROLES = {"admin", "administrator", "superuser", "root", "staff", "owner"}


def template_of(path: str) -> str:
    """Collapse a concrete path to a route template: /orders/1024 -> /orders/{id}."""
    out = []
    for seg in path.split("/"):
        out.append("{id}" if _ID_SEG.match(seg) else seg)
    return "/".join(out) or "/"


@dataclass
class Route:
    template: str
    methods: Set[str] = field(default_factory=set)
    params: Set[str] = field(default_factory=set)
    sample_urls: List[str] = field(default_factory=list)   # concrete observed URLs
    is_admin: bool = False
    is_api: bool = False
    state_changing: bool = False          # a POST/PUT/PATCH/DELETE form or method was seen
    id_params: Set[str] = field(default_factory=set)        # params that look like object ids
    has_path_id: bool = False             # the path itself carries an {id} segment

    def to_dict(self) -> Dict:
        return {"template": self.template, "methods": sorted(self.methods), "params": sorted(self.params),
                "is_admin": self.is_admin, "is_api": self.is_api, "state_changing": self.state_changing,
                "id_params": sorted(self.id_params), "has_path_id": self.has_path_id,
                "samples": self.sample_urls[:3]}


@dataclass
class Boundary:
    name: str                             # e.g. "anonymous->authenticated"
    kind: str                             # auth | privilege | origin | internal
    detail: str

    def to_dict(self) -> Dict:
        return {"name": self.name, "kind": self.kind, "detail": self.detail}


@dataclass
class Identity:
    name: str
    role: str
    headers: Dict[str, str] = field(default_factory=dict)   # kept in memory only; never serialised
    live: object = None                                     # identity_login.LiveIdentity when it signs in by itself

    @property
    def is_anonymous(self) -> bool:
        return not self.headers


@dataclass
class Access:
    """What the per-identity crawl saw on one route (recon.py). Names of identities, never their headers."""
    shown: Set[str] = field(default_factory=set)            # was given a link to it
    opened: Set[str] = field(default_factory=set)           # received the page itself
    refused: Dict[str, int] = field(default_factory=dict)   # identity -> 401 or 403
    answered: Set[str] = field(default_factory=set)         # got any answer other than an error
    url: str = ""                                           # a URL someone opened


@dataclass
class ApplicationModel:
    origin: str
    routes: Dict[str, Route] = field(default_factory=dict)
    identities: List[Identity] = field(default_factory=list)
    roles: Set[str] = field(default_factory=set)
    auth_mechanisms: Set[str] = field(default_factory=set)  # cookie | bearer | jwt | form-login
    boundaries: List[Boundary] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)      # route templates that expose object ids
    # Object URLs each identity was shown (links on pages fetched as that identity) and, derived from it, the
    # ones only that identity was shown: evidence of ownership for object-level authorization tests.
    seen_objects: Dict[str, Set[str]] = field(default_factory=dict)
    owned_objects: Dict[str, Set[str]] = field(default_factory=dict)
    access: Dict[str, Access] = field(default_factory=dict)  # route template -> what each identity saw there

    # ---- queries the planner/probes use -----------------------------------
    def admin_routes(self) -> List[Route]:
        return [r for r in self.routes.values() if r.is_admin]

    def object_routes(self) -> List[Route]:
        """Routes whose path or params carry an object identifier (IDOR candidates)."""
        return [r for r in self.routes.values() if r.has_path_id or r.id_params]

    def non_anon_identities(self) -> List[Identity]:
        return [i for i in self.identities if not i.is_anonymous]

    def admin_identities(self) -> List[Identity]:
        return [i for i in self.non_anon_identities() if i.role.lower() in ADMIN_ROLES]

    def user_identities(self) -> List[Identity]:
        """Authenticated, non-administrative identities: the ones whose access must be scoped."""
        return [i for i in self.non_anon_identities() if i.role.lower() not in ADMIN_ROLES]

    def uneven_access(self) -> Dict[str, Access]:
        """Routes the identities do not all see alike: linked for only some of them, or refused to some."""
        n = len(self.non_anon_identities())
        return {t: a for t, a in sorted(self.access.items())
                if a.opened and (a.refused or a.opened != a.answered or 0 < len(a.shown) < n)}

    def anon_identity(self) -> Identity:
        for i in self.identities:
            if i.is_anonymous:
                return i
        anon = Identity("anonymous", "anonymous", {})
        self.identities.append(anon)
        return anon

    def to_dict(self) -> Dict:
        """Serialisable summary for extra['simulation']['model']. No headers/secrets."""
        return {
            "origin": self.origin,
            "routes": [r.to_dict() for r in sorted(self.routes.values(), key=lambda r: r.template)],
            "identities": [{"name": i.name, "role": i.role, "anonymous": i.is_anonymous} for i in self.identities],
            "roles": sorted(self.roles),
            "auth_mechanisms": sorted(self.auth_mechanisms),
            "boundaries": [b.to_dict() for b in self.boundaries],
            "resources": self.resources,
            "counts": {"routes": len(self.routes), "admin_routes": len(self.admin_routes()),
                       "object_routes": len(self.object_routes()), "identities": len(self.identities),
                       "owned_objects": sum(len(v) for v in self.owned_objects.values())},
        }


def _route_for(model: ApplicationModel, url: str) -> Route:
    sp = urlsplit(url)
    tmpl = template_of(sp.path or "/")
    r = model.routes.get(tmpl)
    if r is None:
        r = Route(template=tmpl)
        r.is_admin = bool(_ADMIN_RX.search(sp.path or ""))
        r.is_api = bool(re.search(r"/(api|v\d+|rest|graphql)(/|$)", sp.path or "", re.I))
        r.has_path_id = "{id}" in tmpl
        model.routes[tmpl] = r
    if sp.path and url not in r.sample_urls and len(r.sample_urls) < 8:
        r.sample_urls.append(url)
    return r


def build_model(origin: str, site_summary: Optional[Dict], findings: List[Dict],
                identities: Optional[List] = None, shared: Optional[Dict] = None) -> ApplicationModel:
    """Build the model from already-collected scan data. Purely in-memory; sends nothing.

    identities: ApiIdentity-like objects (name, role, headers) configured for the scan.
    shared: ctx.shared (for auth mechanism / jwt hints).
    """
    model = ApplicationModel(origin=origin.rstrip("/"))
    site_summary = site_summary or {}
    shared = shared or {}

    # --- identities / roles ---
    model.identities.append(Identity("anonymous", "anonymous", {}))
    for ident in (identities or []):
        name = getattr(ident, "name", None) or (ident.get("name") if isinstance(ident, dict) else None) or "identity"
        role = getattr(ident, "role", None) or (ident.get("role") if isinstance(ident, dict) else None) or "user"
        headers = getattr(ident, "headers", None) or (ident.get("headers") if isinstance(ident, dict) else {}) or {}
        live = getattr(ident, "live", None)
        model.identities.append(Identity(str(name), str(role), headers if live else dict(headers), live))
        model.roles.add(str(role))
    model.roles.add("anonymous")

    # --- auth mechanisms ---
    for ident in model.non_anon_identities():
        for k in ident.headers:
            kl = k.lower()
            if kl == "authorization":
                model.auth_mechanisms.add("bearer")
            elif kl == "cookie":
                model.auth_mechanisms.add("cookie")
    if shared.get("jwt") is not None or "jwt" in (shared.get("controls") or {}):
        model.auth_mechanisms.add("jwt")

    # --- routes from crawl endpoints + pages ---
    for ep in site_summary.get("endpoints", []):
        r = _route_for(model, ep["url"])
        r.methods.add("GET")
        for p in ep.get("params", []):
            r.params.add(p)
            if _ID_PARAM.search(p):
                r.id_params.add(p)
    for pg in site_summary.get("pages", []):
        _route_for(model, pg["url"])
    for u in site_summary.get("js_endpoints", []):
        _route_for(model, u if "://" in u else model.origin + (u if u.startswith("/") else "/" + u))

    # --- forms: method + state-changing + form login ---
    for form in site_summary.get("forms", []):
        action = form.get("action") or form.get("page_url") or model.origin
        r = _route_for(model, action)
        m = (form.get("method") or "GET").upper()
        r.methods.add(m)
        if m in ("POST", "PUT", "PATCH", "DELETE"):
            r.state_changing = True
        if form.get("has_password"):
            model.auth_mechanisms.add("form-login")
        for inp in form.get("inputs", []):
            nm = inp.get("name")
            if nm:
                r.params.add(nm)
                if _ID_PARAM.search(nm):
                    r.id_params.add(nm)

    # --- enrich routes from access-control findings ---
    for f in findings:
        cid = f.get("check_id", "")
        if cid in ("A01-ADMIN-EXPOSED", "A01-API-UNAUTH", "A01-AUTHZ-BYPASS") and f.get("url"):
            r = _route_for(model, f["url"])
            if cid == "A01-ADMIN-EXPOSED":
                r.is_admin = True
        if cid == "A01-IDOR" and f.get("url"):
            r = _route_for(model, f["url"])
            if f.get("parameter"):
                r.id_params.add(f["parameter"])

    model.resources = [r.template for r in model.object_routes()]

    # --- trust boundaries ---
    model.boundaries.append(Boundary("anonymous->authenticated", "auth",
                                     "Unauthenticated internet users vs. holders of a valid session."))
    if any(r.role not in ("user", "anonymous") for r in model.identities) or model.admin_routes():
        model.boundaries.append(Boundary("user->admin", "privilege",
                                         "Regular authenticated users vs. administrative/privileged functions."))
    model.boundaries.append(Boundary("origin->third-party", "origin",
                                     "The scanned origin vs. external hosts (CORS, redirects, embedded scripts)."))
    if any(r.is_api for r in model.routes.values()):
        model.boundaries.append(Boundary("client->internal-api", "internal",
                                         "Public client vs. internal API surface reachable from it."))
    return model
