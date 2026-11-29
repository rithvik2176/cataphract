"""LOCAL GraphQL lab (port 8090, 127.0.0.1 only) built on graphql-core.

/graphql      vulnerable: introspection on, batching, GET and form-encoded operations (CSRF),
              no depth limit, anonymous access to users including password hashes and API tokens.
/api/graphql  hardened control: introspection off, JSON POST only, no batching, depth limit 5,
              users require a bearer token. Field suggestions stay on (graphql-core's default),
              so Cataphract should report only that.
"""
from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from graphql import build_schema, graphql_sync, parse, validate
from graphql.language import FieldNode, OperationDefinitionNode
from graphql.validation import NoSchemaIntrospectionCustomRule, specified_rules

SDL = """
type User { id: ID!, email: String, role: String, passwordHash: String, apiToken: String, friends: [User] }
type Product { id: ID!, name: String, owner: User }
type Query { users: [User], products: [Product], me: User, user(id: ID!): User }
type Mutation { addReview(text: String): Boolean }
"""
schema = build_schema(SDL)
USERS = [{"id": "1", "email": "alice@lab.test", "role": "user", "passwordHash": "$2b$12$labhashaaaaaaaaaaaaaaa", "apiToken": "tok_lab_alice_000001"},
         {"id": "2", "email": "admin@lab.test", "role": "admin", "passwordHash": "$2b$12$labhashbbbbbbbbbbbbbbb", "apiToken": "tok_lab_admin_000002"}]
REVIEWS: list = []


class Root:
    def __init__(self, authed: bool):
        self.authed = authed

    def users(self, info):
        if not self.authed:
            raise PermissionError("authentication required")
        return [dict(u, friends=USERS) for u in USERS]

    def products(self, info):
        return [{"id": "1", "name": "Lamp", "owner": USERS[0]}]

    def me(self, info):
        return USERS[0] if self.authed else None

    def user(self, info, id):
        return next((u for u in USERS if u["id"] == id), None)

    def addReview(self, info, text=None):
        REVIEWS.append(text)
        return True


def depth(node, d=0) -> int:
    sel = getattr(node, "selection_set", None)
    if not sel:
        return d
    return max(depth(s, d + 1) for s in sel.selections if isinstance(s, FieldNode)) if sel.selections else d


def execute(query: str, variables=None, authed=True, hardened=False):
    if hardened:
        try:
            doc = parse(query)
        except Exception as e:
            return {"errors": [{"message": str(e)}]}
        errs = validate(schema, doc, list(specified_rules) + [NoSchemaIntrospectionCustomRule])
        if errs:
            return {"errors": [{"message": e.message} for e in errs]}
        if any(isinstance(op, OperationDefinitionNode) and depth(op) > 5 for op in doc.definitions):
            return {"errors": [{"message": "Query depth limit of 5 exceeded"}]}
    r = graphql_sync(schema, query, root_value=Root(authed), variable_values=variables)
    out = {"data": r.data}
    if r.errors:
        out["errors"] = [{"message": e.message} for e in r.errors]
    return out


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.api_route("/graphql", methods=["GET", "POST"])
async def vulnerable(request: Request):
    if request.method == "GET":
        return execute(request.query_params.get("query", ""))
    ctype = request.headers.get("content-type", "")
    if "x-www-form-urlencoded" in ctype:
        form = await request.form()
        return execute(form.get("query", ""))
    body = json.loads(await request.body() or b"{}")
    if isinstance(body, list):
        return [execute(b.get("query", ""), b.get("variables")) for b in body]
    return execute(body.get("query", ""), body.get("variables"))


@app.post("/api/graphql")
async def hardened(request: Request):
    if "application/json" not in request.headers.get("content-type", ""):
        return JSONResponse({"errors": [{"message": "JSON only"}]}, 415)
    body = json.loads(await request.body() or b"{}")
    if not isinstance(body, dict):
        return JSONResponse({"errors": [{"message": "batching is disabled"}]}, 400)
    authed = request.headers.get("authorization", "") == "Bearer lab-token"
    return execute(body.get("query", ""), body.get("variables"), authed=authed, hardened=True)


@app.get("/")
def index():
    return JSONResponse({"service": "graphql lab", "endpoints": ["/graphql", "/api/graphql"]})
