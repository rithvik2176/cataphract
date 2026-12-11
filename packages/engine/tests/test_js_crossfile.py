"""Cross-file JavaScript/TypeScript data flow: relative requires and imports, CommonJS and ES exports, imported route
handlers, re-exports, and the bounds (package imports, cycles, call depth)."""
import pytest

from cataphract_engine import jsindex
from cataphract_engine.assessment import assess_findings
from cataphract_engine.code_findings import from_taint, merge

pytestmark = pytest.mark.skipif(not jsindex.available(), reason="tree-sitter is optional")

APP = '''const express = require("express");
const users = require("./controllers/users");
const { requireAuth } = require("./auth");
const router = express.Router();
router.get("/users", users.list);
router.get("/users/:id", requireAuth, users.show);
module.exports = router;
'''
CONTROLLER = '''const { findUser, listUsers } = require("../services/users");

async function show(req, res) {
  const user = await findUser(req.params.id);
  res.json(user);
}

exports.list = async (req, res) => res.json(await listUsers(req.query.sort));
module.exports.show = show;
'''
SERVICE = '''import db from "../db";

export async function findUser(id) {
  return db.query("SELECT * FROM users WHERE id = '" + id + "'");
}

export const listUsers = (sort) => db.query("SELECT * FROM users ORDER BY name", [sort]);
'''
TREE = {"app.js": APP, "controllers/users.js": CONTROLLER, "services/users.js": SERVICE,
        "auth.js": "exports.requireAuth = (req, res, next) => next();\n"}


def test_a_flow_through_three_files_is_found_with_every_step():
    hs = jsindex.trace_all(TREE)
    assert [(h.file, h.vclass) for h in hs] == [("services/users.js", "sqli")]
    h = hs[0]
    files = [s["file"] for s in h.steps]
    assert files[0] == "app.js" and "controllers/users.js" in files and files[-1] == "services/users.js"
    assert any("passed to findUser(id)" in s["note"] for s in h.steps)
    assert h.route["path"] == "/users/:id" and h.route["entry"]["access"] == "authenticated"


def test_parameterised_service_is_not_a_finding():
    fixed = dict(TREE, **{"services/users.js": SERVICE.replace('"SELECT * FROM users WHERE id = \'" + id + "\'"',
                                                                 '"SELECT * FROM users WHERE id = $1", [id]')})
    assert jsindex.trace_all(fixed) == []


def test_imported_handlers_are_routes_with_their_middleware():
    rs = {r["path"]: r for r in jsindex.routes(TREE)}
    assert set(rs) == {"/users", "/users/:id"}
    assert rs["/users"]["entry"]["access"] == "public" and rs["/users"]["file"] == "app.js"
    assert rs["/users/:id"]["entry"]["access"] == "authenticated" and rs["/users/:id"]["handler"] == "users.show"


def test_typescript_js_suffix_imports_reexports_and_default_exports():
    tree = {
        "src/routes.ts": '''import { Router } from "express";
import * as handlers from "./handlers/index.js";
import run from "./run";
export const r = Router();
r.post("/exec", handlers.execute);
r.get("/run", (req, res) => run(req.query.cmd as string));
''',
        "src/handlers/index.ts": 'export { execute } from "./exec";\nexport * from "./other";\n',
        "src/handlers/exec.ts": '''import { exec } from "child_process";
export function execute(req, res) { exec("ls " + req.body.dir); }
''',
        "src/handlers/other.ts": "export const other = 1;\n",
        "src/run.ts": 'import { execSync } from "child_process";\nexport default function run(c: string) { execSync(c); }\n',
    }
    hs = {(h.file, h.vclass) for h in jsindex.trace_all(tree)}
    assert hs == {("src/handlers/exec.ts", "cmdi"), ("src/run.ts", "cmdi")}


def test_package_imports_cycles_and_depth_are_bounded():
    pkg = {"app.js": 'const q = require("pg-helper");\nconst app = require("express")();\n'
                     'app.get("/a", (req, res) => q.lookup("x" + req.query.a));\n'}
    assert jsindex.trace_all(pkg) == []                       # a package is never read
    cyc = {"a.js": 'const { b } = require("./b");\nconst app = require("express")();\n'
                   'function a(x) { return b(x); }\nexports.a = a;\napp.get("/c", (req, res) => a(req.query.c));\n',
           "b.js": 'const { a } = require("./a");\nexports.b = (y) => a(y);\n'}
    assert jsindex.trace_all(cyc) == []                       # terminates; nothing to report
    deep = {"app.js": 'const { one } = require("./one");\nconst app = require("express")();\n'
                      'app.get("/d", (req, res) => one(req.query.d));\n',
            "one.js": 'const { two } = require("./two");\nexports.one = (v) => two(v);\n',
            "two.js": 'const { three } = require("./three");\nexports.two = (v) => three(v);\n',
            "three.js": 'exports.three = (v) => db.query("SELECT " + v);\n'}
    assert jsindex.trace_all(deep) == []                      # three calls deep: beyond MAX_CALL_DEPTH
    two_deep = dict(deep, **{"two.js": 'exports.two = (v) => db.query("SELECT " + v);\n'})
    assert [h.file for h in jsindex.trace_all(two_deep)] == ["two.js"]


def test_cross_file_findings_assess_with_the_routes_access():
    fs = merge([from_taint(jsindex.trace_all(TREE))])
    reach = assess_findings(fs, TREE, None)[0]["assessment"]["reachability"]
    assert reach["verdict"] == "reachable_authenticated" and reach["function"] == "users.show"
    assert [g["name"] for g in reach["guards"]] == ["requireAuth"]


def test_mounted_routers_get_the_mount_prefix_and_middleware():
    tree = {
        "server.js": '''const express = require("express");
const api = require("./routes");
const { requireAuth } = require("./auth");
const app = express();
const local = express.Router();
local.get("/ping", (req, res) => res.send("ok"));
app.use("/health", local);
app.use("/public", require("./routes/public"));
app.use(requireAuth);
app.use("/api", api);
''',
        "routes/index.js": '''import { Router } from "express";
import orders from "./orders";
const router = Router();
router.use("/orders", orders);
export default router;
''',
        "routes/orders.js": '''const express = require("express");
const router = express.Router();
router.get("/:id", (req, res) => db.query("SELECT * FROM orders WHERE id = " + req.params.id));
router.get("/", (req, res) => res.json([]));
module.exports = router;
''',
        "routes/public.js": '''const router = require("express").Router();
router.get("/search", (req, res) => res.send("<p>" + req.query.q + "</p>"));
module.exports = router;
''',
        "auth.js": "exports.requireAuth = (req, res, next) => next();\n",
    }
    rs = {r["path"]: r["entry"]["access"] for r in jsindex.routes(tree)}
    assert rs == {"/health/ping": "public", "/public/search": "public",
                  "/api/orders/:id": "authenticated", "/api/orders": "authenticated"}
    hs = {h.file: h for h in jsindex.trace_all(tree)}
    assert hs["routes/orders.js"].route["path"] == "/api/orders/:id"
    assert hs["routes/orders.js"].route["entry"]["access"] == "authenticated"
    assert hs["routes/public.js"].route["entry"]["access"] == "public"


def test_a_router_mounted_twice_is_two_routes_and_mount_cycles_end():
    tree = {"app.js": '''const app = require("express")();
const r = require("./r");
const { requireAuth } = require("./auth");
app.use("/v1", r);
app.use("/v2", requireAuth, r);
''',
            "r.js": 'const r = require("express").Router();\nr.get("/x", (req, res) => res.send(1));\nr.use("/loop", r);\nmodule.exports = r;\n',
            "auth.js": "exports.requireAuth = (req, res, next) => next();\n"}
    rs = sorted((r["path"], r["entry"]["access"]) for r in jsindex.routes(tree))
    assert rs == [("/v1/x", "public"), ("/v2/x", "authenticated")]


def test_methods_of_exported_instances_objects_and_classes_are_followed():
    tree = {
        "app.js": '''const express = require("express");
const controller = require("./controller");
const app = express();
app.get("/a", controller.show.bind(controller));
app.get("/b", controller.list);
''',
        "controller.js": '''const users = require("./users");
import { Audit } from "./audit";
class UserController {
  async show(req, res) { return this.lookup(req.params.id); }
  lookup(id) { return users.find(id); }
  list = async (req, res) => { Audit.record(req.query.who); };
}
module.exports = new UserController();
''',
        "users.js": '''const repo = { find(id) { return db.query("SELECT * FROM users WHERE id = " + id); } };
module.exports = repo;
''',
        "audit.js": '''export class Audit {
  static record(who) { db.query(`INSERT INTO audit VALUES ('${who}')`); }
}
''',
    }
    hs = sorted((h.file, h.route["path"]) for h in jsindex.trace_all(tree))
    assert hs == [("audit.js", "/b"), ("users.js", "/a")]
    rs = sorted(r["path"] for r in jsindex.routes(tree))
    assert rs == ["/a", "/b"]


def test_a_local_service_object_and_its_safe_twin():
    vuln = '''const { exec, execFile } = require("child_process");
const app = require("express")();
const svc = { run(cmd) { exec("tar " + cmd); } };
app.post("/x", (req, res) => svc.run(req.body.f));
'''
    assert [h.vclass for h in jsindex.trace_all({"a.js": vuln})] == ["cmdi"]
    safe = vuln.replace('exec("tar " + cmd)', 'execFile("tar", [cmd])')
    assert jsindex.trace_all({"a.js": safe}) == []
