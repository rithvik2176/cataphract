"""JavaScript checks that follow a value to its declaration (jschecks.py): each weakness, and the safe code next to it."""
import pytest

from cataphract_engine import code_findings, jschecks, jsindex, sast

pytestmark = pytest.mark.skipif(not jsindex.available(), reason="tree-sitter is not installed")


def rules(code, path="app.js"):
    return [f["rule"] for f in jschecks.scan({path: code})]


WEAK = {
    "stack in an error handler": ("error-detail-in-response",
        "app.use((err, req, res, next) => {\n  res.status(500).json({ message: err.message, stack: err.stack });\n});"),
    "stack held in a variable": ("error-detail-in-response",
        "app.get('/x', async (req, res) => {\n  try { await go(); } catch (e) {\n    const detail = e.stack;\n    res.status(500).send(detail);\n  }\n});"),
    "koa body": ("error-detail-in-response", "app.use(async (ctx, next) => { try { await next(); } catch (err) { ctx.body = { trace: err.stack }; } });"),
    "origin copied": ("cors-any-origin-with-credentials-js",
        "app.use((req, res, next) => {\n  const origin = req.headers.origin;\n  if (origin) {\n    res.setHeader('Access-Control-Allow-Origin', origin);\n"
        "    res.setHeader('Access-Control-Allow-Credentials', 'true');\n  }\n  next();\n});"),
    "origin copied, or *": ("cors-any-origin-with-credentials-js",
        "app.use((req, res, next) => {\n  const o = req.get('Origin') || '*';\n  res.set({ 'Access-Control-Allow-Origin': o, 'Access-Control-Allow-Credentials': 'true' });\n  next();\n});"),
    "cors function lets all in": ("cors-any-origin-with-credentials-js",
        "const options = {\n  origin: function (origin, callback) {\n    callback(null, true);\n  },\n  credentials: true,\n};\napp.use(cors(options));"),
    "cookie without options": ("cookie-flags-disabled", "app.post('/login', (req, res) => { res.cookie('sessionId', id); res.end(); });"),
    "cookie options declared above": ("cookie-flags-disabled",
        "const opts = { secure: true, sameSite: 'lax' };\napp.post('/login', (req, res) => { res.cookie('sid', id, opts); });"),
    "unsigned token": ("jwt-alg-none", "function verify(t) {\n  const h = head(t);\n  if (h.alg === 'none') {\n    return payload(t);\n  }\n  return check(t);\n}"),
    "literal key": ("named-signing-key", "const K = 'k9-winter-orchard';\nfunction issue(u) { return jwt.sign({ sub: u.id }, K); }"),
    "key falls back to a literal": ("named-signing-key",
        "const KEY = process.env.JWT_KEY || 'dev-only';\nmodule.exports = (t) => jwt.verify(t, KEY, { algorithms: ['HS256'] });"),
    "fallback written in the call": ("named-signing-key", "const sign = (b) => crypto.createHmac('sha256', process.env.HOOK ?? 'abc').update(b).digest('hex');"),
    "default parameter": ("named-signing-key", "function sign(body, key = 'topsecret') { return crypto.createHmac('sha256', key).update(body).digest('hex'); }"),
    "body in a variable": ("mass-assignment", "app.post('/u', async (req, res) => { const data = req.body; res.json(await User.create(data)); });"),
    "body destructured": ("mass-assignment", "app.post('/u', async (req, res) => { const { body } = req; res.json(await User.update(body, { where: { id } })); });"),
    "body spread": ("mass-assignment", "app.post('/u', async (req, res) => { res.json(await prisma.user.create({ data: { ...req.body, active: true } })); });"),
    "for in": ("mass-assignment", "app.patch('/u', (req, res) => { for (const k in req.body) { user[k] = req.body[k]; } });"),
    "entries": ("mass-assignment", "app.patch('/u', (req, res) => { for (const [k, v] of Object.entries(req.body)) { user[k] = v; } });"),
    "forEach": ("mass-assignment", "app.patch('/u', (req, res) => { Object.keys(req.body).forEach((k) => { user[k] = req.body[k]; }); });"),
    "password compared": ("plaintext-password-compare",
        "app.post('/login', async (req, res) => { const { password } = req.body; const u = await find(); if (u.password !== password) return res.sendStatus(401); });"),
}
SAFE = {
    "stack only in development": "app.use((err, req, res, next) => { res.json({ stack: process.env.NODE_ENV === 'production' ? undefined : err.stack }); });",
    "stack behind a spread": "app.use((err, req, res, next) => { res.json({ m: 1, ...(isDev && { stack: err.stack }) }); });",
    "production leaves first": "app.use((err, req, res, next) => { if (env.isProduction) { return res.json({ m: 1 }); } res.json({ stack: err.stack }); });",
    "stack is logged": "app.use((err, req, res, next) => { logger.error(err.stack); res.status(500).json({ error: 'internal' }); });",
    "another kind of stack": "app.get('/s', (req, res) => { res.json({ stack: card.stack }); });",
    "origin on a list": "app.use((req, res, next) => { const o = req.headers.origin; if (ALLOWED.includes(o)) { res.setHeader('Access-Control-Allow-Origin', o); "
                        "res.setHeader('Access-Control-Allow-Credentials', 'true'); } next(); });",
    "origin in a table": "app.use((req, res, next) => { const o = req.headers.origin; if (ALLOWED[o]) { res.setHeader('Access-Control-Allow-Origin', o); "
                         "res.setHeader('Access-Control-Allow-Credentials', 'true'); } next(); });",
    "origin without credentials": "app.use((req, res, next) => { const o = req.headers.origin; res.setHeader('Access-Control-Allow-Origin', o); next(); });",
    "cors function decides": "app.use(cors({ origin: (o, cb) => { if (LIST.has(o)) cb(null, true); else cb(new Error('no')); }, credentials: true }));",
    "cookie flagged above": "const opts = { httpOnly: true, secure: true };\napp.post('/l', (req, res) => { res.cookie('sid', id, opts); });",
    "cookie options from elsewhere": "app.post('/l', (req, res) => { res.cookie('sid', id, cookieOptions()); res.cookie('sid', id, { ...base }); });",
    "cookie cleared, or for scripts": "app.post('/l', (req, res) => { res.cookie('sid', ''); res.cookie('csrfToken', t); res.cookie('theme', 'dark'); });",
    "unsigned token refused": "function verify(t) { const h = head(t); if (h.alg === 'none') { return null; } if (h.alg === 'none') { throw new Error('x'); } return check(t); }",
    "key from the environment": "const KEY = process.env.JWT_KEY;\nexports.v = (t) => jwt.verify(t, KEY);",
    "missing key stops the program": "if (!process.env.JWT_KEY && prod) { throw new Error('set JWT_KEY'); }\nconst KEY = process.env.JWT_KEY || 'dev-only';\nexports.v = (t) => jwt.verify(t, KEY);",
    "body checked first": "app.post('/u', async (req, res) => { const data = schema.parse(req.body); res.json(await User.create(data)); });",
    "body picked": "app.post('/u', async (req, res) => { const { name } = req.body; res.json(await User.create({ name })); });",
    "listed fields": "app.patch('/u', (req, res) => { for (const k of Object.keys(req.body)) { if (EDITABLE.includes(k)) user[k] = req.body[k]; } });",
    "copied into a new object": "app.patch('/u', (req, res) => { const out = {}; for (const k in req.body) { out[k] = clean(req.body[k]); } Object.assign(out, req.body); });",
    "password repeated": "app.post('/r', (req, res) => { if (req.body.password !== req.body.confirm) return; if (form.password === form.password) return; if (a.password === '') return; });",
}


@pytest.mark.parametrize("name", WEAK)
def test_weak(name):
    rule, code = WEAK[name]
    assert rules(code) == [rule]


@pytest.mark.parametrize("name", SAFE)
def test_safe(name):
    assert rules(SAFE[name]) == []


def test_typescript_and_suppression():
    code = "const KEY: string = process.env.K || 'abc123';\nexport const v = (t: string) => jwt.verify(t, KEY as string);"
    assert rules(code, "a.ts") == ["named-signing-key"]
    assert rules(code.replace("'abc123';", "'abc123'; // nosec"), "a.ts") == []


def test_one_finding_when_both_engines_see_it():
    texts = {"app.js": "app.post('/u', (req, res) => {\n  User.create(req.body);\n});"}
    both = code_findings.merge([sast.scan(texts), jschecks.scan(texts)])
    assert [f["rule"] for f in both].count("mass-assignment") == 1


def test_the_finding_names_its_route():
    code = ("app.get('/a', (req, res) => { res.cookie('sid', id); });\napp.post('/b', requireAuth, (req, res) => {\n  res.cookie('sid', id);\n});\n"
            "app.use((err, req, res, next) => { res.send(err.stack); });")
    got = {f["line"]: f.get("route") for f in jschecks.scan({"app.js": code})}
    assert (got[1]["path"], got[1]["entry"]["access"]) == ("/a", "public")
    assert (got[3]["path"], got[3]["entry"]["access"]) == ("/b", "authenticated")
    assert got[5] is None


def test_a_broken_file_is_not_an_error():
    assert isinstance(rules("app.use((err, req, res => { res.json({ stack: err.stack "), list)
