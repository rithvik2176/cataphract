"""Python checks that follow a value inside a function (pychecks.py): each weakness, and the safe code next to it."""
import pytest

from cataphract_engine import code_findings, pychecks, sast
from cataphract_engine.pyindex import PyIndex


def hits(text):
    texts = {"app.py": text}
    return [f["rule"] for f in pychecks.scan(texts, PyIndex(texts))]


CORS = '''
def view(request):
    origin = request.headers.get("origin")
    r = Response()
    if {}:
        r.headers["Access-Control-Allow-Origin"] = origin
        r.headers["Access-Control-Allow-Credentials"] = "{}"
    return r
'''
LOOP = '''
{}
@app.patch("/me")
def update(body: {}):
    for k, v in body{}.items():
        if {}:
            {}
'''
JWT = 'def read(token):\n    if head["alg"] == "none":\n        return {}\n    return check(token)\n'
CASES = [
    # ---- stack traces
    ("error-detail-in-response", "def f():\n    return JSONResponse({'trace': traceback.format_exc()}, 500)\n",
     "def f():\n    log.error(traceback.format_exc())\n    return JSONResponse({'error': 'internal'}, 500)\n"),
    ("error-detail-in-response", "@app.errorhandler(500)\ndef f(e):\n    tb = traceback.format_exc()\n    return tb, 500\n",
     "@app.errorhandler(500)\ndef f(e):\n    if app.config['DEBUG']:\n        return traceback.format_exc(), 500\n    return 'internal', 500\n"),
    ("error-detail-in-response", "def f():\n    raise HTTPException(500, detail=traceback.format_exc())\n",
     "def describe():\n    return traceback.format_exc()\n"),                                          # a helper, not a response
    # ---- reflected origin
    ("cors-any-origin-with-credentials-py", CORS.format("origin", "true"), CORS.format("origin in ALLOWED", "true")),
    ("cors-any-origin-with-credentials-py", CORS.format("origin is not None", "true"), CORS.format("is_partner(origin)", "true")),
    ("cors-any-origin-with-credentials-py",
     "def f():\n    return Response(headers={'Access-Control-Allow-Origin': request.headers['Origin'], 'Access-Control-Allow-Credentials': 'true'})\n",
     CORS.format("origin", "false")),
    # ---- cookies
    ("cookie-flags-disabled", "r.set_cookie('sessionid', v, httponly=False)", "r.set_cookie('sessionid', v, httponly=True)"),
    ("cookie-flags-disabled", "r.set_cookie(key='auth_token', value=v, secure=True)", "r.set_cookie('theme', 'dark')"),
    ("cookie-flags-disabled", "r.set_cookie('sid', v)", "r.set_cookie('csrf_token', v)"),                  # scripts must read this one
    ("cookie-flags-disabled", "r.set_cookie('login', v)", "r.set_cookie('login', v, **COOKIE)"),
    # ---- unsigned tokens
    ("jwt-alg-none", JWT.format("claims"), JWT.format("None")),
    ("jwt-alg-none", JWT.format("claims"), JWT.format("claims").replace("(token)", "(token, algorithms)", 1)),
    # ---- keys
    ("named-signing-key", "KEY = b'lab-key'\ndef sign(m):\n    return hmac.new(KEY, m, 'sha256')\n",
     "KEY = os.environ['KEY'].encode()\ndef sign(m):\n    return hmac.new(KEY, m, 'sha256')\n"),
    ("named-signing-key", "def sign(m, secret='secret'):\n    return hmac.new(secret.encode(), m, 'sha256')\n",
     "def sign(m, secret):\n    return hmac.new(secret.encode(), m, 'sha256')\n"),
    ("named-signing-key", "PASS = 'hunter2'\ndef issue(c):\n    return jwt.encode(c, PASS, algorithm='HS256')\n",
     "PASS = 'hunter2'\ndef setup():\n    global PASS\n    PASS = load()\ndef issue(c):\n    return jwt.encode(c, PASS, algorithm='HS256')\n"),
    # ---- mass assignment
    ("mass-assignment", LOOP.format("", "dict", "", "k != 'id'", "user[k] = v"), LOOP.format("", "dict", "", "k in EDITABLE", "user[k] = v")),
    ("mass-assignment", LOOP.format("class P(BaseModel):\n    name: str\n    model_config = {'extra': 'allow'}", "P", ".model_dump()", "True", "setattr(user, k, v)"),
     LOOP.format("class P(BaseModel):\n    name: str", "P", ".model_dump(exclude_unset=True)", "True", "setattr(user, k, v)")),   # only declared fields
    ("mass-assignment", "def f():\n    data = request.get_json()\n    for k, v in data.items():\n        setattr(row, k, v)\n",
     "def f():\n    out = {}\n    for k, v in request.form.items():\n        out[k] = [v]\n    return out\n"),
    # ---- passwords
    ("plaintext-password-compare", "ok = u['password'] == body.password", "ok = form.password == form.password_again"),
    ("plaintext-password-compare", "if row.passwd != password: pass", "if password == pwd: pass"),
]


@pytest.mark.parametrize("rule,bad,good", CASES)
def test_weakness_and_its_safe_counterpart(rule, bad, good):
    assert hits(bad) == [rule]
    assert hits(good) == []


def test_reported_once_when_the_pattern_rule_sees_it_too():
    texts = {"a.py": "JWT_SECRET = 'a-long-signing-secret-1'\ndef issue(c):\n    return jwt.encode(c, JWT_SECRET, algorithm='HS256')\n"}
    both = code_findings.merge([sast.scan(texts), pychecks.scan(texts, PyIndex(texts))])
    assert [f["rule"] for f in both] == ["named-signing-key"]


def test_suppression_comment():
    assert sast.SUPPRESS.search("x  # nosec")
    assert hits("r.set_cookie('sid', v)  # nosec\n") == []


@pytest.mark.parametrize("code,kept", [
    ("COLS = 'id, name'\ndef f(db):\n    db.execute(f\"SELECT {COLS} FROM t\")\n", False),
    ("def f(db):\n    n = int(request.args['n'])\n    db.execute(f\"SELECT id FROM t LIMIT {n}\")\n", False),
    ("def f(db, desc):\n    way = 'DESC' if desc else 'ASC'\n    db.execute(f\"SELECT id FROM t ORDER BY id {way}\")\n", False),
    ("def f(db, n):\n    db.execute(f\"SELECT id FROM t LIMIT {n}\")\n", True),
    ("def f(db, n):\n    n = int(n) if n else n\n    db.execute(f\"SELECT id FROM t LIMIT {n}\")\n", True),
    ("COLS = 'id'\ndef g():\n    global COLS\n    COLS = request.args['c']\ndef f(db):\n    db.execute(f\"SELECT {COLS} FROM t\")\n", True),
    ("def f(db):\n    for c in request.args:\n        db.execute(f\"SELECT {c} FROM t\")\n", True),
    ("def f(db):\n    c = 'id'\n    if request.args:\n        c = request.args['c']\n    db.execute(f\"SELECT {c} FROM t\")\n", True),
    ("def f(db):\n    c = 'id'\n    c += request.args['c']\n    db.execute(f\"SELECT {c} FROM t\")\n", True),
    ("from other import COLS\ndef f(db):\n    db.execute(f\"SELECT {COLS} FROM t\")\n", True),
])
def test_sql_made_only_of_numbers_and_constants_is_dropped(code, kept):
    texts = {"a.py": code}
    found = sast.scan(texts)
    assert [f["rule"] for f in found] == ["sql-python-format"]
    assert bool(pychecks.refute(found, PyIndex(texts))) is kept


UPLOAD = """
@app.post("/avatar")
async def avatar(request):
    form = await request.form()
    f = form.get("avatar")
    name = re.sub(r"[^\\w.-]", "_", f.filename)
    %s
"""


@pytest.mark.parametrize("store", ["UPLOADS[name] = await f.read()", "f.save(os.path.join(DIR, name))",
                                   "path = os.path.join(DIR, name)\n    with open(path, 'wb') as out:\n        out.write(await f.read())",
                                   "(Path(DIR) / name).write_bytes(await f.read())"])
def test_upload_stored_under_the_clients_name(store):
    assert hits(UPLOAD % store) == ["upload-any-type"]


@pytest.mark.parametrize("safe", ["if not name.endswith('.png'):\n        return 400\n    UPLOADS[name] = await f.read()",
                                  "if f.content_type not in ALLOWED:\n        return 400\n    UPLOADS[name] = await f.read()",
                                  "UPLOADS[uuid4().hex] = await f.read()",
                                  "log.info('got %s', name)"])
def test_upload_checked_or_renamed(safe):
    assert hits(UPLOAD % safe) == []


def test_a_key_that_falls_back_to_a_literal():
    use = "def sign(b):\n    return hmac.new(KEY.encode(), b, 'sha256').hexdigest()\n"
    for weak in ('os.environ.get("HOOK", "orchard")', 'os.getenv("HOOK") or "orchard"', 'os.getenv("HOOK", default="orchard")'):
        assert hits(f"import hmac, os\nKEY = {weak}\n" + use) == ["named-signing-key"], weak
    for safe in ('KEY = os.environ["HOOK"]\n', 'KEY = os.environ.get("HOOK", "")\n',
                 'KEY = os.getenv("HOOK", "orchard")\nif PROD and KEY == "orchard":\n    raise SystemExit("set HOOK")\n'):
        assert hits("import hmac, os\n" + safe + use) == [], safe
