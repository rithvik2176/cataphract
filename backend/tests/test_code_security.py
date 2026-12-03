"""Code security scan: SAST rules (insecure use of security controls, typical of generated code), structural route
rules, secret detection (tree and history), merging/baselines/SARIF, and Maven/NuGet dependency manifests."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.codeintel import code_findings, sast, secrets_scan  # noqa: E402
from app.intel import sca  # noqa: E402
from app.report import code_sarif  # noqa: E402


def rules_hit(path, text):
    return {f["rule"] for f in sast.scan({path: text})}


# ------------------------------------------------------------------ rule precision: vulnerable vs fixed code
CASES = [
    ("jwt-decode-no-verify", "a.py", "claims = jwt.decode(tok, options={'verify_signature': False})",
     "claims = jwt.decode(tok, KEY, algorithms=['HS256'])"),
    ("jwt-alg-none", "a.js", "jwt.verify(t, k, { algorithms: ['HS256', 'none'] })", "jwt.verify(t, k, { algorithms: ['HS256'] })"),
    ("jwt-decode-without-verify-js", "a.js", "const jwt = require('jsonwebtoken');\nconst u = jwt.decode(req.headers.token);",
     "const jwt = require('jsonwebtoken');\nconst u = jwt.verify(req.headers.token, key, {algorithms:['RS256']});\nconst p = jwt.decode(x);"),
    ("jwt-hardcoded-key", "a.js", "const t = jwt.sign({ sub: id }, 'supersecret');", "const t = jwt.sign({ sub: id }, process.env.JWT_KEY);"),
    ("auth-skip-by-path-substring", "mw.js", "if (req.url.includes('/public')) return next();", "app.use('/public', publicRouter);"),
    ("authz-client-supplied-role", "a.py", "if request.args.get('is_admin') == '1': grant()", "if current_user.is_admin: grant()"),
    ("ratelimit-spoofable-key", "a.js", "rateLimit({ keyGenerator: (req) => req.headers['x-forwarded-for'] })", "app.set('trust proxy', 1)"),
    ("cors-any-origin-with-credentials-js", "a.js", "app.use(cors({ origin: true, credentials: true }))",
     "app.use(cors({ origin: ['https://app.example.com'], credentials: true }))"),
    ("cors-any-origin-with-credentials-py", "a.py", "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)",
     "app.add_middleware(CORSMiddleware, allow_origins=['https://a.example'], allow_credentials=True)"),
    ("weak-password-hash", "a.py", "h = hashlib.md5(password.encode()).hexdigest()", "h = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12))"),
    ("insecure-random-secret", "a.js", "const resetToken = Math.random().toString(36).slice(2);", "const resetToken = crypto.randomBytes(32).toString('hex');"),
    ("tls-verification-disabled", "a.py", "requests.get(url, verify=False)", "requests.get(url, timeout=5)"),
    ("sql-template-literal", "a.js", "await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)",
     "await db.query('SELECT * FROM users WHERE id = $1', [req.params.id])"),
    ("sql-python-format", "a.py", "cur.execute(f\"SELECT * FROM t WHERE name = '{name}'\")", "cur.execute('SELECT * FROM t WHERE name = %s', (name,))"),
    ("unsafe-deserialization", "a.py", "data = yaml.load(body)", "data = yaml.load(body, Loader=yaml.SafeLoader)"),
    ("mass-assignment", "a.js", "await User.create(req.body)", "const { name } = req.body; await User.create({ name });"),
    ("upload-unsafe-filename", "a.py", "f.save(os.path.join(UPLOADS, f.filename))", "f.save(os.path.join(UPLOADS, secure_filename(f.filename)))"),
    ("llm-output-eval", "agent.py", "result = eval(completion.choices[0].message.content)", "result = json.loads(completion.choices[0].message.content)"),
    ("llm-dangerous-agent-tools", "agent.py", "agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)", "agent = make_agent(llm, tools=[lookup_order])"),
    ("llm-output-as-html", "Chat.jsx", "<div dangerouslySetInnerHTML={{ __html: response.text }} />", "<div>{response.text}</div>"),
    ("llm-key-in-browser", "client.ts", "new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true })", "fetch('/api/chat', { method: 'POST' })"),
    ("predictable-reset-token", "a.py", "reset_token = str(uuid.uuid1())", "reset_token = secrets.token_urlsafe(32)"),
]


def test_each_rule_fires_on_vulnerable_code_and_not_on_the_fix():
    for rule, path, bad, good in CASES:
        assert rule in rules_hit(path, bad), f"{rule} missed: {bad}"
        assert rule not in rules_hit(path, good), f"{rule} false positive: {good}"


def test_suppression_comments_and_test_paths():
    assert not rules_hit("a.py", "requests.get(u, verify=False)  # nosec: internal mock")
    assert not rules_hit("a.py", "# requests.get(u, verify=False)")
    f = sast.scan({"tests/test_x.py": "requests.get(u, verify=False)"})[0]
    assert f["test_code"] and f["confidence"] == "tentative" and f["status"] == "potential"


def test_structural_missing_auth_and_ownership():
    express = """
const router = require('express').Router();
router.get('/orders', requireAuth, list);
router.get('/orders/:id', requireAuth, async (req, res) => {
  const o = await Order.findById(req.params.id);
  res.json(o);
});
router.delete('/orders/:id/admin', async (req, res) => { await Order.deleteOne({ _id: req.params.id }); });
router.get('/health', (req, res) => res.send('ok'));
"""
    hits = sast.scan({"routes/orders.js": express})
    rules = [(f["rule"], f["code"]) for f in hits]
    assert ("route-missing-auth", "DELETE /orders/:id/admin") in rules
    assert ("object-without-ownership-check", "GET /orders/:id") in rules
    assert not any(c == "GET /health" for _, c in rules)
    fixed = express.replace("Order.findById(req.params.id)", "Order.findOne({ _id: req.params.id, owner: req.user.id })")
    assert ("object-without-ownership-check", "GET /orders/:id") not in [(f["rule"], f["code"]) for f in sast.scan({"r.js": fixed})]

    flask = '''
@app.get("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    return jsonify(Invoice.query.get(invoice_id).to_dict())

@app.get("/me")
@login_required
def me():
    return jsonify(current_user.to_dict())

@app.post("/admin/users")
def create_user():
    return "ok"
'''
    rules = {(f["rule"], f["line"]) for f in sast.scan({"app.py": flask})}
    assert any(r == "object-without-ownership-check" for r, _ in rules)
    assert any(r == "route-missing-auth" for r, _ in rules)


def test_custom_rule_validation():
    r = sast.custom_rule({"id": "No Print", "title": "print in prod", "pattern": r"\bprint\(", "extensions": [".py"], "severity": "low"})
    assert r.id == "custom-no-print"
    assert sast.scan({"a.py": "print('x')"}, [r])[0]["rule"] == "custom-no-print"
    try:
        sast.custom_rule({"pattern": "(unclosed"})
        raise AssertionError("invalid regex accepted")
    except Exception as e:
        assert "unclosed" in str(e) or "missing" in str(e) or type(e).__name__ == "error"


# ------------------------------------------------------------------ secrets
AWS = "AKIA" + "QWERTYUIOPASDFGH"


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@example.com", "PATH": __import__("os").environ["PATH"],
                        "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")})


def test_secrets_tree_and_history(tmp_path):
    (tmp_path / "config.py").write_text(f"AWS_KEY = '{AWS}'\nDB = 'postgres://app:s3cr3tPass@db:5432/x'\nNAME = 'example'\n")
    (tmp_path / ".env").write_text("STRIPE_KEY=sk_test_abcdefghijklmnop\n")
    (tmp_path / ".env.example").write_text("STRIPE_KEY=your-key-here\n")
    found = secrets_scan.scan_tree(tmp_path)
    kinds = {f["secret"]["kind"] for f in found}
    assert {"AWS access key ID", "Database URL with password", "Environment file"} <= kinds
    assert not any(f["file"] == ".env.example" for f in found)
    assert all(AWS not in json.dumps(f) for f in found)  # values are masked
    # history: a key committed then deleted
    git(tmp_path, "init", "-q")
    (tmp_path / "old.py").write_text("GITHUB = 'ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + "'\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "add")
    (tmp_path / "old.py").unlink()
    git(tmp_path, "commit", "-qam", "remove")
    hist, stats = secrets_scan.scan_history(tmp_path, secrets_scan.scan_tree(tmp_path))
    assert stats["commits"] == 2
    gh = [h for h in hist if h["secret"]["kind"] == "GitHub token"]
    assert gh and gh[0]["check_id"] == "SECRET-HISTORY" and gh[0]["secret"]["commit"]
    assert not any(h["secret"]["kind"] == "AWS access key ID" for h in hist)  # still in the tree: reported there, not twice


# ------------------------------------------------------------------ merge, baseline, SARIF
def test_merge_baseline_and_sarif():
    a = sast.scan({"db.py": "cur.execute(f\"SELECT * FROM t WHERE id = {x}\")\n"})
    sem = code_findings.from_semgrep([{"rule": "py.sqli-fstring", "vclass": "sqli", "cwe": "CWE-89", "file": "db.py", "line": 1,
                                       "message": "SQL", "code": "cur.execute(...)"}])
    merged = code_findings.merge([a, sem])
    assert len(merged) == 1 and set(merged[0]["engines"]) == {"rules", "semgrep"}
    prev = {"findings": merged, "analyzed_at": 1.0, "commit": "abc"}
    now = code_findings.merge([sast.scan({"db.py": "\n\ncur.execute(f\"SELECT * FROM t WHERE id = {x}\")\nrequests.get(u, verify=False)\n"})])
    diff = code_findings.baseline_diff(now, prev)
    assert diff["unchanged"] == 1 and len(diff["new"]) == 1  # the moved line keeps its fingerprint
    assert {f["baseline"] for f in now} == {"existing", "new"}
    fixed = code_findings.baseline_diff([], prev)
    assert len(fixed["fixed"]) == 1
    sarif = json.loads(code_sarif(now))
    res = sarif["runs"][0]["results"]
    assert res[0]["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"]


# ------------------------------------------------------------------ dependency manifests
def test_maven_and_nuget_manifests(tmp_path):
    (tmp_path / "pom.xml").write_text("""<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><jackson.version>2.9.8</jackson.version>
</properties><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId>
<version>${jackson.version}</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId>
<version>4.12</version><scope>test</scope></dependency></dependencies></project>""")
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "Svc.csproj").write_text('<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>')
    inv = sca.collect(tmp_path)
    got = {(d["ecosystem"], d["name"], d["version"]) for d in inv["deps"]}
    assert ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.9.8") in got
    assert ("NuGet", "Newtonsoft.Json", "12.0.1") in got
    assert not any(n == "junit:junit" for _, n, _ in got)
