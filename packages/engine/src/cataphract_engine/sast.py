"""Static application security testing: Cataphract's own rules, focused on how security controls are *used*.

Code written with AI assistants (and by people in a hurry) tends to fail the same way: the right library is
imported and then configured or called so that it no longer protects anything. `jwt.decode` without verification,
CORS that reflects any origin together with credentials, rate limits keyed on a header the client sets, auth
middleware that skips any URL containing "/public", model output passed to eval. These rules look for those
integration mistakes, not for the presence of a library.

How the engine works
  * Rules are regular expressions over a file's text (multi-line where needed), scoped to languages by extension.
  * `requires` (the file must also match) and `unless` (the file, or the lines around the match, must not match)
    express context: "decode without any verify call in the file", "multer without a fileFilter".
  * Matches in comments are dropped; a line containing `cataphract: ignore`, `nosec` or `nosemgrep` is suppressed.
  * Matches in tests, fixtures and examples are kept but marked `test_code` and lowered to confidence tentative.
  * Structural rules (route consistency, ownership checks) live in functions below the table.

Every finding is static and therefore reported as *potential*: it names the file, line and code, but exploitability
is proven only by a runtime test (DAST, source correlation or attack-path validation).

The rules are original to Cataphract (no third-party rule packs are bundled, so no rule-licence restrictions apply).
Semgrep, when installed, adds taint-mode rules from rules/cataphract.yml; the Python taint tracer in pyindex.py adds
inter-procedural source-to-sink traces.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

PY = (".py",)
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
JAVA = (".java", ".kt")
GO = (".go",)
PHP = (".php",)
RB = (".rb",)
CS = (".cs",)
ALL = PY + JS + JAVA + GO + PHP + RB + CS

TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|fixtures?|examples?|samples?|testdata|mocks?)/|(?:_test|\.test|\.spec|_spec|test_)[\w-]*\.\w+$", re.I)
SUPPRESS = re.compile(r"cataphract:\s*ignore|\bnosec\b|nosemgrep", re.I)
COMMENT_LINE = re.compile(r"^\s*(?:#|//|/?\*|<!--)")

OWASP = {"injection": "A05", "auth": "A07", "crypto": "A04", "access": "A01", "integrity": "A08", "config": "A02",
         "design": "A06", "llm01": "LLM01", "llm02": "LLM02", "llm05": "LLM05", "llm06": "LLM06", "logging": "A09", "exceptional": "A10"}


@dataclass
class Rule:
    id: str
    title: str
    langs: Tuple[str, ...]
    pattern: str
    severity: str
    cwe: str
    category: str               # key of OWASP
    vclass: str                 # taxonomy hint (sqli, xss, jwt, crypto, cors, authz, ...)
    why: str                    # why it is dangerous
    fix: str                    # how to fix, framework-specific where possible
    example: str = ""           # secure code example
    confidence: str = "firm"
    requires: Optional[str] = None   # file must match
    unless: Optional[str] = None     # file must NOT match
    unless_near: Optional[str] = None  # the 3 lines around the match must NOT match
    flags: int = re.I
    ai_pattern: bool = True     # a mistake typical of generated security code
    refs: List[str] = field(default_factory=list)


R = Rule
OWASP_CS = "https://cheatsheetseries.owasp.org/cheatsheets/"
RULES: List[Rule] = [
    # ---------------------------------------------------------------- JWT
    R("jwt-decode-no-verify", "JWT decoded with signature verification disabled", PY,
      r"jwt\.decode\((?:[^()]|\([^()]*\))*?(?:[\"']verify_signature[\"']\s*:\s*False|\bverify\s*=\s*False)", "critical", "CWE-347", "auth", "jwt",
      "Any token, including one an attacker writes by hand, is accepted as authentic.",
      "Pass the key and an explicit algorithm list and let the library verify: jwt.decode(token, key, algorithms=['HS256']).",
      "claims = jwt.decode(token, settings.JWT_KEY, algorithms=['HS256'], audience='my-api', issuer='https://auth.example.com')",
      flags=re.I | re.S, refs=[OWASP_CS + "JSON_Web_Token_for_Java_Cheat_Sheet.html"]),
    R("jwt-alg-none", "'none' allowed as a JWT algorithm", PY + JS + JAVA + GO,
      r"algorithms?\s*[:=]\s*\[[^\]]*[\"']none[\"']", "critical", "CWE-327", "auth", "jwt",
      "Unsigned tokens are accepted, so anyone can claim any identity.",
      "Allow only the algorithm your keys use, e.g. algorithms=['RS256'].", "jwt.verify(token, publicKey, { algorithms: ['RS256'] })"),
    R("jwt-decode-without-verify-js", "JWT payload trusted after jwt.decode() (no verification anywhere in the file)", JS,
      r"\bjwt\.decode\(", "high", "CWE-347", "auth", "jwt",
      "jsonwebtoken's decode() only base64-decodes; it never checks the signature. Code that reads identity from it trusts the client.",
      "Use jwt.verify(token, key, { algorithms: [...] }) wherever the claims drive access decisions.",
      "const claims = jwt.verify(token, process.env.JWT_PUBLIC_KEY, { algorithms: ['RS256'], issuer, audience });",
      requires=r"jsonwebtoken", unless=r"\.verify\("),
    R("jwt-ignore-expiration", "JWT expiry checking disabled", JS + PY,
      r"ignoreExpiration\s*:\s*true|[\"']verify_exp[\"']\s*:\s*False", "high", "CWE-613", "auth", "jwt",
      "Stolen tokens stay valid forever.", "Remove ignoreExpiration / verify_exp=False and issue short-lived tokens with refresh.",
      "jwt.verify(token, key, { algorithms: ['RS256'], maxAge: '15m' })"),
    R("jwt-no-algorithms", "jwt.decode() with a key but no algorithm allow-list", PY,
      r"jwt\.decode\(\s*[\w.\[\]\"']+\s*,\s*[\w.\[\]\"']+\s*\)", "medium", "CWE-347", "auth", "jwt",
      "Without algorithms=, older PyJWT versions accept the algorithm named in the token header (algorithm confusion).",
      "Always pass algorithms=[...] that match the key type.", "jwt.decode(token, key, algorithms=['RS256'])", confidence="tentative"),
    R("jwt-hardcoded-key", "JWT signing key written in the source", PY + JS + GO + JAVA,
      r"(?:jwt\.(?:sign|encode)\([^,\n]+,\s*|signWith\([^,\n]*,\s*|setSigningKey\(\s*|\[\]byte\(\s*)[\"'][^\"'\n]{1,64}[\"']", "high", "CWE-798", "auth", "jwt",
      "Everyone with the code, the repository history or a leaked build can mint valid tokens.",
      "Load the key from a secret manager or environment at runtime and rotate it now.",
      "jwt.sign(payload, process.env.JWT_PRIVATE_KEY, { algorithm: 'RS256', expiresIn: '15m' })",
      unless_near=r"process\.env|os\.environ|getenv|config\.|settings\."),
    R("jwt-java-unsigned-parse", "jjwt parseClaimsJwt() accepts unsigned tokens", JAVA,
      r"\.parseClaimsJwt\(", "high", "CWE-347", "auth", "jwt",
      "parseClaimsJwt parses tokens without a signature.", "Use parseClaimsJws (or parseSignedClaims) with a verification key.",
      "Jwts.parser().verifyWith(key).build().parseSignedClaims(token)"),
    # ---------------------------------------------------------------- sessions, cookies, CSRF, debug
    R("session-hardcoded-secret", "Session secret hard-coded or a tutorial default", JS + PY,
      r"(?:session\(\s*\{[^}]*secret\s*:\s*|SECRET_KEY\s*=\s*|app\.secret_key\s*=\s*|secret_key\s*=\s*)[\"'](?:keyboard cat|secret|changeme|change-me|dev|development|django-insecure[^\"']*|[^\"'\n]{1,15})[\"']",
      "high", "CWE-798", "auth", "session", "Known or short session secrets let attackers forge or tamper with sessions.",
      "Generate a random 32+ byte secret per environment and load it from the environment or a secret manager.",
      "app.config['SECRET_KEY'] = os.environ['SECRET_KEY']", flags=re.I | re.S),
    R("named-signing-key", "Signing secret hard-coded in a named variable", PY + JS + GO + JAVA,
      # Long, word-like secrets in custom names (SESSION_SECRET = "acme-shop-dev-signing-key-2024") that the rules above
      # miss. Short SECRET_KEY values are left to session-hardcoded-secret; env-var *names* ("JWT_SECRET") are not values.
      r"(?<![\w.])(?!secret_key\b)[A-Za-z_]*(?:secret|signing_?key|jwt_?key|hmac_?key|token_?key)[A-Za-z_]*(?<!name)(?<!path)(?<!file)(?<!url)(?<!id)(?<!arn)(?<!ref)(?<!env)(?<!header)(?<!field)(?<!type)\s*(?::=|=|:)\s*"
      r"[\"'](?!(?-i:[A-Z0-9_]+)[\"'])(?=[^\"'\n]*[A-Za-z])[^\"'\n\s]{16,128}[\"']",
      "high", "CWE-798", "auth", "session",
      "A signing secret in the source is known to everyone with the code or its history, who can then forge sessions or tokens.",
      "Load the secret from the environment or a secret manager at runtime, and rotate the exposed value.",
      "SESSION_SECRET = os.environ['SESSION_SECRET']",
      unless_near=r"process\.env|os\.environ|getenv|example|placeholder|your[-_ ]"),
    R("cookie-flags-disabled", "Session cookie protection explicitly disabled", PY + JS,
      r"SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|httpOnly\s*:\s*false|(?<![\w.])secure\s*:\s*false",
      "medium", "CWE-1004", "auth", "session", "Cookies become readable by scripts or are sent over plain HTTP.",
      "Set HttpOnly, Secure and SameSite=Lax (or Strict) on session cookies.",
      "cookie: { httpOnly: true, secure: true, sameSite: 'lax' }", requires=r"cookie|session", confidence="tentative"),
    R("csrf-disabled", "CSRF protection disabled", PY + JAVA + JS,
      r"@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|csrf\(\)\s*\.disable\(\)|csrf\s*\(\s*\w*\s*->\s*\w*\.disable\(\)\)|csrf\s*:\s*false",
      "medium", "CWE-352", "access", "csrf", "Cookie-authenticated state changes can be triggered from any website.",
      "Keep the framework's CSRF middleware on; exempt only token-authenticated APIs that never use cookies.",
      "# Django: remove @csrf_exempt and send the X-CSRFToken header from the client"),
    R("debug-enabled", "Debug mode enabled in application code", PY + JS,
      r"app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b", "medium", "CWE-489", "config", "debug",
      "Debug pages leak source and configuration; the Werkzeug debugger allows code execution.",
      "Drive debug from the environment and keep it off in production.", "DEBUG = os.environ.get('DEBUG') == '1'",
      flags=re.I | re.M, unless_near=r"environ|getenv"),
    # ---------------------------------------------------------------- authentication & authorization logic
    R("auth-skip-by-path-substring", "Authentication middleware skipped by a URL substring test", JS + PY,
      r"(?:req\.(?:url|originalUrl|path)|request\.(?:url|path|full_path))\s*\.?\s*(?:includes|indexOf|startswith|startsWith|endsWith|endswith|__contains__)\(\s*[\"'][^\"']*(?:public|login|auth|health|static|signup|register|webhook)",
      "high", "CWE-863", "access", "authz",
      "Requests can carry the allowed substring in an unexpected place (a query string, a trailing segment, an encoded slash) and skip authentication.",
      "Exempt routes by mounting them on a separate router before the auth middleware, or compare the parsed, normalised path exactly.",
      "app.use('/public', publicRouter);\napp.use(requireAuth);  // everything mounted after this is protected"),
    R("authz-client-supplied-role", "Authorization decided from a role or admin flag sent by the client", PY + JS + PHP,
      r"(?:req\.(?:body|query|headers|cookies)\.|request\.(?:args|form|json|headers|cookies|values)(?:\.get\(\s*|\[)\s*[\"']?|\$_(?:GET|POST|REQUEST|COOKIE)\[\s*[\"'])(?:is_?admin|isAdmin|role|user_?role|userRole|admin|permissions?|access_?level)\b",
      "high", "CWE-807", "access", "authz", "Users grant themselves privileges by editing a request field.",
      "Derive roles from the server-side session or a verified token, never from request input.",
      "if 'admin' not in current_user.roles: abort(403)"),
    R("authz-client-storage", "Authorization state read from browser storage", JS,
      r"(?:localStorage|sessionStorage)\.getItem\(\s*[\"'](?:role|isAdmin|is_admin|userRole|admin|permissions|accessLevel)[\"']",
      "medium", "CWE-602", "access", "authz",
      "Client-side role checks only hide buttons; anyone can edit storage. Safe only if the server enforces the same rule.",
      "Treat client checks as UX; enforce every permission on the server for every request.", confidence="tentative"),
    R("plaintext-password-compare", "Passwords compared or stored in plain text", PY + JS + PHP,
      r"\.password\s*(?:==|===)\s*(?:req\.body|request\.(?:form|json|args)|\$_POST|password\b)|password\s*(?:==|===)\s*(?:user|row|account)\.password",
      "high", "CWE-256", "crypto", "crypto", "A database leak exposes every password directly.",
      "Store a slow salted hash (argon2id, bcrypt, scrypt) and compare with the library's verify function.",
      "ph = PasswordHasher(); ph.verify(user.password_hash, supplied)"),
    R("predictable-reset-token", "Password-reset or verification token derived from time or uuid1", PY + JS,
      r"(?:reset|verify|verification|confirm|invite|magic)\w*\s*[:=]\s*(?:str\()?\s*(?:uuid\.uuid1\(\)|time\.time\(\)|Date\.now\(\)|new Date\(\)\.getTime\(\))",
      "high", "CWE-640", "auth", "auth", "Attackers predict reset tokens and take over accounts.",
      "Use secrets.token_urlsafe(32) / crypto.randomBytes(32), store only a hash, expire it after minutes and use it once.",
      "token = secrets.token_urlsafe(32)"),
    R("ratelimit-spoofable-key", "Rate limit keyed on a client-controlled header", JS + PY,
      r"keyGenerator\s*:[^\n]*x-forwarded-for|key_func\s*=\s*lambda[^\n]*X-Forwarded-For|app\.set\(\s*[\"']trust proxy[\"']\s*,\s*true\s*\)",
      "high", "CWE-290", "design", "ratelimit",
      "Rotating X-Forwarded-For gives every request a fresh budget, so login and OTP limits stop working.",
      "Trust forwarding headers only from your own proxies (Express: app.set('trust proxy', 1); Flask: ProxyFix(x_for=1)) and key "
      "limits on the resulting address plus the account.", "app.set('trust proxy', 1)  // exactly one proxy in front"),
    R("mass-assignment", "Request body bound directly to a model", PY + JS + RB,
      r"\.(?:create|update|findByIdAndUpdate|findOneAndUpdate|updateOne|insert|build)\(\s*(?:[^,()]+,\s*)?req\.body\s*[,)]|Object\.assign\(\s*\w+\s*,\s*req\.body\s*\)|\w+\(\s*\*\*\s*request\.(?:json|form|get_json\(\))|fields\s*=\s*[\"']__all__[\"']|params\.permit!",
      "high", "CWE-915", "design", "mass_assignment", "Clients set fields they should not (role, owner, balance, verified).",
      "Copy an explicit allow-list of fields from the request into the model (DTO / schema with only the editable fields).",
      "const { name, email } = req.body; await User.update({ name, email }, { where: { id: req.user.id } });"),
    # ---------------------------------------------------------------- crypto & transport
    R("weak-password-hash", "Password hashed with a fast general-purpose hash", PY + JS + PHP + JAVA,
      r"(?:hashlib\.(?:md5|sha1|sha256|sha512)\(|createHash\(\s*[\"'](?:md5|sha1|sha256|sha512)[\"']\s*\)\s*\.update\(|\bmd5\(|\bsha1\(|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-1|SHA-256)\"\s*\))[^\n]{0,80}pass(?:word|wd)?",
      "high", "CWE-916", "crypto", "crypto", "Fast hashes are brute-forced at billions of guesses per second after a leak.",
      "Use argon2id, bcrypt (cost 12+) or scrypt via a maintained library.", "bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))"),
    R("bcrypt-low-cost", "bcrypt cost factor below 10", PY + JS,
      r"gensalt\(\s*(?:rounds\s*=\s*)?[1-9]\s*\)|bcrypt\.hash(?:Sync)?\([^,\n]+,\s*[1-9]\s*\)", "medium", "CWE-916", "crypto", "crypto",
      "Low cost factors make offline cracking cheap.", "Use a cost of 12 or more.", "await bcrypt.hash(password, 12)"),
    R("ecb-mode", "Block cipher in ECB mode", ALL,
      r"AES\.MODE_ECB|modes\.ECB\(|[\"']aes-\d+-ecb[\"']|AES/ECB|CipherMode\.ECB", "medium", "CWE-327", "crypto", "crypto",
      "ECB leaks patterns in the plaintext and allows block cut-and-paste.", "Use an AEAD mode: AES-GCM or ChaCha20-Poly1305 with a random nonce.",
      "AESGCM(key).encrypt(os.urandom(12), data, aad)"),
    R("static-iv", "Fixed IV or nonce", PY + JS + JAVA,
      r"(?:\biv|nonce)\s*=\s*b?[\"'][^\"'\n]{8,}[\"']|createCipheriv\([^,\n]+,[^,\n]+,\s*[\"']|new IvParameterSpec\(\s*\"", "medium", "CWE-329", "crypto", "crypto",
      "Reusing an IV/nonce breaks confidentiality (and integrity for GCM).", "Generate a fresh random IV/nonce per encryption and store it with the ciphertext."),
    R("insecure-random-secret", "Non-cryptographic random used for a secret value", PY + JS + JAVA,
      r"(?:token|secret|password|passwd|otp|nonce|salt|api_?key|reset|session_?id|code)\w*\s*[:=][^\n]{0,60}(?:random\.(?:random|randint|choice|choices|getrandbits|sample)\(|Math\.random\(\)|new Random\()",
      "high", "CWE-338", "crypto", "crypto", "Values from a seeded PRNG can be predicted.",
      "Use the secrets module (Python), crypto.randomBytes / crypto.randomInt (Node) or SecureRandom (Java).",
      "otp = f'{secrets.randbelow(10**6):06d}'"),
    R("timing-unsafe-compare", "Secret compared with == (timing side channel)", PY + JS,
      r"\b(?:signature|sig|hmac|digest|api_?key|apiKey|token|secret|webhook_?secret)\w*\s*(?:==|===|!=|!==)\s*(?!None\b|null\b|undefined\b|[\"']{2}|[\"']\s*\)|\d)[\w.\[\]\"']+",
      "low", "CWE-208", "crypto", "crypto", "Byte-by-byte comparison leaks how much of a guessed value is right.",
      "Use hmac.compare_digest (Python) or crypto.timingSafeEqual (Node).", "hmac.compare_digest(expected, supplied)",
      confidence="tentative", unless_near=r"compare_digest|timingSafeEqual"),
    R("tls-verification-disabled", "TLS certificate verification disabled", ALL,
      r"(?:requests|httpx|session|client)\.\w+\([^)\n]*verify\s*=\s*False|verify\s*=\s*False\s*\)|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|InsecureSkipVerify\s*:\s*true|ServerCertificateValidationCallback\s*=",
      "high", "CWE-295", "crypto", "tls", "Anyone on the network path can read and modify the traffic.", "Remove the override; trust a private CA by configuring it, not by disabling checks."),
    # ---------------------------------------------------------------- injection
    R("sql-template-literal", "SQL built with a template literal or concatenation", JS,
      r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(?:`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|[\"'][^\"'\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"'\n]*[\"']\s*\+)",
      "high", "CWE-89", "injection", "sqli", "Input becomes SQL code.", "Use placeholders: db.query('SELECT * FROM t WHERE id = $1', [id]).",
      "await pool.query('SELECT * FROM users WHERE email = $1', [email])", flags=re.I | re.S),
    R("sql-python-format", "SQL built with f-strings, % or .format()", PY,
      r"\.(?:execute|executemany|raw|text)\(\s*(?:f\"[^\"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"\n]*\{|f'[^'\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\n]*\{|"
      r"\"[^\"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"\n]*\"\s*(?:%|\.format\(|\+)|'[^'\n]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\n]*'\s*(?:%|\.format\(|\+))",
      "high", "CWE-89", "injection", "sqli", "Input becomes SQL code.", "Pass parameters separately: cur.execute('SELECT ... WHERE id = %s', (user_id,)).",
      "cur.execute('SELECT * FROM users WHERE email = %s', (email,))"),
    R("sql-java-concat", "SQL built by string concatenation", JAVA + CS,
      r"(?:executeQuery|executeUpdate|prepareStatement|createQuery|createNativeQuery|SqlCommand)\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+",
      "high", "CWE-89", "injection", "sqli", "Input becomes SQL code.", "Use PreparedStatement with ? placeholders / parameterised SqlCommand.",
      "ps = conn.prepareStatement(\"SELECT * FROM users WHERE id = ?\"); ps.setLong(1, id);"),
    R("sql-go-sprintf", "SQL built with fmt.Sprintf", GO,
      r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext)\(\s*(?:ctx\s*,\s*)?fmt\.Sprintf\(", "high", "CWE-89", "injection", "sqli",
      "Input becomes SQL code.", "Use placeholders: db.Query(\"SELECT ... WHERE id = $1\", id)."),
    R("sql-php-superglobal", "Request data concatenated into SQL", PHP,
      r"(?:mysqli_query|->query|->exec|mysql_query)\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)", "critical", "CWE-89", "injection", "sqli",
      "Direct SQL injection from request parameters.", "Use PDO prepared statements with bound parameters."),
    R("command-injection", "Shell command built from variables", PY + JS,
      r"os\.system\(\s*(?:f[\"']|[^)\n]*\+)|subprocess\.\w+\([^)\n]*shell\s*=\s*True|(?:exec|execSync)\(\s*`[^`]*\$\{|child_process\.exec\([^)\n]*\+",
      "high", "CWE-78", "injection", "cmdi", "Shell metacharacters in the data run extra commands.",
      "Pass an argument list without a shell: subprocess.run(['convert', path], check=True) / execFile('convert', [path]).",
      "subprocess.run(['git', 'clone', '--', url], check=True)"),
    R("eval-request", "Request data evaluated as code", PY + JS + PHP,
      r"\b(?:eval|exec|Function)\(\s*(?:req\.(?:body|query|params)|request\.(?:args|form|json|data|values)|\$_(?:GET|POST|REQUEST))",
      "critical", "CWE-94", "injection", "code", "Remote code execution.", "Never evaluate input; parse it (json.loads / JSON.parse) or map it to fixed operations."),
    R("ssti", "Template rendered from request data", PY + JS,
      r"render_template_string\([^)\n]*(?:request\.|f[\"'])|Template\(\s*request\.|ejs\.render\(\s*req\.|nunjucks\.renderString\(\s*req\.|Handlebars\.compile\(\s*req\.",
      "high", "CWE-1336", "injection", "ssti", "Template injection runs code on the server.", "Render fixed templates and pass input only as context variables."),
    R("unsafe-deserialization", "Deserialization of untrusted data", PY + JAVA + PHP + CS + JS,
      r"pickle\.loads?\(|yaml\.load\((?![^)]*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)|jsonpickle\.decode\(|new ObjectInputStream\(|unserialize\(\s*\$_|BinaryFormatter\(\)|unserialize\(\s*req\.|marshal\.loads\(",
      "high", "CWE-502", "integrity", "deserialization", "Crafted payloads execute code during deserialization.",
      "Use data-only formats (JSON) or yaml.safe_load; never unpickle data that crossed a trust boundary.", "data = yaml.safe_load(stream)"),
    R("xxe-parser", "XML parser with external entities enabled", PY + JS + JAVA,
      r"resolve_entities\s*=\s*True|noent\s*:\s*true|XMLInputFactory\.SUPPORT_DTD\s*,\s*true|setExpandEntityReferences\(\s*true", "high", "CWE-611", "injection", "xxe",
      "External entities read local files and reach internal hosts.", "Disable DTDs and external entities; in Python prefer defusedxml."),
    R("path-from-request", "File path built from request data", PY + JS + PHP,
      r"(?:open|send_file|send_from_directory|FileResponse)\([^)\n]*request\.(?:args|form|values|json|files)|res\.(?:sendFile|download)\((?![^)\n]*basename\()[^)\n]*req\.(?:query|params|body)|fs\.(?:readFile|readFileSync|createReadStream|writeFile)\w*\((?![^)\n]*basename\()[^)\n]*req\.(?:query|params|body)|(?:include|require|file_get_contents|fopen)\s*\(?\s*\$_(?:GET|POST|REQUEST)",
      "high", "CWE-22", "access", "path", "../ sequences read or write files outside the intended directory.",
      "Map identifiers to files server-side, or resolve the path and check it stays inside a base directory.",
      "p = (BASE / name).resolve()\nif BASE not in p.parents: abort(400)"),
    R("ssrf-request-url", "Outbound request to a URL taken from the request", PY + JS,
      r"(?:requests|httpx)\.(?:get|post|put|request)\(\s*request\.(?:args|form|json|values)|(?:axios(?:\.get|\.post)?|fetch|got|request)\(\s*req\.(?:query|body|params)",
      "high", "CWE-918", "access", "ssrf", "The server fetches internal services or cloud metadata for the attacker.",
      "Allow-list destinations, resolve and block private and link-local addresses, and disable redirects."),
    R("open-redirect", "Redirect to a URL taken from the request", PY + JS + PHP,
      r"redirect\(\s*request\.(?:args|form|values)|res\.redirect\(\s*(?:\d+\s*,\s*)?req\.(?:query|body|params)|header\(\s*[\"']Location:\s*[\"']\s*\.\s*\$_(?:GET|POST)",
      "medium", "CWE-601", "access", "redirect", "Trusted-domain phishing links and OAuth token theft.", "Redirect only to relative paths or an allow-list."),
    R("xss-unsafe-html", "Unescaped HTML from variables", JS + PY,
      r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!DOMPurify|sanitize)|\.innerHTML\s*=\s*(?![\"'`]|DOMPurify|sanitize)[\w$]|mark_safe\(\s*(?![\"'])|Markup\(\s*f[\"']|\.html\(\s*(?:req|data|response|res)\.",
      "medium", "CWE-79", "injection", "xss", "Script in the data runs in users' browsers.", "Render text with the framework's escaping, or sanitise HTML with DOMPurify first.",
      "<div>{comment.text}</div>  // React escapes by default", confidence="tentative"),
    R("upload-unsafe-filename", "Uploaded file saved under the client's filename", PY + JS,
      r"\.save\(\s*os\.path\.join\([^)\n]*\.filename\s*\)|\.save\([^)\n]*\.filename\s*\)|path\.join\([^)\n]*\.originalname\s*\)", "high", "CWE-434", "design", "upload",
      "A filename like ../../app.py or shell.php overwrites code or plants executable files.",
      "Generate the stored name yourself (uuid + allow-listed extension) or use werkzeug.utils.secure_filename; store outside the web root.",
      "name = f\"{uuid4().hex}.{ext}\" if ext in {'png', 'jpg'} else abort(400)", unless_near=r"secure_filename"),
    R("upload-no-filter", "multer upload without a file filter or size limit", JS,
      r"multer\(\s*\{", "medium", "CWE-434", "design", "upload", "Any file type and size is accepted.",
      "Add fileFilter (allow-listed MIME types checked against content) and limits: { fileSize }.",
      "multer({ storage, limits: { fileSize: 5e6 }, fileFilter: (req, f, cb) => cb(null, ['image/png'].includes(f.mimetype)) })",
      unless=r"fileFilter"),
    R("cors-any-origin-with-credentials-py", "CORS allows every origin together with credentials", PY,
      r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|CORS\(\s*app\s*,[^)]*supports_credentials\s*=\s*True(?![^)]*origins)", "high", "CWE-942", "access", "cors",
      "With credentials enabled, Starlette and Flask-CORS echo the caller's origin, so any website reads logged-in users' data.",
      "List exact origins: CORSMiddleware(allow_origins=['https://app.example.com'], allow_credentials=True).",
      requires=r"allow_credentials\s*=\s*True|supports_credentials\s*=\s*True"),
    R("cors-any-origin-with-credentials-js", "CORS reflects any origin together with credentials", JS,
      r"cors\(\s*\{[^}]*origin\s*:\s*(?:true|[\"']\*[\"']|\(\s*\w*\s*,\s*\w+\s*\)\s*=>\s*\w+\(\s*null\s*,\s*true\s*\))[^}]*credentials\s*:\s*true|Access-Control-Allow-Origin[\"']\s*,\s*req\.headers\.origin",
      "high", "CWE-942", "access", "cors", "Any website can read logged-in users' responses.",
      "Use an allow-list: cors({ origin: ['https://app.example.com'], credentials: true }).", flags=re.I | re.S),
    # ---------------------------------------------------------------- AI / LLM application code
    R("llm-output-eval", "Model output executed as code", PY + JS,
      r"\b(?:eval|exec)\(\s*[\w.\[\]\"']*(?:completion|response|output|choices|generated|llm|answer|result\.content|message\.content)",
      "critical", "CWE-94", "llm05", "llm", "A prompt injection becomes remote code execution.",
      "Never execute model output. Have the model choose from fixed operations, or run generated code in an isolated sandbox with no secrets."),
    R("llm-output-shell", "Model output passed to a shell", PY + JS,
      r"(?:subprocess\.\w+|os\.system|exec|execSync)\([^)\n]*(?:completion|llm_output|generated|response\.content|message\.content|tool_input)",
      "high", "CWE-78", "llm05", "llm", "Prompt injection runs commands on the server.", "Map model decisions onto an allow-list of commands with validated arguments."),
    R("llm-generated-sql", "Model-generated SQL executed directly", PY + JS,
      r"\.(?:execute|query|raw|run)\(\s*[\w.\[\]\"']*(?:generated_sql|sql_query|llm_sql|completion|response\.content|message\.content|output\.text)",
      "high", "CWE-89", "llm05", "llm", "Users (or injected documents) steer the model into reading or changing data they should not.",
      "Run model SQL through a read-only role scoped to the user's rows, parse and allow-list statements, and cap results."),
    R("llm-dangerous-agent-tools", "LLM agent given code, shell or unrestricted SQL tools", PY + JS,
      r"allow_dangerous_code\s*=\s*True|allow_dangerous_requests\s*=\s*True|PythonREPLTool\(|ShellTool\(|create_pandas_dataframe_agent\(|create_python_agent\(|SQLDatabaseChain\.from_llm\(|create_sql_agent\(|BashProcess\(",
      "high", "CWE-250", "llm06", "llm", "Any successful prompt injection gets the tool's full power (code execution, arbitrary queries).",
      "Give agents narrow, purpose-built tools with argument validation, require confirmation for side effects, and run them as the requesting user."),
    R("llm-user-input-in-system-prompt", "User input interpolated into the system prompt", PY + JS,
      r"[\"']role[\"']\s*:\s*[\"']system[\"']\s*,\s*[\"']content[\"']\s*:\s*f[\"'][^\"']*\{|role\s*:\s*[\"']system[\"']\s*,\s*content\s*:\s*`[^`]*\$\{\s*(?:req|request|user|input|body)",
      "medium", "CWE-1427", "llm01", "llm", "Text in the system role carries the highest authority; user input there overrides your instructions.",
      "Keep the system prompt static; pass user input only in user messages and delimit retrieved content as data.", confidence="tentative"),
    R("llm-output-as-html", "Model output rendered as HTML", JS,
      r"(?:dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*|\.innerHTML\s*=\s*)[\w.]*(?:completion|response|answer|reply|output|message|content|markdown)",
      "high", "CWE-79", "llm05", "llm", "Prompt injection becomes XSS in your users' browsers (and data exfiltration through image URLs).",
      "Render model output as text or through a sanitising markdown renderer (DOMPurify, rehype-sanitize) with external images blocked."),
    R("llm-key-in-browser", "LLM SDK configured to run in the browser with an API key", JS,
      r"dangerouslyAllowBrowser\s*:\s*true", "high", "CWE-522", "llm02", "llm", "Every visitor can read the API key from the bundle and spend on your account.",
      "Call the model from your server and give the browser your own session-checked endpoint."),
    R("llm-model-chooses-function", "Model output selects which function runs", PY + JS,
      r"(?:getattr\(\s*\w+\s*,\s*|globals\(\)\[\s*|tools?\[\s*)[\w.\[\]\"']*(?:tool_call|function_call|function\.name|\.name\b)",
      "medium", "CWE-470", "llm06", "llm", "Injected instructions can reach functions you never meant to expose.",
      "Dispatch through an explicit allow-list mapping of tool names to handlers and authorize each call as the user.", confidence="tentative"),
    R("rag-no-tenant-filter", "Retrieval without a per-user or per-tenant filter", PY + JS,
      r"\.(?:similarity_search|similarity_search_with_score|max_marginal_relevance_search|as_retriever|query)\((?![^)\n]*(?:filter|where|namespace|tenant|user))[^)\n]*\)",
      "low", "CWE-639", "llm02", "llm", "One user's question can retrieve another user's documents.",
      "Filter every retrieval by the requesting user's tenant/ACL in the vector store query itself.",
      requires=r"vectorstore|vector_store|Chroma|Pinecone|FAISS|Weaviate|Qdrant|pgvector|embedding", confidence="tentative"),
]
RULE_BY_ID = {r.id: r for r in RULES}
_COMPILED = {r.id: (re.compile(r.pattern, r.flags), re.compile(r.requires, re.I) if r.requires else None,
                    re.compile(r.unless, re.I) if r.unless else None, re.compile(r.unless_near, re.I) if r.unless_near else None)
             for r in RULES}


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(path: str, text: str, rules: Optional[Iterable[Rule]] = None) -> List[Dict]:
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    out: List[Dict] = []
    lines = None
    is_test = bool(TEST_PATH.search(path))
    for rule in rules or RULES:
        if ext not in rule.langs:
            continue
        rx, req, unless, near = _COMPILED.get(rule.id) or (re.compile(rule.pattern, rule.flags), None, None, None)
        if req and not req.search(text):
            continue
        if unless and unless.search(text):
            continue
        seen_lines = set()
        for m in rx.finditer(text):
            line = _line_of(text, m.start())
            if line in seen_lines:
                continue
            if lines is None:
                lines = text.splitlines()
            src = lines[line - 1] if line - 1 < len(lines) else ""
            if COMMENT_LINE.match(src) or SUPPRESS.search(src):
                continue
            if near and near.search("\n".join(lines[max(0, line - 2):line + 1])):
                continue
            seen_lines.add(line)
            out.append(finding(rule, path, line, src.strip()[:300], is_test,
                               end_line=_line_of(text, m.end())))
            if len(seen_lines) >= 20:
                break
    return out


def finding(rule: Rule, path: str, line: int, code: str, is_test: bool = False, end_line: Optional[int] = None,
            extra: Optional[Dict] = None) -> Dict:
    f = {"engine": "rules", "rule": rule.id, "check_id": f"SAST-{rule.id.upper()}", "title": rule.title,
         "severity": rule.severity, "status": "potential", "confidence": "tentative" if is_test else rule.confidence,
         "cwe": rule.cwe, "owasp": OWASP.get(rule.category, "A06"), "vclass": rule.vclass, "file": path, "line": line,
         "end_line": end_line or line, "code": code, "description": rule.why, "impact": rule.why, "remediation": rule.fix,
         "secure_example": rule.example, "ai_pattern": rule.ai_pattern, "test_code": is_test,
         "references": rule.refs or [f"https://cwe.mitre.org/data/definitions/{rule.cwe.split('-')[-1]}.html"]}
    if extra:
        f.update(extra)
    return f


# ---------------------------------------------------------------- structural rules
# Guard vocabulary lives in guards.py, shared with the program model's AST guard detection.
from .guards import AUTH_MW, OWNERSHIP, PY_AUTH  # noqa: E402,F401

EXPRESS_ROUTE = re.compile(r"^\s*(?:app|router|\w+Router)\.(get|post|put|patch|delete)\(\s*([\"'`])([^\"'`]+)\2\s*,([^\n]*)", re.M)
PY_ROUTE = re.compile(r"^([ 	]*)@(?:\w+)\.(get|post|put|patch|delete|route)\(\s*[\"']([^\"']+)[\"']([^\n]*)\)\s*\n((?:\1@[^\n]*\n)*)\1(?:async\s+)?def\s+(\w+)\(([^)]*)\)", re.M)
ID_PARAM = re.compile(r"(?:^|[/:{<])(?:int:|uuid:)?(\w*(?:id|Id|ID|_id|slug|uuid))[}>]?(?:/|$)")


# Pages a shop or a product site shows to everyone. Reading them without signing in is normal, so a GET route for one is
# not reported for lacking its siblings' sign-in check; changing them still is.
CATALOGUE = re.compile(r"(?:^|/)(?:products?|catalog(?:ue)?s?|categor(?:y|ies)|pricing|plans|faqs?|about|contact|terms|privacy|version)(?:/|$|\?)", re.I)


def structural(path: str, text: str) -> List[Dict]:
    ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    out: List[Dict] = []
    is_test = bool(TEST_PATH.search(path))
    if ext in JS:
        routes = [(m.group(1), m.group(3), m.group(4), _line_of(text, m.start())) for m in EXPRESS_ROUTE.finditer(text)]
        guarded = [r for r in routes if AUTH_MW.search(r[2].split("=>")[0].split("function")[0])]
        global_guard = re.search(r"(?:app|router)\.use\(\s*(?:[\"'][^\"']*[\"']\s*,\s*)?" + AUTH_MW.pattern, text)
        if routes and len(guarded) >= 2 and not global_guard:
            for verb, rpath, rest, line in routes:
                if (verb, rpath, rest, line) in guarded or re.search(r"login|signin|signup|register|health|public|webhook|callback|logout|reset|forgot|status|metrics", rpath, re.I) \
                        or (verb == "get" and CATALOGUE.search(rpath)):
                    continue
                out.append(finding(MISSING_AUTH, path, line, f"{verb.upper()} {rpath}", is_test,
                                   extra={"description": f"{len(guarded)} other routes in this file use authentication middleware; "
                                                         f"{verb.upper()} {rpath} does not."}))
        for verb, rpath, rest, line in routes:
            pm = re.search(r":(\w*(?:id|Id|ID))\b", rpath)
            if not pm:
                continue
            body = "\n".join(text.splitlines()[line - 1:line + 25])
            if re.search(r"(?:findById|findByPk|findOne|findUnique|get|select|where)\w*\([^)]*req\.params\." + pm.group(1), body) and not OWNERSHIP.search(body):
                out.append(finding(BOLA_RULE, path, line, f"{verb.upper()} {rpath}", is_test,
                                   extra={"description": f"The handler loads the object named by :{pm.group(1)} and never compares it "
                                                         "with the signed-in user or a permission."}))
    elif ext in PY:
        decorated = [(m.group(2), m.group(3), m.group(4) + m.group(5), m.group(6), m.group(7), _line_of(text, m.start()), m.group(1))
                     for m in PY_ROUTE.finditer(text)]
        guarded = [d for d in decorated if PY_AUTH.search(d[2] + d[4])]
        app_guard = re.search(r"dependencies\s*=\s*\[[^\]]*Depends\(|before_request", text)
        if decorated and len(guarded) >= 2 and not app_guard:
            for d in decorated:
                if d in guarded or re.search(r"login|signin|signup|register|health|public|webhook|callback|logout|reset|forgot|status|metrics|docs|openapi", d[1], re.I) \
                        or (d[0] in ("get", "route") and "methods" not in d[2] and CATALOGUE.search(d[1])):
                    continue
                out.append(finding(MISSING_AUTH, path, d[5], f"{d[0].upper()} {d[1]} → {d[3]}()", is_test,
                                   extra={"description": f"{len(guarded)} other routes in this file require authentication; "
                                                         f"{d[1]} ({d[3]}) does not."}))
        for d in decorated:
            pm = ID_PARAM.search(d[1])
            if not pm or not (d in guarded or app_guard):
                continue  # unauthenticated routes are reported above; BOLA needs an authenticated route
            lines = text.splitlines()
            start = d[5]
            body_lines: List[str] = []
            seen_def = False
            for ln in lines[start:start + 60]:  # this function only: stop at the next top-level statement after its def
                top = ln.strip() and len(ln) - len(ln.lstrip()) <= len(d[6])
                if seen_def and top:
                    break
                seen_def = seen_def or ln.lstrip().startswith(("def ", "async def "))
                body_lines.append(ln)
            body = "\n".join(body_lines)
            name = pm.group(1)
            if re.search(r"(?:\.get|get_object_or_404|filter_by|filter|query|execute|find_one|get_or_404)\([^)\n]*\b" + re.escape(name) + r"\b", body) \
                    and not OWNERSHIP.search(body.replace(d[4], "")):
                out.append(finding(BOLA_RULE, path, d[5], f"{d[0].upper()} {d[1]} → {d[3]}()", is_test,
                                   extra={"description": f"{d[3]}() loads an object by '{name}' from the URL and never compares it with "
                                                         "the signed-in user, a tenant or a permission."}))
    return out


MISSING_AUTH = Rule("route-missing-auth", "Route without the authentication its sibling routes use", JS + PY, "", "high", "CWE-306",
                    "access", "authz", "A route added or generated later skipped the auth dependency the rest of the file uses.",
                    "Attach the same auth middleware/dependency, or better, apply it once at the router level so new routes are protected by default.",
                    "router = APIRouter(dependencies=[Depends(get_current_user)])", confidence="tentative")
BOLA_RULE = Rule("object-without-ownership-check", "Object loaded by a client-supplied id without an ownership check", JS + PY, "", "high",
                 "CWE-639", "access", "bola", "Any signed-in user can read or change other users' records by changing the id (BOLA/IDOR).",
                 "Scope the query to the user: Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404().",
                 "order = db.get(Order, order_id)\nif order is None or order.user_id != current_user.id: raise HTTPException(404)",
                 confidence="tentative")


def scan(texts: Dict[str, str], custom_rules: Optional[List[Rule]] = None) -> List[Dict]:
    out: List[Dict] = []
    rules = RULES + list(custom_rules or [])
    for path, text in texts.items():
        if len(text) > 1_500_000:
            continue
        try:
            out += scan_text(path, text, rules)
            out += structural(path, text)
        except re.error:
            continue
    return out


def custom_rule(d: Dict) -> Rule:
    """A customer-defined rule (Professional+): validated regex, languages, severity and message."""
    pattern = str(d.get("pattern") or "")
    re.compile(pattern)  # raises re.error for invalid patterns
    if len(pattern) > 500:
        raise ValueError("pattern too long")
    langs = tuple(e for e in (d.get("extensions") or list(ALL)) if isinstance(e, str) and e.startswith(".") and len(e) <= 8)
    sev = d.get("severity") if d.get("severity") in ("critical", "high", "medium", "low", "info") else "medium"
    rid = re.sub(r"[^a-z0-9-]", "-", str(d.get("id") or "custom").lower())[:40]
    return Rule(f"custom-{rid}", str(d.get("title") or "Custom rule match")[:120], langs or ALL, pattern, sev,
                str(d.get("cwe") or "CWE-710")[:12], "design", "custom", str(d.get("message") or "")[:500],
                str(d.get("fix") or "")[:500], confidence="firm", ai_pattern=False)
