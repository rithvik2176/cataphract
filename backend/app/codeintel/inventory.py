"""Repository inventory: files, languages, frameworks, dependencies, configuration
and security-relevant pattern catalogs (auth, DB access, validation, middleware)."""
from __future__ import annotations

import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", "target", "vendor",
             ".next", ".nuxt", "coverage", ".tox", ".mypy_cache", ".pytest_cache", "bower_components", ".idea", ".vscode",
             "site-packages", ".gradle", "out", "bin", "obj"}
MAX_FILES = 20000
MAX_BYTES = 1_500_000

LANG_EXT = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".kt": "Kotlin", ".go": "Go", ".rb": "Ruby",
    ".php": "PHP", ".cs": "C#", ".rs": "Rust", ".scala": "Scala", ".swift": "Swift", ".c": "C", ".cpp": "C++",
    ".html": "HTML", ".vue": "Vue", ".svelte": "Svelte", ".sql": "SQL", ".sh": "Shell",
}
CODE_LANGS = {"Python", "JavaScript", "TypeScript", "Java", "Kotlin", "Go", "Ruby", "PHP", "C#", "Rust", "Scala", "Vue", "Svelte"}
CONFIG_NAMES = re.compile(
    r"(?:^|/)(?:Dockerfile|docker-compose[\w.-]*\.ya?ml|\.env(?:\.\w+)?|settings\.py|config\.py|wsgi\.py|asgi\.py|"
    r"application(?:-\w+)?\.(?:properties|ya?ml)|web\.config|nginx\.conf|\.htaccess|next\.config\.\w+|vite\.config\.\w+|"
    r"serverless\.ya?ml|app\.ya?ml|vercel\.json|netlify\.toml|Procfile|\.github/workflows/[\w.-]+\.ya?ml|"
    r"\.gitlab-ci\.yml|helm/.+\.ya?ml|k8s/.+\.ya?ml|terraform/.+\.tf|[\w.-]+\.tf)$", re.I)
MANIFESTS = {"requirements.txt": "PyPI", "pyproject.toml": "PyPI", "Pipfile": "PyPI", "setup.py": "PyPI",
             "package.json": "npm", "composer.json": "Packagist", "Gemfile": "RubyGems", "go.mod": "Go",
             "pom.xml": "Maven", "build.gradle": "Maven", "build.gradle.kts": "Maven", "Cargo.toml": "crates.io",
             "package-lock.json": "npm", "yarn.lock": "npm", "poetry.lock": "PyPI", "composer.lock": "Packagist"}

FRAMEWORKS = {
    "FastAPI": [r"\bfrom fastapi import|\bimport fastapi\b", r"^fastapi\b"],
    "Flask": [r"\bfrom flask import|\bimport flask\b", r"^flask\b"],
    "Django": [r"\bfrom django\b|\bimport django\b", r"^django\b"],
    "Starlette": [r"\bfrom starlette\b", r"^starlette\b"],
    "Express": [r"require\(['\"]express['\"]\)|from ['\"]express['\"]", r'"express"\s*:'],
    "Next.js": [r"from ['\"]next/", r'"next"\s*:'],
    "NestJS": [r"from ['\"]@nestjs/", r'"@nestjs/core"\s*:'],
    "Koa": [r"require\(['\"]koa['\"]\)", r'"koa"\s*:'],
    "Spring": [r"import org\.springframework", r"spring-boot"],
    "Laravel": [r"Illuminate\\", r'"laravel/framework"'],
    "Rails": [r"Rails\.application|< ApplicationController", r"^\s*gem ['\"]rails['\"]"],
    "Gin": [r"github\.com/gin-gonic/gin", r"gin-gonic/gin"],
    "ASP.NET": [r"using Microsoft\.AspNetCore", r"Microsoft\.AspNetCore"],
    "React": [r"from ['\"]react['\"]", r'"react"\s*:'],
    "Vue": [r"from ['\"]vue['\"]", r'"vue"\s*:'],
    "SQLAlchemy": [r"\bfrom sqlalchemy\b|\bimport sqlalchemy\b", r"^sqlalchemy\b"],
}

# Security-relevant pattern catalogs: category -> [(label, regex)]
CATALOGS: Dict[str, List[Tuple[str, re.Pattern]]] = {
    "authentication": [
        ("Flask-Login / login_required", re.compile(r"@login_required|flask_login")),
        ("FastAPI dependency auth", re.compile(r"Depends\(\s*(?:get_current_\w+|oauth2_scheme|\w*auth\w*)", re.I)),
        ("OAuth2 / JWT", re.compile(r"OAuth2PasswordBearer|jwt\.(?:encode|decode)|jsonwebtoken|PyJWT|jose\b", re.I)),
        ("Django auth", re.compile(r"django\.contrib\.auth|@permission_required|LoginRequiredMixin")),
        ("Passport.js", re.compile(r"passport\.(?:use|authenticate)")),
        ("Sessions", re.compile(r"express-session|SessionMiddleware|session\[['\"]|req\.session\b|flask\.session")),
        ("Spring Security", re.compile(r"@PreAuthorize|@Secured|SecurityFilterChain")),
        ("Password hashing", re.compile(r"bcrypt|argon2|scrypt|pbkdf2|passlib|werkzeug\.security", re.I)),
        ("Plain login form handler", re.compile(r"def login\b|['\"]/login['\"]")),
    ],
    "database": [
        ("sqlite3", re.compile(r"\bsqlite3\.connect")), ("psycopg", re.compile(r"\bpsycopg2?\b")),
        ("MySQL driver", re.compile(r"\bpymysql\b|mysql\.connector|require\(['\"]mysql2?['\"]\)")),
        ("SQLAlchemy", re.compile(r"\bsqlalchemy\b|session\.query\(|create_engine\(")),
        ("Django ORM", re.compile(r"\.objects\.(?:filter|get|raw|extra)\(")),
        ("Raw SQL execution", re.compile(r"\.(?:execute|executemany|executescript|raw|query)\(\s*(?:f?['\"`]|\w+)")),
        ("Mongo", re.compile(r"mongoose|MongoClient|pymongo")), ("Prisma/Sequelize/Knex/TypeORM", re.compile(r"PrismaClient|sequelize|knex\(|typeorm", re.I)),
    ],
    "input_validation": [
        ("Pydantic models", re.compile(r"class \w+\(BaseModel\)")), ("Marshmallow", re.compile(r"\bmarshmallow\b")),
        ("WTForms", re.compile(r"\bwtforms\b|FlaskForm")), ("Django forms", re.compile(r"forms\.Form|ModelForm")),
        ("Joi/Zod/Yup", re.compile(r"\bjoi\b|from ['\"]zod['\"]|\byup\b", re.I)), ("express-validator", re.compile(r"express-validator")),
        ("Bean validation", re.compile(r"@Valid\b|@NotNull|@Pattern")), ("Type coercion int()", re.compile(r"\bint\(request\.")),
    ],
    "security_middleware": [
        ("CORS middleware", re.compile(r"CORSMiddleware|flask_cors|require\(['\"]cors['\"]\)|CorsRegistry")),
        ("Helmet", re.compile(r"\bhelmet\(")), ("CSRF protection", re.compile(r"csurf|CSRFProtect|CsrfViewMiddleware|csrf_token|@csrf_exempt")),
        ("Trusted host", re.compile(r"TrustedHostMiddleware|ALLOWED_HOSTS")), ("HTTPS redirect / HSTS", re.compile(r"HTTPSRedirectMiddleware|SECURE_SSL_REDIRECT|SECURE_HSTS|Talisman|hsts", re.I)),
        ("Rate limiting", re.compile(r"slowapi|flask_limiter|express-rate-limit|RateLimit|throttle", re.I)),
        ("Security headers", re.compile(r"Content-Security-Policy|X-Frame-Options|X-Content-Type-Options", re.I)),
        ("Django SecurityMiddleware", re.compile(r"SecurityMiddleware")),
    ],
}


def iter_files(root: Path) -> Iterator[Path]:
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d in (".github",)]
        for f in filenames:
            p = Path(dirpath) / f
            try:
                if p.is_symlink() or p.stat().st_size > MAX_BYTES:
                    continue
            except OSError:
                continue
            yield p
            n += 1
            if n >= MAX_FILES:
                return


def read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def build(root: Path) -> Dict:
    files, langs, loc = [], Counter(), Counter()
    configs, manifests = [], []
    texts: Dict[str, str] = {}
    for p in iter_files(root):
        r = rel(root, p)
        lang = LANG_EXT.get(p.suffix.lower())
        files.append(r)
        if CONFIG_NAMES.search("/" + r):
            configs.append(r)
        if p.name in MANIFESTS:
            manifests.append({"path": r, "ecosystem": MANIFESTS[p.name]})
        if lang:
            t = read(p)
            langs[lang] += 1
            loc[lang] += t.count("\n") + 1
            if lang in CODE_LANGS:
                texts[r] = t
    deps = _dependencies(root, manifests)
    frameworks = _frameworks(texts, root, manifests)
    catalogs = defaultdict(list)
    for path, t in texts.items():
        for cat, pats in CATALOGS.items():
            for label, rx in pats:
                for m in rx.finditer(t):
                    line = t.count("\n", 0, m.start()) + 1
                    entry = next((e for e in catalogs[cat] if e["label"] == label), None)
                    if entry is None:
                        entry = {"label": label, "count": 0, "locations": []}
                        catalogs[cat].append(entry)
                    entry["count"] += 1
                    if len(entry["locations"]) < 8:
                        entry["locations"].append({"file": path, "line": line})
    tree = _tree(files)
    return {"file_count": len(files), "languages": [{"name": k, "files": v, "loc": loc[k]} for k, v in langs.most_common()],
            "frameworks": frameworks, "manifests": manifests, "dependencies": deps[:400], "config_files": configs[:200],
            "catalogs": dict(catalogs), "tree": tree, "_texts": texts}


def _tree(files: List[str]) -> List[Dict]:
    dirs = Counter()
    for f in files:
        parts = f.split("/")
        for i in range(1, min(len(parts), 3)):
            dirs["/".join(parts[:i])] += 1
    return [{"dir": d, "files": n} for d, n in sorted(dirs.items())][:150]


def _frameworks(texts: Dict[str, str], root: Path, manifests: List[Dict]) -> List[str]:
    manifest_text = "\n".join(read(root / m["path"]) for m in manifests)
    found = []
    blob = "\n".join(t[:20000] for t in list(texts.values())[:3000])
    for fw, (code_rx, man_rx) in FRAMEWORKS.items():
        if re.search(code_rx, blob, re.M) or re.search(man_rx, manifest_text, re.M | re.I):
            found.append(fw)
    return found


def _dependencies(root: Path, manifests: List[Dict]) -> List[Dict]:
    out = []
    for m in manifests:
        p, eco = root / m["path"], m["ecosystem"]
        t = read(p)
        try:
            if p.name == "requirements.txt":
                for l in t.splitlines():
                    mm = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(?:([=<>!~]=?)\s*([\w.*]+))?", l)
                    if mm and not l.strip().startswith(("#", "-")):
                        out.append({"name": mm.group(1), "version": mm.group(3) or "", "pinned": mm.group(2) == "==", "ecosystem": eco, "file": m["path"]})
            elif p.name == "package.json":
                d = json.loads(t)
                for sec in ("dependencies", "devDependencies"):
                    for n, v in (d.get(sec) or {}).items():
                        out.append({"name": n, "version": str(v), "pinned": bool(re.fullmatch(r"\d+\.\d+\.\d+", str(v))),
                                    "ecosystem": eco, "file": m["path"], "dev": sec == "devDependencies"})
            elif p.name == "pyproject.toml":
                for mm in re.finditer(r'^\s*"?([A-Za-z0-9_.\-]+)"?\s*(?:=\s*"([^"]+)"|([=<>~^]+[\w.]+))', t, re.M):
                    if mm.group(1).lower() not in ("name", "version", "description", "python", "readme", "license"):
                        out.append({"name": mm.group(1), "version": mm.group(2) or mm.group(3) or "", "pinned": False, "ecosystem": eco, "file": m["path"]})
            elif p.name == "go.mod":
                for mm in re.finditer(r"^\s*([\w./\-]+)\s+(v[\w.\-+]+)", t, re.M):
                    out.append({"name": mm.group(1), "version": mm.group(2), "pinned": True, "ecosystem": eco, "file": m["path"]})
            elif p.name == "composer.json":
                d = json.loads(t)
                for n, v in (d.get("require") or {}).items():
                    out.append({"name": n, "version": v, "pinned": False, "ecosystem": eco, "file": m["path"]})
        except (ValueError, AttributeError):
            continue
    return out


def public(inv: Dict) -> Dict:
    return {k: v for k, v in inv.items() if not k.startswith("_")}
