"""Runtime configuration (environment driven)."""
import json
import os
import shutil
from pathlib import Path

# The product was renamed from Sentinel to Cataphract. Deployments that still set the old
# SENTINEL_* variables keep working: each is copied to its CATAPHRACT_* name unless that name is
# already set (the new name always wins). The names used are reported once at startup.
LEGACY_ENV_PREFIX = "SENTINEL_"
LEGACY_ENV_USED = sorted(k for k in os.environ if k.startswith(LEGACY_ENV_PREFIX))
for _k in LEGACY_ENV_USED:
    os.environ.setdefault("CATAPHRACT_" + _k[len(LEGACY_ENV_PREFIX):], os.environ[_k])


def _env(*names, default=""):
    for n in names:
        v = os.getenv(n)
        if v not in (None, ""):
            return v
    return default


# Settings that could not be parsed. Collected instead of raised so that every mistake is reported at once, with the
# variable's name, by deploy.config_problems() (startup refuses to continue) and `python -m app.checkconfig`.
CONFIG_ERRORS = []


def _flag(*names, default="0"):
    v = _env(*names, default=default)
    if v not in ("0", "1"):
        CONFIG_ERRORS.append(f"{names[0]} must be 0 or 1 (got {v[:40]!r})")
    return v == "1"


def _num(kind, names, default):
    raw = _env(*names, default=default)
    try:
        return kind(raw)
    except ValueError:
        CONFIG_ERRORS.append(f"{names[0]} must be a {'whole ' if kind is int else ''}number (got {raw[:40]!r})")
        return kind(default)


def _int(*names, default="0"):
    return _num(int, names, default)


def _float(*names, default="0"):
    return _num(float, names, default)


BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(_env("CATAPHRACT_DATA_DIR", "OWASPSCAN_DATA_DIR", default=str(BASE_DIR / "data")))
DB_PATH = Path(_env("CATAPHRACT_DB", "OWASPSCAN_DB", default=str(DATA_DIR / "scans.db")))
FRONTEND_DIR = BASE_DIR / "frontend"
# PostgreSQL for multi-node deployments, e.g. postgresql://user:pass@db:5432/cataphract (SQLite file otherwise)
DATABASE_URL = _env("CATAPHRACT_DATABASE_URL")
DB_POOL_SIZE = _int("CATAPHRACT_DB_POOL_SIZE", default="10")
# all = single process (API + workers + scheduler); api = web node (enqueue only); worker = `python -m app.worker`
ROLE = _env("CATAPHRACT_ROLE", default="all").lower()
WORKER_CONCURRENCY = _int("CATAPHRACT_WORKER_CONCURRENCY", default="2")
# How long a stopping worker lets its running tasks finish before it hands them back. The container's stop grace period
# must be longer (docker-compose.yml: stop_grace_period).
DRAIN_SECONDS = _int("CATAPHRACT_DRAIN_SECONDS", default="300")
REPO_DIR = DATA_DIR / "repos"          # git clones (one per connected repository)
WORK_DIR = DATA_DIR / "worktrees"      # isolated per-job worktrees

# --- Scanner -----------------------------------------------------------------
# SSRF guard: private / loopback / link-local targets are refused unless enabled.
ALLOW_PRIVATE = _flag("CATAPHRACT_ALLOW_PRIVATE", "OWASPSCAN_ALLOW_PRIVATE")
# Longest a single scan may run, so a slow or hostile target cannot hold a worker slot for ever.
MAX_SCAN_MINUTES = _int("CATAPHRACT_MAX_SCAN_MINUTES", default="120")
MAX_CONCURRENT_SCANS = _int("CATAPHRACT_MAX_SCANS", "OWASPSCAN_MAX_SCANS", default="3")
# Fair share: no organization holds more than this many scan slots (in-process) or running queue tasks (workers) at
# once, so one tenant's batch cannot starve the others. Queued work beyond it waits for that organization's own slots.
MAX_TASKS_PER_ORG = max(1, _int("CATAPHRACT_MAX_TASKS_PER_ORG", default="2"))
USER_AGENT = _env("CATAPHRACT_UA", "OWASPSCAN_UA", default="Cataphract/2.0 (authorized security assessment)")
OSV_ENABLED = _env("CATAPHRACT_OSV", "OWASPSCAN_OSV", default="1") == "1"
OSV_API = _env("CATAPHRACT_OSV_API", default="https://api.osv.dev/v1").rstrip("/")
# Licence data for dependencies (deps.dev, Google's open-source package API). CATAPHRACT_LICENSES=0 turns lookups off.
DEPSDEV_API = _env("CATAPHRACT_DEPSDEV_API", default="https://api.deps.dev/v3").rstrip("/")
LICENSES_ENABLED = _env("CATAPHRACT_LICENSES", default="1") == "1"
# Container image scans: the most compressed image data one scan may download (default 1.5 GB).
IMAGE_MAX_BYTES = _int("CATAPHRACT_IMAGE_MAX_MB", default="1500") * 1_000_000

# --- E-mail alerts (SMTP) -------------------------------------------------------
SMTP_HOST = _env("CATAPHRACT_SMTP_HOST")
SMTP_PORT = _int("CATAPHRACT_SMTP_PORT", default="587")
SMTP_USER = _env("CATAPHRACT_SMTP_USER")
SMTP_PASSWORD = _env("CATAPHRACT_SMTP_PASSWORD")
SMTP_FROM = _env("CATAPHRACT_SMTP_FROM", default="Cataphract <alerts@localhost>")
SMTP_TLS = _env("CATAPHRACT_SMTP_TLS", default="starttls").lower()   # starttls | ssl | none (none: development only)

# --- Vulnerability intelligence --------------------------------------------------
# Threat feeds are fetched from these operator-configured URLs only (never from user input).
INTEL_ENABLED = _env("CATAPHRACT_INTEL", default="1") == "1"
# NVD suspected exposures from version banners (opt-in; only the CPE string is sent to NVD).
NVD_ENABLED = _env("CATAPHRACT_NVD", default="0") == "1"
NVD_API = _env("CATAPHRACT_NVD_API", default="https://services.nvd.nist.gov/rest/json").rstrip("/")
NVD_API_KEY = _env("CATAPHRACT_NVD_API_KEY")
KEV_URL = _env("CATAPHRACT_KEV_URL", default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
EPSS_API = _env("CATAPHRACT_EPSS_API", default="https://api.first.org/data/v1/epss").rstrip("/")
INTEL_REFRESH_HOURS = _float("CATAPHRACT_INTEL_REFRESH_HOURS", default="12")

# --- Deployment ----------------------------------------------------------------
ENV = _env("CATAPHRACT_ENV", default="development").lower()   # development | production
PRODUCTION = ENV == "production"
TRUST_PROXY = _flag("CATAPHRACT_TRUST_PROXY")                  # honour X-Forwarded-Proto/For from the reverse proxy
PROXY_HOPS = max(1, _int("CATAPHRACT_PROXY_HOPS", default="1"))  # trusted proxies in front (Caddy alone = 1)
RATE_LIMIT_PER_MIN = _int("CATAPHRACT_RATE_LIMIT_PER_MIN", default="600")       # API requests per org per minute
SCAN_STARTS_PER_HOUR = _int("CATAPHRACT_SCAN_STARTS_PER_HOUR", default="60")   # scans/jobs/discoveries per org per hour

# --- Billing -------------------------------------------------------------------
BILLING = _flag("CATAPHRACT_BILLING")                       # off: self-hosted, unlimited plan
STRIPE_SECRET_KEY = _env("CATAPHRACT_STRIPE_SECRET_KEY")
STRIPE_WEBHOOK_SECRET = _env("CATAPHRACT_STRIPE_WEBHOOK_SECRET")
STRIPE_API = _env("CATAPHRACT_STRIPE_API", default="https://api.stripe.com").rstrip("/")
# Stripe price IDs per catalog plan key, as JSON: {"business": "price_...", "web:professional": "price_..."}.
# The Phase-2 variables still work: _TEAM maps to the Business bundle, _ENTERPRISE to Enterprise Unified.
def _stripe_prices():
    import json as _json
    try:
        out = {str(k): str(v) for k, v in _json.loads(_env("CATAPHRACT_STRIPE_PRICES", default="{}")).items() if v}
    except ValueError:
        out = {}
    for legacy, key in (("CATAPHRACT_STRIPE_PRICE_TEAM", "business"), ("CATAPHRACT_STRIPE_PRICE_ENTERPRISE", "enterprise_unified")):
        if _env(legacy):
            out.setdefault(key, _env(legacy))
    return out


STRIPE_PRICES = _stripe_prices()
# Razorpay (India). Test-mode keys (rzp_test_...) for sandbox. Plans: JSON catalog plan key -> Razorpay plan_id.
RAZORPAY_KEY_ID = _env("CATAPHRACT_RAZORPAY_KEY_ID")
RAZORPAY_KEY_SECRET = _env("CATAPHRACT_RAZORPAY_KEY_SECRET")
RAZORPAY_WEBHOOK_SECRET = _env("CATAPHRACT_RAZORPAY_WEBHOOK_SECRET")
RAZORPAY_API = _env("CATAPHRACT_RAZORPAY_API", default="https://api.razorpay.com/v1").rstrip("/")


def _rzp_plans():
    import json as _json
    try:
        return {str(k): str(v) for k, v in _json.loads(_env("CATAPHRACT_RAZORPAY_PLANS", default="{}")).items() if v}
    except ValueError:
        return {}


RAZORPAY_PLANS = _rzp_plans()
# Platform administrators (comma-separated e-mails). Only these accounts can open the admin dashboard; the list
# lives in the environment so no in-app action can grant it.
# Cloud division: the AWS principal (role or user ARN) Cataphract assumes customer roles from. Customers put it in
# their role's trust policy. The credentials themselves come from the standard AWS chain (env / instance role).
AWS_PRINCIPAL_ARN = _env("CATAPHRACT_AWS_PRINCIPAL_ARN")
# Optional third-party scanner: Nuclei binary or command (e.g. "docker run --rm projectdiscovery/nuclei:v3.3.7"),
# and an optional local templates directory (otherwise Nuclei's installed templates are used, never auto-updated).
NUCLEI_BIN = _env("CATAPHRACT_NUCLEI_BIN")
NUCLEI_TEMPLATES = _env("CATAPHRACT_NUCLEI_TEMPLATES")
PLATFORM_ADMINS = {e.strip().lower() for e in _env("CATAPHRACT_PLATFORM_ADMINS").split(",") if e.strip()}

# --- Platform / auth ---------------------------------------------------------
# After the first user exists, self-service sign-up creates a new org only if enabled.
OPEN_SIGNUP = _flag("CATAPHRACT_OPEN_SIGNUP")
# Active testing (anything beyond the passive Basic profile) only against hosts inside a domain the organization has
# verified (DNS TXT or well-known file, Attack surface -> Domains). On by default in production, and whenever strangers can
# create organizations (open sign-up or SaaS billing): an attestation checkbox alone would let anyone aim attack traffic
# at any website. Only an explicit 0 turns it off.
REQUIRE_VERIFIED_TARGETS = _flag("CATAPHRACT_REQUIRE_VERIFIED_TARGETS",
                                 default="1" if PRODUCTION or OPEN_SIGNUP or _flag("CATAPHRACT_BILLING") else "0")
SESSION_HOURS = _int("CATAPHRACT_SESSION_HOURS", default="12")
# A session unused for this long is signed out, whatever its absolute lifetime (0 turns the idle limit off).
SESSION_IDLE_MINUTES = _int("CATAPHRACT_SESSION_IDLE_MINUTES", default="120")
MASTER_KEY = _env("CATAPHRACT_MASTER_KEY")  # Fernet key; generated into DATA_DIR if unset
# Key rotation: keys that encrypted existing data, comma-separated, newest first. They are only used to decrypt; new
# data is encrypted with CATAPHRACT_MASTER_KEY. `python -m app.rotate_keys` re-encrypts everything, then remove them.
MASTER_KEYS_PREVIOUS = [k.strip() for k in _env("CATAPHRACT_MASTER_KEY_PREVIOUS").split(",") if k.strip()]
PUBLIC_URL = _env("CATAPHRACT_PUBLIC_URL", default="http://127.0.0.1:8000")
# Self-registered accounts must confirm their e-mail address before they can sign in. On by default whenever strangers
# can create accounts (open sign-up or SaaS billing).
EMAIL_VERIFICATION = _flag("CATAPHRACT_EMAIL_VERIFICATION", default="1" if OPEN_SIGNUP or _flag("CATAPHRACT_BILLING") else "0")
# Schema changes at startup. 1 (default): each node applies pending migrations under a database lock. 0: nodes refuse
# to start until `python -m app.migrate` has brought the database up to date (the compose `migrate` service does this).
AUTO_MIGRATE = _flag("CATAPHRACT_AUTO_MIGRATE", default="1")

# --- Observability -------------------------------------------------------------
LOG_FORMAT = _env("CATAPHRACT_LOG_FORMAT", default="json" if ENV == "production" else "text").lower()   # text | json
LOG_LEVEL = _env("CATAPHRACT_LOG_LEVEL", default="INFO").upper()
# Error reporting (Sentry or any Sentry-compatible service such as GlitchTip). Off unless a DSN is set.
SENTRY_DSN = _env("CATAPHRACT_SENTRY_DSN")
SENTRY_ENVIRONMENT = _env("CATAPHRACT_SENTRY_ENVIRONMENT", default=ENV)
# /metrics (Prometheus text format). With a token, scrapers must send "Authorization: Bearer <token>"; without one it
# answers only requests that did not come through the reverse proxy (Caddy also blocks it from outside).
METRICS_TOKEN = _env("CATAPHRACT_METRICS_TOKEN")

# --- Data retention (days; 0 keeps forever) --------------------------------------
# Tenant content is kept unless the operator chooses a period. Operational data without customer value has defaults.
RETENTION_DAYS = {
    "CATAPHRACT_RETENTION_SCAN_DAYS": _int("CATAPHRACT_RETENTION_SCAN_DAYS", default="0"),         # scans and their reports
    "CATAPHRACT_RETENTION_AUDIT_DAYS": _int("CATAPHRACT_RETENTION_AUDIT_DAYS", default="0"),       # audit log (compliance evidence)
    "CATAPHRACT_RETENTION_DELIVERY_DAYS": _int("CATAPHRACT_RETENTION_DELIVERY_DAYS", default="0"), # alert delivery log
    "CATAPHRACT_RETENTION_CONTACT_DAYS": _int("CATAPHRACT_RETENTION_CONTACT_DAYS", default="0"),   # contact-form requests
    "CATAPHRACT_RETENTION_TASK_DAYS": _int("CATAPHRACT_RETENTION_TASK_DAYS", default="14"),        # finished queue tasks (encrypted payloads)
}

# --- Repository integrations -------------------------------------------------
GITHUB_API = _env("CATAPHRACT_GITHUB_API", default="https://api.github.com")
GITHUB_WEB = _env("CATAPHRACT_GITHUB_WEB", default="https://github.com")
GITHUB_APP_ID = _env("CATAPHRACT_GITHUB_APP_ID")
GITHUB_APP_SLUG = _env("CATAPHRACT_GITHUB_APP_SLUG")
GITHUB_APP_PRIVATE_KEY_PATH = _env("CATAPHRACT_GITHUB_APP_PRIVATE_KEY_PATH")
# Optional: enables verifying that the installing user really owns the installation.
GITHUB_CLIENT_ID = _env("CATAPHRACT_GITHUB_CLIENT_ID")
GITHUB_CLIENT_SECRET = _env("CATAPHRACT_GITHUB_CLIENT_SECRET")
# Local filesystem repositories - for self-hosted / development use only.
ALLOW_LOCAL_REPOS = _flag("CATAPHRACT_ALLOW_LOCAL_REPOS")
LOCAL_REPO_ROOT = _env("CATAPHRACT_LOCAL_REPO_ROOT")
GIT_BIN = shutil.which("git") or "git"

# --- Code intelligence / remediation ----------------------------------------
_tools = BASE_DIR / ".venv-tools" / ("Scripts" if os.name == "nt" else "bin")
SEMGREP_BIN = _env("CATAPHRACT_SEMGREP_BIN", default=shutil.which("semgrep") or str(
    _tools / ("semgrep.exe" if os.name == "nt" else "semgrep")))
RUFF_BIN = _env("CATAPHRACT_RUFF_BIN", default=shutil.which("ruff") or str(_tools / ("ruff.exe" if os.name == "nt" else "ruff")))
MYPY_BIN = _env("CATAPHRACT_MYPY_BIN", default=shutil.which("mypy") or str(_tools / ("mypy.exe" if os.name == "nt" else "mypy")))
# Repository tests execute customer code. Run them in Docker (no network) or only
# when an operator explicitly accepts running them unsandboxed.
TEST_SANDBOX = _env("CATAPHRACT_TEST_SANDBOX", default="docker" if shutil.which("docker") else "none")
TEST_IMAGE_PYTHON = _env("CATAPHRACT_TEST_IMAGE_PYTHON", default="python:3.12-slim")
TEST_IMAGE_NODE = _env("CATAPHRACT_TEST_IMAGE_NODE", default="node:22-slim")
ALLOW_UNSANDBOXED_TESTS = _flag("CATAPHRACT_ALLOW_UNSANDBOXED_TESTS")
TEST_TIMEOUT_S = _int("CATAPHRACT_TEST_TIMEOUT", default="300")
# The dedicated sandbox runner (app/sandbox/service.py), on a host of its own: workers send it a project and get test
# results back, so no worker needs Docker. When set, it is used for every test run, and only its runs count as isolated
# for the low risk tier. TOKEN authenticates the worker to the runner (both sides). RUNTIME is the runner host's
# container runtime for project code, e.g. runsc (gVisor); empty means Docker's default (runc).
SANDBOX_URL = _env("CATAPHRACT_SANDBOX_URL").rstrip("/")
SANDBOX_TOKEN = _env("CATAPHRACT_SANDBOX_TOKEN")
SANDBOX_RUNTIME = _env("CATAPHRACT_SANDBOX_RUNTIME")

# anthropic = the Claude API (credentials in ANTHROPIC_API_KEY). openai = any server that speaks the OpenAI
# chat-completions format, such as NVIDIA's hosted Nemotron or your own vLLM: needs BASE_URL, MODEL and API_KEY.
LLM_PROVIDER = _env("CATAPHRACT_LLM_PROVIDER", default="anthropic").lower()
LLM_MODEL = _env("CATAPHRACT_LLM_MODEL", default="" if LLM_PROVIDER == "openai" else "claude-opus-5-5")
LLM_BASE_URL = _env("CATAPHRACT_LLM_BASE_URL").rstrip("/")
LLM_API_KEY = _env("CATAPHRACT_LLM_API_KEY")
LLM_EFFORT = _env("CATAPHRACT_LLM_EFFORT", default="high")


def _json_object(name):
    raw = _env(name, default="{}")
    try:
        v = json.loads(raw)
    except ValueError:
        v = None
    if not isinstance(v, dict):
        CONFIG_ERRORS.append(f"{name} must be a JSON object")
        return {}
    return v


# Extra fields for every chat-completions request, e.g. {"chat_template_kwargs": {"enable_thinking": true}}
LLM_EXTRA_BODY = _json_object("CATAPHRACT_LLM_EXTRA_BODY")
# Web nodes only decide whether to offer AI; workers call it. So a web node gets the names of the providers the workers
# hold credentials for (docker-compose.yml derives them from .env) instead of the credentials. "1" = the configured one.
_on_workers = [v.strip() for v in _env("CATAPHRACT_LLM_ON_WORKERS").split(",") if v.strip()]
if any(v not in ("0", "1", "anthropic", "openai") for v in _on_workers):
    CONFIG_ERRORS.append("CATAPHRACT_LLM_ON_WORKERS must be 0, 1 or a list of anthropic, openai")
LLM_ON_WORKERS = ROLE == "api" and ("1" in _on_workers or LLM_PROVIDER in _on_workers)
LLM_MAX_TOKENS_PER_JOB = _int("CATAPHRACT_LLM_MAX_TOKENS_PER_JOB", default="600000")
MAX_CONCURRENT_JOBS = _int("CATAPHRACT_MAX_JOBS", default="2")
