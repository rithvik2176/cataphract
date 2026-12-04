"""Runtime configuration (environment driven)."""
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


def _flag(*names, default="0"):
    return _env(*names, default=default) == "1"


BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(_env("CATAPHRACT_DATA_DIR", "OWASPSCAN_DATA_DIR", default=str(BASE_DIR / "data")))
DB_PATH = Path(_env("CATAPHRACT_DB", "OWASPSCAN_DB", default=str(DATA_DIR / "scans.db")))
FRONTEND_DIR = BASE_DIR / "frontend"
# PostgreSQL for multi-node deployments, e.g. postgresql://user:pass@db:5432/cataphract (SQLite file otherwise)
DATABASE_URL = _env("CATAPHRACT_DATABASE_URL")
DB_POOL_SIZE = int(_env("CATAPHRACT_DB_POOL_SIZE", default="10"))
# all = single process (API + workers + scheduler); api = web node (enqueue only); worker = `python -m app.worker`
ROLE = _env("CATAPHRACT_ROLE", default="all").lower()
WORKER_CONCURRENCY = int(_env("CATAPHRACT_WORKER_CONCURRENCY", default="2"))
REPO_DIR = DATA_DIR / "repos"          # git clones (one per connected repository)
WORK_DIR = DATA_DIR / "worktrees"      # isolated per-job worktrees

# --- Scanner -----------------------------------------------------------------
# SSRF guard: private / loopback / link-local targets are refused unless enabled.
ALLOW_PRIVATE = _flag("CATAPHRACT_ALLOW_PRIVATE", "OWASPSCAN_ALLOW_PRIVATE")
MAX_CONCURRENT_SCANS = int(_env("CATAPHRACT_MAX_SCANS", "OWASPSCAN_MAX_SCANS", default="3"))
# Fair share: no organization holds more than this many scan slots (in-process) or running queue tasks (workers) at
# once, so one tenant's batch cannot starve the others. Queued work beyond it waits for that organization's own slots.
MAX_TASKS_PER_ORG = max(1, int(_env("CATAPHRACT_MAX_TASKS_PER_ORG", default="2")))
USER_AGENT = _env("CATAPHRACT_UA", "OWASPSCAN_UA", default="Cataphract/2.0 (authorized security assessment)")
OSV_ENABLED = _env("CATAPHRACT_OSV", "OWASPSCAN_OSV", default="1") == "1"
OSV_API = _env("CATAPHRACT_OSV_API", default="https://api.osv.dev/v1").rstrip("/")
# Licence data for dependencies (deps.dev, Google's open-source package API). CATAPHRACT_LICENSES=0 turns lookups off.
DEPSDEV_API = _env("CATAPHRACT_DEPSDEV_API", default="https://api.deps.dev/v3").rstrip("/")
LICENSES_ENABLED = _env("CATAPHRACT_LICENSES", default="1") == "1"
# Container image scans: the most compressed image data one scan may download (default 1.5 GB).
IMAGE_MAX_BYTES = int(_env("CATAPHRACT_IMAGE_MAX_MB", default="1500")) * 1_000_000

# --- E-mail alerts (SMTP) -------------------------------------------------------
SMTP_HOST = _env("CATAPHRACT_SMTP_HOST")
SMTP_PORT = int(_env("CATAPHRACT_SMTP_PORT", default="587"))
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
INTEL_REFRESH_HOURS = float(_env("CATAPHRACT_INTEL_REFRESH_HOURS", default="12"))

# --- Deployment ----------------------------------------------------------------
ENV = _env("CATAPHRACT_ENV", default="development").lower()   # development | production
PRODUCTION = ENV == "production"
TRUST_PROXY = _flag("CATAPHRACT_TRUST_PROXY")                  # honour X-Forwarded-Proto/For from the reverse proxy
PROXY_HOPS = max(1, int(_env("CATAPHRACT_PROXY_HOPS", default="1")))  # trusted proxies in front (Caddy alone = 1)
RATE_LIMIT_PER_MIN = int(_env("CATAPHRACT_RATE_LIMIT_PER_MIN", default="600"))       # API requests per org per minute
SCAN_STARTS_PER_HOUR = int(_env("CATAPHRACT_SCAN_STARTS_PER_HOUR", default="60"))   # scans/jobs/discoveries per org per hour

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
# verified (DNS TXT or well-known file, Attack surface -> Domains). On by default when strangers can create organizations
# (open sign-up or SaaS billing): an attestation checkbox alone would let anyone aim attack traffic at any website.
REQUIRE_VERIFIED_TARGETS = _env("CATAPHRACT_REQUIRE_VERIFIED_TARGETS") == "1" if _env("CATAPHRACT_REQUIRE_VERIFIED_TARGETS") \
    else (OPEN_SIGNUP or _flag("CATAPHRACT_BILLING"))
SESSION_HOURS = int(_env("CATAPHRACT_SESSION_HOURS", default="12"))
# A session unused for this long is signed out, whatever its absolute lifetime (0 turns the idle limit off).
SESSION_IDLE_MINUTES = int(_env("CATAPHRACT_SESSION_IDLE_MINUTES", default="120"))
MASTER_KEY = _env("CATAPHRACT_MASTER_KEY")  # Fernet key; generated into DATA_DIR if unset
PUBLIC_URL = _env("CATAPHRACT_PUBLIC_URL", default="http://127.0.0.1:8000")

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
TEST_TIMEOUT_S = int(_env("CATAPHRACT_TEST_TIMEOUT", default="300"))

LLM_MODEL = _env("CATAPHRACT_LLM_MODEL", default="claude-opus-5-5")
LLM_EFFORT = _env("CATAPHRACT_LLM_EFFORT", default="high")
LLM_MAX_TOKENS_PER_JOB = int(_env("CATAPHRACT_LLM_MAX_TOKENS_PER_JOB", default="600000"))
MAX_CONCURRENT_JOBS = int(_env("CATAPHRACT_MAX_JOBS", default="2"))
