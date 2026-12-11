"""Check a deployment's configuration without starting anything.

    python -m app.checkconfig            (from backend/, with the same environment the server will get)

Prints every problem that would stop the server, warnings worth reading, and which optional integrations are
configured. Values of secrets are never printed. Exit code 0: the server would start; 1: it would refuse.
Touches neither the database nor the network.
"""
from __future__ import annotations

import sys

from . import config
from .deploy import config_problems, config_warnings, production_problems


def _llm_credentials() -> bool:
    from .remediation import llm
    return llm.credentials_present()


def integrations() -> dict:
    return {
        "database": "PostgreSQL" if config.DATABASE_URL else f"SQLite ({config.DB_PATH})",
        "smtp": bool(config.SMTP_HOST),
        "billing": config.BILLING,
        "stripe": bool(config.STRIPE_SECRET_KEY),
        "razorpay": bool(config.RAZORPAY_KEY_ID),
        "github_app": bool(config.GITHUB_APP_ID),
        "aws_principal": bool(config.AWS_PRINCIPAL_ARN),
        "llm": _llm_credentials(),       # the same test reasoning and remediation use: a key, a token or a CLI profile
        "error_reporting": bool(config.SENTRY_DSN),
        "metrics_token": bool(config.METRICS_TOKEN),
        "email_verification": config.EMAIL_VERIFICATION,
        "verified_targets": config.REQUIRE_VERIFIED_TARGETS,
        "open_signup": config.OPEN_SIGNUP,
        "auto_migrate": config.AUTO_MIGRATE,
    }


def main() -> int:
    problems = config_problems() + production_problems()
    print(f"Environment: {config.ENV}, role: {config.ROLE}")
    for k, v in integrations().items():
        print(f"  {k:<20} {v}")
    for w in config_warnings():
        print(f"WARNING  {w}")
    for p in problems:
        print(f"ERROR    {p}")
    print("OK: the server would start." if not problems else f"{len(problems)} problem(s): the server would refuse to start.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
