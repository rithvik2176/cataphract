"""Data retention.

Two kinds of data are removed by age:

  * Always (no customer value, some of it sensitive): uploaded source snapshots 7 days after upload (normally deleted
    as soon as their analysis finishes), expired sessions, password-reset and e-mail-verification tokens a
    day after they expire, expired prompt-injection canaries, and finished queue tasks after
    CATAPHRACT_RETENTION_TASK_DAYS (default 14; their payloads are encrypted scan inputs, which can include credentials).
  * Only when the operator sets a period (0 = keep forever, the default): scans and their reports
    and the results of every other kind of run: cloud, dependency, image and discovery runs, attack-path validations,
    agent runs and monitor runs (CATAPHRACT_RETENTION_SCAN_DAYS), the audit log (_AUDIT_DAYS), the alert delivery log (_DELIVERY_DAYS) and
    contact-form requests (_CONTACT_DAYS). Scans that are queued or running are never removed.

Plans' `history_days` limit what a customer sees; this limits what the platform keeps. Choose periods at least as long
as the longest plan's history window, and as your compliance commitments require (audit logs are evidence).

The sweep runs once a day on the worker holding the scheduler lease, and on demand:
    python -m app.retention --dry-run
    python -m app.retention
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from typing import Dict, List, Tuple

from . import config, db

log = logging.getLogger("cataphract.retention")
DAY = 86400


# Runs that end with a result document, removed by CATAPHRACT_RETENTION_SCAN_DAYS once finished that long ago.
RUNS = {"cloud_assessments": "cloud assessments", "dep_scans": "dependency scans", "image_scans": "image scans", "asm_runs": "discovery runs",
        "pentests": "attack-path validations", "agent_runs": "agent runs", "monitor_runs": "monitor runs"}

# Every other table an organization writes to, and why no period applies. Deleting the organization removes all of them
# (delete_org.py). tests/test_delete_org.py fails when a new table is in neither list.
KEPT_WHILE_IN_USE = {
    "settings and connections": ("orgs", "memberships", "users", "credentials", "integrations", "repositories", "asset_repositories", "assets",
                                 "monitors", "alert_channels", "ticket_integrations", "asm_domains", "api_keys", "cli_devices", "trust_pages",
                                 "agency_clients", "model_extensions", "subscriptions"),
    "the current state of a finding or asset, not a run": ("findings", "finding_state", "finding_links", "finding_tickets", "asm_assets",
                                                           "evidence", "finding_assessments", "finding_reasoning", "finding_verifications",
                                                           "attack_graphs", "intel_exposures"),
    "the record of a code change and who approved it": ("jobs", "remediation_approvals", "apply_grants"),
    "counters and history without content": ("usage", "credit_usage", "credit_ledger", "asset_registrations", "posture_history", "trial_claims"),
    "accounting records": ("billing_events", "billing_payments"),
    "removed with the row they belong to": ("agent_steps", "agent_approvals"),
    "removed by its own sweep after 7 days": ("snapshots",),
}


def _rules(now: float) -> List[Tuple[str, str, str, tuple]]:
    """(label, table, WHERE clause, args)."""
    r = config.RETENTION_DAYS
    out = [
        ("expired sessions", "sessions", "expires < ?", (now,)),
        ("expired password-reset tokens", "password_resets", "expires < ?", (now - DAY,)),
        ("expired e-mail verification tokens", "email_verifications", "expires < ?", (now - DAY,)),
        ("expired canaries", "canaries", "expires < ?", (now - DAY,)),
        ("expired CLI device codes", "cli_device_codes", "expires < ?", (now - DAY,)),
        ("expired or used CLI tokens", "cli_tokens", "expires < ? OR used < ?", (now, now - DAY)),
    ]
    days = r["CATAPHRACT_RETENTION_TASK_DAYS"]
    if days > 0:
        out.append(("finished queue tasks", "tasks", "status IN ('done','failed','cancelled') AND COALESCE(finished, created) < ?",
                    (now - days * DAY,)))
    for table, label in RUNS.items():
        if r["CATAPHRACT_RETENTION_SCAN_DAYS"] > 0:
            out.append((label, table, "finished IS NOT NULL AND finished < ?", (now - r["CATAPHRACT_RETENTION_SCAN_DAYS"] * DAY,)))
    for child in ("agent_steps", "agent_approvals"):
        out.append((f"{child.replace('_', ' ')} of removed runs", child, "run_id NOT IN (SELECT id FROM agent_runs)", ()))
    for key, label, table, where in (
            ("CATAPHRACT_RETENTION_SCAN_DAYS", "scans", "scans", "status NOT IN ('queued','running') AND created < ?"),
            ("CATAPHRACT_RETENTION_SCAN_DAYS", "code analyses", "code_analyses", "status NOT IN ('queued','running') AND created < ?"),
            ("CATAPHRACT_RETENTION_AUDIT_DAYS", "audit log entries", "audit", "ts < ?"),
            ("CATAPHRACT_RETENTION_DELIVERY_DAYS", "alert deliveries", "alert_deliveries", "ts < ?"),
            ("CATAPHRACT_RETENTION_CONTACT_DAYS", "contact requests", "contact_requests", "created < ?")):
        if r[key] > 0:
            out.append((label, table, where, (now - r[key] * DAY,)))
    return out


def sweep(dry_run: bool = False, now: float = None) -> Dict[str, int]:
    d = db.database()
    now = time.time() if now is None else now
    result: Dict[str, int] = {}
    for label, table, where, args in _rules(now):
        try:
            if dry_run:
                result[label] = int(d.query(f"SELECT COUNT(*) AS n FROM {table} WHERE {where}", args)[0]["n"])
            else:
                result[label] = d.execute(f"DELETE FROM {table} WHERE {where}", args)
        except Exception:
            log.exception("retention rule failed: %s", label)
            result[label] = -1
    try:  # snapshots are files as well as rows: their own sweep removes both (hard expiry, 7 days)
        from . import snapshots
        result["expired source snapshots"] = snapshots.sweep(now, dry_run)
    except Exception:
        log.exception("retention rule failed: expired source snapshots")
        result["expired source snapshots"] = -1
    removed = {k: v for k, v in result.items() if v}
    if removed and not dry_run:
        log.info("retention sweep removed %s", ", ".join(f"{v} {k}" for k, v in removed.items()),
                 extra={"retention": removed})
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="count what would be removed")
    a = ap.parse_args(argv)
    from .deploy import enforce_production_safety
    from . import store
    enforce_production_safety()
    store.init()
    for label, n in sweep(dry_run=a.dry_run).items():
        print(f"  {label:<38} {'would remove' if a.dry_run else 'removed'} {n}")
    for key, days in config.RETENTION_DAYS.items():
        print(f"  {key:<38} {days or 'keep forever'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
