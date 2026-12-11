"""Delete one organization and everything it holds (operator command).

    python -m app.delete_org org_1234abcd                          counts what would be removed, changes nothing
    python -m app.delete_org org_1234abcd --confirm "Acme Ltd"     deletes it (the name must match exactly)

Order:
  1. Refused while a payment provider still bills the organization: cancel the subscription first.
  2. Access stops: sessions, API keys and CLI devices are removed, schedules are turned off, queued work is cancelled and
     running work is asked to stop. If something is still running the command ends here (exit code 3); run it again in a
     few minutes, so that no worker writes results back after the deletion.
  3. Files (clones, work trees, uploaded snapshots), then every row, in one transaction. The tables come from the database
     itself: any table with an org_id is covered, including ones added later.

People whose only organization this was are deleted too. People who also belong elsewhere keep their account.
Kept on purpose: payment records (accounting) unless --include-payments is given, and trial claims (hashes, no names,
so that a free trial can't be repeated). What this can't reach is printed at the end: backups and other services.
Running it again for an organization that is already gone removes anything left behind.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import time
from typing import Dict, List

from . import config, db, store

PAYMENTS = ("billing_payments", "billing_events")
KEPT = {"trial_claims": "hashes that stop a repeated free trial"}
# Rows that belong to an organization without carrying its ID: table -> (column, parent table, parent's key).
CHILDREN = {"agent_steps": ("run_id", "agent_runs", "id"), "cli_tokens": ("device_id", "cli_devices", "id")}
USER_ROWS = {"password_resets": "user_id", "email_verifications": "user_id", "sessions": "user_id"}


class Refused(Exception):
    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


def tables(d: db.Database) -> List[str]:
    q = ("SELECT table_name AS t FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'" if d.dialect == "postgres"
         else "SELECT name AS t FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    return sorted(r["t"] for r in d.query(q))


def org_tables(d: db.Database) -> List[str]:
    return [t for t in tables(d) if "org_id" in d.columns(t)]


def only_here(org_id: str) -> List[Dict]:
    """Members with no other organization. Platform administrators are never deleted."""
    rows = store.q("""SELECT u.id, u.email FROM users u JOIN memberships m ON m.user_id=u.id WHERE m.org_id=?
                      AND NOT EXISTS (SELECT 1 FROM memberships o WHERE o.user_id=u.id AND o.org_id<>?)""", (org_id, org_id))
    return [r for r in rows if r["email"].lower() not in config.PLATFORM_ADMINS]


def _targets(org_id: str, payments: bool) -> List[tuple]:
    """(table, WHERE, args) for every row to remove; children before their parents."""
    d = db.database()
    out = [(t, f"{col} IN (SELECT {key} FROM {parent} WHERE org_id=?)", (org_id,)) for t, (col, parent, key) in CHILDREN.items()]
    out += [(t, "org_id=?", (org_id,)) for t in org_tables(d) if t not in KEPT and (payments or t not in PAYMENTS)]
    return out + [("agency_clients", "client_org_id=? OR agency_org_id=?", (org_id, org_id)), ("orgs", "id=?", (org_id,))]


def _files(org_id: str) -> List:
    from . import snapshots
    snaps = [snapshots.root() / r["path"] for r in store.q("SELECT path FROM snapshots WHERE org_id=?", (org_id,))]
    return [p for p in [config.REPO_DIR / org_id, config.WORK_DIR / org_id, *snaps] if p.exists()]


def count(org_id: str, payments: bool = False) -> Dict[str, int]:
    d = db.database()
    out = {t: int(d.query(f"SELECT COUNT(*) AS n FROM {t} WHERE {where}", args)[0]["n"]) for t, where, args in _targets(org_id, payments)}
    out["users"] = len(only_here(org_id))
    out["files and folders"] = len(_files(org_id))
    return {k: v for k, v in out.items() if v}


def _check(org_id: str):
    if not re.fullmatch(r"org_[0-9a-f]{6,40}", org_id):   # it becomes a folder name below
        raise Refused("That is not an organization ID (org_...)")
    sub = store.q("SELECT plan, status, provider, cancel_at_period_end FROM subscriptions WHERE org_id=?", (org_id,), one=True)
    if sub and sub["provider"] in ("stripe", "razorpay") and sub["status"] in ("active", "past_due") and not sub["cancel_at_period_end"]:
        raise Refused(f"{sub['provider']} still bills this organization ({sub['plan']}). Cancel the subscription there first; "
                      "deleting the organization would not stop the charges.")


def _stop(org_id: str) -> int:
    """End access and work. Returns how many tasks are still running."""
    now = time.time()
    store.x("DELETE FROM sessions WHERE org_id=?", (org_id,))
    store.x("UPDATE api_keys SET revoked=? WHERE org_id=? AND revoked IS NULL", (now, org_id))
    store.x("UPDATE cli_devices SET revoked=? WHERE org_id=? AND revoked IS NULL", (now, org_id))
    store.x("UPDATE monitors SET enabled=0 WHERE org_id=?", (org_id,))
    store.x("UPDATE tasks SET status='cancelled', finished=? WHERE org_id=? AND status='queued'", (now, org_id))
    store.x("UPDATE tasks SET cancel_requested=1 WHERE org_id=? AND status='running'", (org_id,))
    return store.q("SELECT COUNT(*) AS n FROM tasks WHERE org_id=? AND status='running'", (org_id,), one=True)["n"]


def delete(org_id: str, payments: bool = False) -> Dict[str, int]:
    """Delete the organization. Returns what was removed, by table."""
    _check(org_id)
    running = _stop(org_id)
    if running:
        raise Refused(f"{running} job(s) are still running and were asked to stop. Access is already closed. Run this again in a few minutes.", 3)
    removed: Dict[str, int] = {}
    files = _files(org_id)
    for p in files:
        shutil.rmtree(p) if p.is_dir() else p.unlink(missing_ok=True)
    if files:
        removed["files and folders"] = len(files)
    with db.database().transaction():
        people = only_here(org_id)
        for t, where, args in _targets(org_id, payments):
            n = store.x(f"DELETE FROM {t} WHERE {where}", args)
            if n:
                removed[t] = n
        for u in people:
            for t, col in USER_ROWS.items():
                store.x(f"DELETE FROM {t} WHERE {col}=?", (u["id"],))
            store.x("DELETE FROM users WHERE id=?", (u["id"],))
        if people:
            removed["users"] = len(people)
        # Accounts this organization created that live on elsewhere are from now on managed by their owner alone.
        store.x("UPDATE users SET created_by_org=NULL WHERE created_by_org=?", (org_id,))
        store.audit(None, None, "platform.organization_deleted", org_id, {"removed": removed})   # no name: the ID only
    return removed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("org_id")
    ap.add_argument("--confirm", metavar="NAME", help="the organization's exact name; without it nothing is changed")
    ap.add_argument("--include-payments", action="store_true", help="also delete payment records")
    a = ap.parse_args(argv)
    from .deploy import enforce_production_safety
    enforce_production_safety()
    store.init()
    org = store.q("SELECT name FROM orgs WHERE id=?", (a.org_id,), one=True)
    try:
        _check(a.org_id)
        if a.confirm is None:
            print(f"{a.org_id}: {org['name'] if org else 'no such organization; anything listed is left over'}")
            found = count(a.org_id, a.include_payments)
            for k, n in found.items():
                print(f"  would remove {n:>7}  {k}")
            print("Nothing was changed." if found else "Nothing to remove.")
            return 0
        if org and a.confirm != org["name"]:
            raise Refused(f"The name doesn't match. This organization is called: {org['name']}")
        removed = delete(a.org_id, a.include_payments)
    except Refused as e:
        print(f"Not deleted: {e}", file=sys.stderr)
        return e.code
    for k, n in removed.items():
        print(f"  removed {n:>7}  {k}")
    print("Still to do or know:\n"
          "  - Backups keep this data until they are pruned (BACKUP_KEEP_DAYS, default 30), and so does any copy kept elsewhere.\n"
          "    After restoring an older backup, run this command again.\n"
          "  - Clones and uploads are files: if a node has its own data volume, run this there too.\n"
          "  - The customer should remove their side: the GitHub App installation, the GitLab, ticketing and alert tokens,\n"
          "    and the AWS role.")
    if not a.include_payments:
        print("  - Payment records were kept (--include-payments removes them).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
