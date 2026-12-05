"""Master key rotation: re-encrypt every stored secret with the current CATAPHRACT_MASTER_KEY.

Procedure (no downtime; docs/OPERATIONS.md "Rotate the master key"):
  1. Take a backup and confirm it restores (deploy/restore_drill.py).
  2. Generate a new key. Set CATAPHRACT_MASTER_KEY=<new> and CATAPHRACT_MASTER_KEY_PREVIOUS=<old> on every node and
     restart them. Nodes now encrypt with the new key and still read data written with the old one.
  3. python -m app.rotate_keys --dry-run      counts what would change
     python -m app.rotate_keys                re-encrypts, row by row
  4. When it reports 0 rows still on an old key and 0 unreadable, remove CATAPHRACT_MASTER_KEY_PREVIOUS and restart.

Each row is updated only if it still holds the value that was read (compare-and-swap), so a row a node rewrote in the
meantime is left alone and counted for the next run. A value no configured key can decrypt is reported, never changed
or deleted. Exit code 0: nothing left on an old key and nothing unreadable.
"""
from __future__ import annotations

import argparse
import sys
from typing import Dict, List, Tuple

from cryptography.fernet import InvalidToken

from . import db, store
from .security import fernet, primary_fernet

# (table, key column, value column, prefix): every place that holds Fernet ciphertext.
FIELDS: List[Tuple[str, str, str, str]] = [
    ("credentials", "id", "ciphertext", ""),
    ("users", "id", "mfa_secret", ""),
    ("users", "id", "mfa_pending", ""),
    ("monitors", "id", "config", "enc:"),
    ("tasks", "id", "payload", ""),
]


def _token(v, prefix: str):
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if prefix:
        return v[len(prefix):].encode() if v.startswith(prefix) else None
    return v.encode()


def rotate(dry_run: bool = False) -> Dict[str, Dict[str, int]]:
    d = db.database()
    primary, everything = primary_fernet(), fernet()
    report: Dict[str, Dict[str, int]] = {}
    for table, key, col, prefix in FIELDS:
        if col not in d.columns(table):
            continue
        r = report[f"{table}.{col}"] = {"current": 0, "rotated": 0, "changed_meanwhile": 0, "unreadable": 0}
        for row in d.query(f"SELECT {key} AS k, {col} AS v FROM {table} WHERE {col} IS NOT NULL"):
            tok = _token(row["v"], prefix)
            if tok is None:
                continue  # not encrypted (e.g. a legacy plaintext monitor config, migrated by the scheduler)
            try:
                primary.decrypt(tok)
                r["current"] += 1
                continue
            except InvalidToken:
                pass
            try:
                new = everything.rotate(tok)
            except InvalidToken:
                r["unreadable"] += 1
                continue
            if dry_run:
                r["rotated"] += 1
                continue
            old_v = row["v"]
            new_v = new if isinstance(old_v, (bytes, bytearray, memoryview)) else prefix + new.decode()
            n = d.execute(f"UPDATE {table} SET {col}=? WHERE {key}=? AND {col}=?",
                          (new_v, row["k"], bytes(old_v) if isinstance(old_v, memoryview) else old_v))
            r["rotated" if n else "changed_meanwhile"] += 1
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="count, change nothing")
    a = ap.parse_args(argv)
    from .deploy import enforce_production_safety
    enforce_production_safety()
    store.init()
    report = rotate(dry_run=a.dry_run)
    left = unreadable = 0
    for field, r in report.items():
        print(f"  {field:<22} current {r['current']:>6}   {'would rotate' if a.dry_run else 'rotated'} {r['rotated']:>6}   "
              f"changed meanwhile {r['changed_meanwhile']:>4}   unreadable {r['unreadable']:>4}")
        left += r["changed_meanwhile"] + (r["rotated"] if a.dry_run else 0)
        unreadable += r["unreadable"]
    if unreadable:
        print(f"{unreadable} value(s) decrypt with no configured key. Keep every old key until they are explained.")
    print("Nothing left on an old key." if not left and not unreadable else
          f"{left} value(s) still on an old key: {'run without --dry-run' if a.dry_run else 'run again'}.")
    return 0 if not left and not unreadable else 1


if __name__ == "__main__":
    sys.exit(main())
