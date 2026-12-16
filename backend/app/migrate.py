"""Schema migration command (see app/migrations.py).

    python -m app.migrate status
    python -m app.migrate upgrade
"""
from __future__ import annotations

import logging
import sys

from . import migrations
from .deploy import enforce_production_safety


def main(argv) -> int:
    cmd = argv[1] if len(argv) > 1 else "status"
    if cmd not in ("status", "upgrade"):
        print(__doc__)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    enforce_production_safety()
    if cmd == "upgrade":
        ran = migrations.upgrade()
        print(f"Schema at version {migrations.HEAD}. Applied: {', '.join(map(str, ran)) or 'nothing (already current)'}")
        return 0
    done = migrations.applied()
    for v, r in sorted(done.items()):
        print(f"  {v:>3}  applied  {r['name']}")
    todo = migrations.pending()
    names = dict([(migrations.BASELINE, "baseline")] + [(v, n) for v, n, _ in migrations.MIGRATIONS])
    for v in todo:
        print(f"  {v:>3}  PENDING  {names.get(v, '')}")
    newer = migrations.newer_than_release()
    if newer:
        print(f"This release: version {migrations.HEAD}. The database is at {newer}, NEWER than this release: it will "
              "not start. Deploy the newer release or restore the backup taken before the upgrade.")
        return 1
    print(f"This release: version {migrations.HEAD}. " + ("Up to date." if not todo else f"{len(todo)} pending."))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
