"""Upgrade a populated database from an older release, and check nothing was lost (roadmap 4.4).

CI runs it in the backend-postgres job: the older release's code builds and fills a database, then this release's code
upgrades it. Run each half from that release's backend/ directory, with the same database URL and master key:

    (cd old/backend && python ../../deploy/upgrade_check.py seed state.json)
    (cd backend && python ../deploy/upgrade_check.py verify state.json)

The seed uses only what an older release already had, so the same script works for any later release. It covers what
past upgrades put at risk: the AWS external IDs customers wrote into their roles (migration 17), credit packs granted
twice before migration 16, and scans, members and the audit log.
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.getcwd())

ORG, USER, SCAN = "org_upgrade_check", "usr_upgrade_check", "scan_upgrade_check"
TABLES = ("orgs", "users", "memberships", "scans", "audit", "credit_ledger")


def counts():
    from app import store
    return {t: store.q(f"SELECT COUNT(*) AS n FROM {t}", one=True)["n"] for t in TABLES}


def seed(path: str) -> None:
    from app import db, migrations, store
    from app.cloud import aws
    migrations.upgrade()
    now = time.time()
    store.x("INSERT INTO orgs (id, name, created, settings) VALUES (?,?,?,?)", (ORG, "Upgrade check", now, "{}"))
    store.x("INSERT INTO users (id, email, name, pw_hash, created) VALUES (?,?,?,?,?)",
            (USER, "upgrade-check@lab.test", "Upgrade", "not-a-real-hash", now))
    store.x("INSERT INTO memberships (org_id, user_id, role, created) VALUES (?,?,?,?)", (ORG, USER, "owner", now))
    db.save({"id": SCAN, "target": "https://shop.lab.test", "status": "completed", "created": now, "finished": now,
             "org_id": ORG, "summary": {"total": 1}, "findings": [{"id": "f1", "title": "Upgrade check finding"}]})
    for _ in range(2):   # a pack granted twice, as releases before migration 16 could
        store.x("INSERT INTO credit_ledger (org_id, period, delta, op, ref, user_id, ts) VALUES (?,?,?,?,?,?,?)",
                (ORG, "2026-12", 100, "credit_pack", "pay_upgrade_check", None, now))
    store.audit(ORG, USER, "upgrade.seed", "upgrade check")
    state = {"schema": max(migrations.applied()), "aws_external_id": aws.external_id(ORG), "counts": counts()}
    with open(path, "w") as f:
        json.dump(state, f, indent=1)
    print(f"seeded at schema {state['schema']}")


def verify(path: str) -> None:
    from app import config, db, migrations, store
    from app.cloud import aws
    state = json.load(open(path))
    assert migrations.pending(), "nothing to upgrade: the older release is not older"
    ran = migrations.upgrade()
    assert ran and not migrations.pending(), (ran, migrations.pending())
    assert counts() == state["counts"], (counts(), state["counts"])
    assert aws.external_id(ORG) == state["aws_external_id"], "the AWS external ID changed: customers' roles would break"
    doc = db.get(SCAN, ORG)
    assert doc and doc["findings"][0]["title"] == "Upgrade check finding"
    refs = sorted(r["ref"] for r in store.q("SELECT ref FROM credit_ledger WHERE org_id=? AND op='credit_pack'", (ORG,)))
    assert len(refs) == 2 and refs[0] == "pay_upgrade_check" and refs[1].startswith("pay_upgrade_check (repeat "), refs
    config.AUTO_MIGRATE = False
    migrations.startup()   # a node of this release starts against the upgraded database
    print(f"upgraded from schema {state['schema']} to {migrations.HEAD}: applied {ran}, data intact")


if __name__ == "__main__":
    {"seed": seed, "verify": verify}[sys.argv[1]](sys.argv[2])
