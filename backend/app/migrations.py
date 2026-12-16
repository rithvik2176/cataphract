"""Versioned schema migrations.

Before this module the schema was created by idempotent `init()` functions (CREATE TABLE IF NOT EXISTS, add_column)
that every node ran on every start, with no record of what a database contained, and two PostgreSQL nodes starting at
once could race on the same ALTER TABLE. Now:

  * Version 1, the baseline, is that existing idempotent schema code (store.init()'s tables). An existing database is
    recorded as being at the baseline without any data being touched.
  * Every later schema change is a numbered entry in MIGRATIONS, applied once, in order, and recorded in
    `schema_migrations`. New schema changes go here, not into an init() function.
  * All schema work runs under a lock: a PostgreSQL advisory lock held on a dedicated connection (released by the
    server even if the process dies), or an in-process lock for SQLite (one writer process by design).
  * Migrations must be idempotent (add_column, CREATE ... IF NOT EXISTS): SQLite and PostgreSQL differ in which DDL is
    transactional, so a migration interrupted half-way is simply run again.

    python -m app.migrate status      what the database has and what this release would apply
    python -m app.migrate upgrade     apply pending migrations (what the compose `migrate` service runs)

With CATAPHRACT_AUTO_MIGRATE=1 (the default) each node upgrades at startup, serialized by the lock. With 0, nodes
refuse to start until the database is current, so a deployment pipeline controls exactly when the schema changes.
"""
from __future__ import annotations

import contextlib
import logging
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from . import config, db

log = logging.getLogger("cataphract.migrations")
LOCK_ID = 0x43415441  # "CATA": the advisory-lock key for schema work
BASELINE = 1

TABLE = """CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied {FLOAT} NOT NULL)"""

EMAIL_VERIFY_SCHEMA = """
CREATE TABLE IF NOT EXISTS email_verifications (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, email TEXT NOT NULL, created {FLOAT} NOT NULL,
  expires {FLOAT} NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_email_verifications_user ON email_verifications(user_id)
"""


def _m2_email_verification(d: db.Database):
    # Default 1: every account that exists before this migration (and every admin-created, SSO or operator account
    # inserted later without the column) counts as verified. Only self-registration sets 0 when verification is on.
    d.add_column("users", "email_verified INTEGER NOT NULL DEFAULT 1")
    d.script(EMAIL_VERIFY_SCHEMA)


def _m3_retention_indexes(d: db.Database):
    # The retention sweep deletes by age; without these it would scan whole tables.
    d.script("""
      CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts);
      CREATE INDEX IF NOT EXISTS ix_scans_created ON scans(created);
      CREATE INDEX IF NOT EXISTS ix_alert_deliveries_ts ON alert_deliveries(ts)""")


def _m4_cli_auth(d: db.Database):
    from . import cli_auth
    d.script(cli_auth.SCHEMA)


def _m5_projects(d: db.Database):
    # CLI projects are repository rows: `source` says where the code comes from (clone | cli), `consent` what source
    # code the organization agreed to upload, `remote_fingerprint` the normalised remote used to link a checkout.
    d.add_column("repositories", "source TEXT NOT NULL DEFAULT 'clone'")
    d.add_column("repositories", "consent TEXT")
    d.add_column("repositories", "remote_fingerprint TEXT")
    d.script("CREATE INDEX IF NOT EXISTS ix_repositories_remote ON repositories(org_id, remote_fingerprint)")
    from .projects import normalize_remote
    for r in d.query("SELECT id, clone_url, provider FROM repositories WHERE remote_fingerprint IS NULL"):
        key = normalize_remote(r["clone_url"]) if r["provider"] in ("github", "gitlab") else None
        if key:
            d.execute("UPDATE repositories SET remote_fingerprint=? WHERE id=?", (key, r["id"]))


def _m6_snapshots_analyses(d: db.Database):
    from . import snapshots
    from .services import analysis_service
    d.script(snapshots.SCHEMA)
    d.script(analysis_service.SCHEMA)


def _m7_findings_index(d: db.Database):
    from . import findings_index
    d.script(findings_index.SCHEMA)
    findings_index.backfill(d)


AWS_REMNANT = r"\*{4}([0-9A-Z]{16})(?![0-9A-Za-z])"
SCRUB_COLUMNS = (("findings", "id", "detail"), ("repositories", "id", "intel"), ("code_analyses", "id", "result"),
                 ("scans", "id", "doc"))


def scrub_aws_remnants(text: str) -> str:
    """The AWS key signature once captured only its prefix, so stored findings masked "AKIA" as "****" and kept the
    key's other 16 characters. Mask those as the engine masks keys now (only the last four characters shown)."""
    import re
    return re.sub(AWS_REMNANT, lambda m: "****" + "*" * 12 + m.group(1)[-4:], text)


def _m8_scrub_aws_key_remnants(d: db.Database):
    for table, pk, col in SCRUB_COLUMNS:
        try:
            rows = d.query(f"SELECT {pk} AS k, {col} AS v FROM {table} WHERE {col} LIKE ?", ("%****%",))
        except Exception:  # table not present in this deployment
            continue
        for r in rows:
            fixed = scrub_aws_remnants(r["v"] or "")
            if fixed != r["v"]:
                d.execute(f"UPDATE {table} SET {col}=? WHERE {pk}=?", (fixed, r["k"]))


def _m9_remediation_decisions(d: db.Database):
    # Who approved which fix (and through which credential), and every time a patch was handed to a CLI to apply.
    d.script("""
      CREATE TABLE IF NOT EXISTS remediation_approvals (
        id TEXT PRIMARY KEY, org_id TEXT NOT NULL, job_id TEXT NOT NULL, tier TEXT, decision TEXT NOT NULL,
        decided_by TEXT, via TEXT, device_id TEXT, base_commit TEXT, created {FLOAT} NOT NULL);
      CREATE INDEX IF NOT EXISTS ix_remediation_approvals_job ON remediation_approvals(org_id, job_id);
      CREATE TABLE IF NOT EXISTS apply_grants (
        id TEXT PRIMARY KEY, org_id TEXT NOT NULL, job_id TEXT NOT NULL, user_id TEXT, device_id TEXT, via TEXT,
        diff_sha256 TEXT NOT NULL, base_commit TEXT, created {FLOAT} NOT NULL, reported {FLOAT}, result TEXT, head_commit TEXT);
      CREATE INDEX IF NOT EXISTS ix_apply_grants_job ON apply_grants(org_id, job_id)""")


def _m10_code_verifications(d: db.Database):
    # One verification record for web retests and code re-analysis: which kind, which indexed finding, which upload.
    from . import verify
    d.script(verify.SCHEMA)  # the table predates versioned migrations; make sure it exists before altering it
    d.add_column("finding_verifications", "source TEXT")
    d.add_column("finding_verifications", "finding_index_id TEXT")
    d.add_column("finding_verifications", "snapshot_id TEXT")
    d.add_column("finding_verifications", "via TEXT")


def _m11_evidence(d: db.Database):
    # Security-intelligence evidence (SI-S3): what each assessment rests on, with checkable locators.
    from .services import assessment_service
    d.script(assessment_service.EVIDENCE_SCHEMA)


def _m12_assessments(d: db.Database):
    # Per-finding assessments with history; the latest verdict is mirrored into findings for sorting and filtering.
    from .services import assessment_service
    d.script(assessment_service.ASSESSMENT_SCHEMA)
    d.add_column("findings", "exploitability TEXT")
    d.add_column("findings", "priority_score {FLOAT}")


def _m13_attack_graphs(d: db.Database):
    # Persisted attack graphs, owner-set asset <-> repository links, and the correlator's web <-> code links (SI-S5).
    from .services import graph_service
    d.script(graph_service.SCHEMA)


def _m14_reasoning(d: db.Database):
    # Opt-in AI reasoning about assessments (SI-S7): runs and their cited, sanitised output; never the verdicts.
    from .services import reasoning_service
    d.script(reasoning_service.SCHEMA)


def _m15_model_extensions(d: db.Database):
    # Sanitizers an operator accepted from AI adjudications; applied by the next analysis, revocable, audited.
    from .services import reasoning_service
    d.script(reasoning_service.MODEL_SCHEMA)


def _m16_one_pack_per_payment(d: db.Database):
    # A credit pack is granted once per payment reference. Repeats recorded before this keep their row (the ledger is
    # history) under a distinct reference, so the index can be built.
    d.execute("""UPDATE credit_ledger SET ref = ref || ' (repeat ' || id || ')' WHERE op='credit_pack' AND ref <> '' AND id NOT IN
                 (SELECT MIN(id) FROM credit_ledger WHERE op='credit_pack' GROUP BY org_id, ref)""")
    d.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_ledger_pack ON credit_ledger(org_id, ref) WHERE op='credit_pack' AND ref <> ''")


def _m17_aws_external_ids(d: db.Database):
    # Store each organization's AWS external ID, keeping the value customers were shown until now.
    from .cloud import aws
    d.add_column("orgs", "aws_external_id TEXT")
    for r in d.query("SELECT id FROM orgs WHERE aws_external_id IS NULL"):
        d.execute("UPDATE orgs SET aws_external_id=? WHERE id=? AND aws_external_id IS NULL", (aws.derived_external_id(r["id"]), r["id"]))


def _m18_ops_events(d: db.Database):
    # Operational events written from outside the app (the backup service records each good dump), for /metrics.
    d.script("CREATE TABLE IF NOT EXISTS ops_events (name TEXT PRIMARY KEY, ts {FLOAT} NOT NULL, detail TEXT)")


# (version, name, function). Append only; never renumber or edit a released entry.
MIGRATIONS: List[Tuple[int, str, Callable[[db.Database], None]]] = [
    (2, "email verification", _m2_email_verification),
    (3, "retention indexes", _m3_retention_indexes),
    (4, "cli device authorization", _m4_cli_auth),
    (5, "cli projects and consent", _m5_projects),
    (6, "snapshots and code analyses", _m6_snapshots_analyses),
    (7, "finding index", _m7_findings_index),
    (8, "scrub unmasked AWS key remnants", _m8_scrub_aws_key_remnants),
    (9, "remediation approvals and apply grants", _m9_remediation_decisions),
    (10, "code verifications", _m10_code_verifications),
    (11, "security-intelligence evidence", _m11_evidence),
    (12, "finding assessments", _m12_assessments),
    (13, "attack graphs and asset repositories", _m13_attack_graphs),
    (14, "assessment reasoning", _m14_reasoning),
    (15, "accepted sanitizers", _m15_model_extensions),
    (16, "one credit pack per payment", _m16_one_pack_per_payment),
    (17, "stored AWS external IDs", _m17_aws_external_ids),
    (18, "operational events", _m18_ops_events),
]
HEAD = max([BASELINE] + [v for v, _, _ in MIGRATIONS])

_local = threading.RLock()


@contextlib.contextmanager
def schema_lock(d: Optional[db.Database] = None):
    d = d or db.database()
    with _local:
        if d.dialect != "postgres":
            yield
            return
        import psycopg
        # A connection of its own, never one from the pool: the pool may be size 1, and the lock must outlive any
        # statement the migrations run.
        with psycopg.connect(d.url, autocommit=True) as c:
            c.execute("SELECT pg_advisory_lock(%s)", (LOCK_ID,))
            try:
                yield
            finally:
                c.execute("SELECT pg_advisory_unlock(%s)", (LOCK_ID,))


def applied(d: Optional[db.Database] = None) -> Dict[int, Dict]:
    d = d or db.database()
    d.script(TABLE)
    return {int(r["version"]): r for r in d.query("SELECT version, name, applied FROM schema_migrations ORDER BY version")}


def _record(d: db.Database, version: int, name: str):
    d.execute("INSERT INTO schema_migrations (version, name, applied) VALUES (?,?,?) ON CONFLICT (version) DO NOTHING",
              (version, name, time.time()))


def apply_versioned(d: Optional[db.Database] = None) -> List[int]:
    """Apply every pending numbered migration. Callers hold the schema lock, except tests and tools that own the
    database outright (store.init() calls this so a freshly initialised database is always at HEAD)."""
    d = d or db.database()
    done = applied(d)
    if BASELINE not in done:
        _record(d, BASELINE, "baseline")
    ran = []
    for version, name, fn in MIGRATIONS:
        if version in done:
            continue
        log.info("applying migration %d: %s", version, name)
        fn(d)
        _record(d, version, name)
        ran.append(version)
    newer = [v for v in done if v > HEAD]
    if newer:
        log.warning("database schema version %d is newer than this release (%d): an older release is running against a "
                    "newer database", max(newer), HEAD)
    return ran


def pending(d: Optional[db.Database] = None) -> List[int]:
    done = applied(d)
    return [v for v in [BASELINE] + [v for v, _, _ in MIGRATIONS] if v not in done]


def upgrade() -> List[int]:
    """Baseline schema plus pending migrations, under the schema lock."""
    from . import store
    d = db.database()
    with schema_lock(d):
        newer = newer_than_release(d)
        if newer:
            raise SystemExit(f"Refusing to migrate: the database is at schema version {newer}, newer than this release "
                             f"({HEAD}).")
        before = set(applied(d))
        store.init()  # idempotent baseline; ends with apply_versioned()
        return sorted(set(applied(d)) - before)


def newer_than_release(d: Optional[db.Database] = None) -> Optional[int]:
    """The database's schema version when a newer release has upgraded it past this one, else None."""
    top = max(applied(d) or [0])
    return top if top > HEAD else None


def startup():
    """Called by every node before it serves or works."""
    newer = newer_than_release()
    if newer:
        # An older release on a newer schema can misread or damage data. To go back after an upgrade, restore the
        # backup taken before it (docs/OPERATIONS.md, "Roll back an upgrade").
        raise SystemExit(f"Refusing to start: the database is at schema version {newer}, newer than this release "
                         f"({HEAD}). Deploy the newer release, or restore the backup taken before the upgrade.")
    if config.AUTO_MIGRATE:
        ran = upgrade()
        if ran:
            log.info("schema now at version %d (applied %s)", HEAD, ", ".join(map(str, ran)))
        return
    missing = pending()
    if missing:
        raise SystemExit(f"Refusing to start: the database is missing schema migrations {missing}. Run "
                         "`python -m app.migrate upgrade` (or the compose `migrate` service) first, or set "
                         "CATAPHRACT_AUTO_MIGRATE=1.")
