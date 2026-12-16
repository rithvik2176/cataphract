#!/bin/sh
# Scheduled PostgreSQL backups (the compose `backup` service runs this in the postgres image).
#
# Every BACKUP_INTERVAL_HOURS (default 24) it:
#   1. writes a pg_dump custom-format dump to a temporary name (one consistent snapshot);
#   2. checks the dump is readable (pg_restore --list) and only then gives it its final name, so a half-written or
#      corrupt dump is never mistaken for a backup;
#   3. writes a SHA-256 checksum next to it;
#   4. deletes dumps older than BACKUP_KEEP_DAYS (default 30), but never the newest one.
#
# The dumps hold tenant data in clear (stored secrets stay Fernet-encrypted under CATAPHRACT_MASTER_KEY). The volume
# is on the same host as the database: the optional `offsite` service (deploy/offsite.sh) copies it off-host,
# encrypted. Prove the copies restore with deploy/restore_drill.py --from-dump.
#
# BACKUP_ONCE=1 takes one backup and exits (for cron, or before a key rotation or an upgrade). BACKUP_LABEL adds a
# suffix to the file name: the compose `pre-migrate-backup` service uses "pre-migrate" before every schema upgrade.
set -eu
: "${BACKUP_INTERVAL_HOURS:=24}"
: "${BACKUP_KEEP_DAYS:=30}"
: "${BACKUP_DIR:=/backups}"
: "${PGHOST:=db}"
: "${PGUSER:=cataphract}"
: "${PGDATABASE:=cataphract}"
export PGHOST PGUSER PGDATABASE
umask 077

backup() {
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="$BACKUP_DIR/cataphract-$ts${BACKUP_LABEL:+-$BACKUP_LABEL}.dump"
  if ! pg_dump -Fc --no-owner -f "$out.partial"; then
    echo "backup FAILED: pg_dump exited non-zero" >&2; rm -f "$out.partial"; return 1
  fi
  if ! pg_restore --list "$out.partial" >/dev/null; then
    echo "backup FAILED: the dump is not readable" >&2; rm -f "$out.partial"; return 1
  fi
  mv "$out.partial" "$out"
  (cd "$BACKUP_DIR" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
  # For /metrics and the "backup older than 26 hours" alert. Not fatal: the dump is good even if this fails.
  psql -q -v ON_ERROR_STOP=1 -c "INSERT INTO ops_events (name, ts, detail) VALUES ('backup', extract(epoch from now()), '$(basename "$out")')
    ON CONFLICT (name) DO UPDATE SET ts=excluded.ts, detail=excluded.detail" >/dev/null 2>&1 || echo "could not record the backup for monitoring" >&2
  # The offsite service can't reach the database; it leaves the time of its last good copy here.
  t=$(cat "$BACKUP_DIR/.offsite-ok" 2>/dev/null || true)
  case "$t" in
    ''|*[!0-9]*) ;;
    *) psql -q -v ON_ERROR_STOP=1 -c "INSERT INTO ops_events (name, ts, detail) VALUES ('offsite', $t, 'restic')
         ON CONFLICT (name) DO UPDATE SET ts=excluded.ts" >/dev/null 2>&1 || echo "could not record the offsite copy for monitoring" >&2 ;;
  esac
  newest=$(ls -1t "$BACKUP_DIR"/cataphract-*.dump | head -n 1)
  find "$BACKUP_DIR" -name 'cataphract-*.dump' -mtime +"$BACKUP_KEEP_DAYS" ! -path "$newest" -print | while read -r old; do
    rm -f "$old" "$old.sha256"
  done
  echo "backup ok: $(basename "$out") ($(du -h "$out" | cut -f1)); kept $(ls -1 "$BACKUP_DIR"/cataphract-*.dump | wc -l) dump(s)"
}

mkdir -p "$BACKUP_DIR"
if [ "${BACKUP_ONCE:-0}" = "1" ]; then
  backup
  exit $?
fi
while true; do
  backup || echo "backup failed; retrying at the next interval" >&2
  sleep $((BACKUP_INTERVAL_HOURS * 3600))
done
