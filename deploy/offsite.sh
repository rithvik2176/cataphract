#!/bin/sh
# Off-host copy of the backups volume (roadmap 4.2). The optional compose `offsite` service runs this in the restic
# image: COMPOSE_PROFILES=offsite in .env. restic encrypts on this host (AES-256, authenticated), so the storage
# provider only ever holds ciphertext, and every pack is checked against its hash when read back.
#
# Every OFFSITE_INTERVAL_HOURS (default 6) it:
#   1. creates the restic repository on first use;
#   2. snapshots /backups (only new data is uploaded; files still being written are skipped);
#   3. keeps snapshots from the last OFFSITE_KEEP_DAYS (default 30), always at least the newest, and prunes the rest;
#   4. reads back a random 5% of the stored data and fails if any of it doesn't decrypt and match its hash;
#   5. writes /backups/.offsite-ok, which the backup service reports to /metrics.
#
# RESTIC_PASSWORD is the only way to read the copy: keep it in your secret manager, not only on this host.
# OFFSITE_ONCE=1 makes one copy and exits.
set -eu
: "${RESTIC_REPOSITORY:?set RESTIC_REPOSITORY (for example s3:https://s3.eu-west-1.amazonaws.com/bucket/cataphract)}"
: "${RESTIC_PASSWORD:?set RESTIC_PASSWORD, and keep a copy off this host}"
: "${OFFSITE_INTERVAL_HOURS:=6}"
: "${OFFSITE_KEEP_DAYS:=30}"

copy() {
  restic cat config >/dev/null 2>&1 || restic init
  restic backup --host cataphract --tag cataphract --exclude '*.partial' --exclude '.offsite-ok' /backups
  restic forget --host cataphract --keep-within "${OFFSITE_KEEP_DAYS}d" --keep-last 1 --prune
  restic check --read-data-subset=5%
  date +%s > /backups/.offsite-ok
  echo "offsite copy ok"
}

if [ "${OFFSITE_ONCE:-0}" = "1" ]; then
  copy
  exit $?
fi
while true; do
  copy || echo "offsite copy FAILED; retrying at the next interval" >&2
  sleep $((OFFSITE_INTERVAL_HOURS * 3600))
done
