#!/bin/bash
# Nightly pg_dump of the bundled database, kept BACKUP_KEEP_DAYS days. Runs inside the `backup` service.
#   backup.sh        loop: one dump every night at BACKUP_HOUR:30 (container time, UTC)
#   backup.sh now    one dump right now, then exit (non-zero if it failed)
# The dump is written to a temporary name, checked with pg_restore --list, then renamed: a half-written
# file never looks like a backup. Old dumps are deleted only after a new one succeeded.
set -u
umask 077
DIR=/backups
KEEP="${BACKUP_KEEP_DAYS:-14}"
HOUR="${BACKUP_HOUR:-2}"
PGPASSWORD="$(cat /run/secrets/db_password)"
export PGPASSWORD

dump() {
  local name tmp
  name="suveren-$(date -u +%Y%m%d-%H%M%S).dump"
  tmp="$DIR/.$name.part"
  if pg_dump --format=custom --no-owner --file="$tmp" && pg_restore --list "$tmp" >/dev/null; then
    mv "$tmp" "$DIR/$name"
    echo "[backup] ok: $name ($(wc -c < "$DIR/$name") bytes)"
    find "$DIR" -maxdepth 1 -name 'suveren-*.dump' -mtime "+$KEEP" -print -delete | sed 's/^/[backup] removed old: /'
    return 0
  fi
  rm -f "$tmp"
  echo "[backup] FAILED: no dump written" >&2
  return 1
}

if [ "${1:-}" = "now" ]; then dump; exit $?; fi

touch /tmp/started
echo "[backup] every night at $(printf '%02d' "$HOUR"):30 UTC, keeping $KEEP days"
while true; do
  now=$(date +%s)
  next=$(date -d "today $(printf '%02d' "$HOUR"):30" +%s)
  [ "$next" -le "$now" ] && next=$(date -d "tomorrow $(printf '%02d' "$HOUR"):30" +%s)
  sleep $((next - now))
  dump || true
done
