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
# "08" and "09" are not numbers to bash arithmetic and printf (octal): read the hour as base 10, and refuse nonsense.
case "$HOUR" in ''|*[!0-9]*) echo "[backup] BACKUP_HOUR must be a number from 0 to 23 (got '$HOUR')" >&2; exit 2;; esac
HOUR=$((10#$HOUR))
[ "$HOUR" -le 23 ] || { echo "[backup] BACKUP_HOUR must be a number from 0 to 23 (got '$HOUR')" >&2; exit 2; }
PGPASSWORD="$(cat /run/secrets/db_password)"
export PGPASSWORD

dump() {
  local name tmp
  # A dump that was cut off (container stopped, disk full) leaves a .part file. Remove those older than an hour:
  # a younger one may belong to a dump running right now.
  find "$DIR" -maxdepth 1 -name '.suveren-*.dump.part' -mmin +60 -print -delete | sed 's/^/[backup] removed stale partial dump: /'
  name="suveren-$(date -u +%Y%m%d-%H%M%S).dump"
  tmp="$DIR/.$name.part"
  if pg_dump --format=custom --no-owner --file="$tmp" && pg_restore --list "$tmp" >/dev/null; then
    mv "$tmp" "$DIR/$name"
    # Owned by the person who installed, so they can copy it off the machine without being root.
    if [ -n "${BACKUP_OWNER:-}" ]; then chown "$BACKUP_OWNER" "$DIR/$name" || echo "[backup] could not give the dump to $BACKUP_OWNER (it stays readable by root only)" >&2; fi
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
