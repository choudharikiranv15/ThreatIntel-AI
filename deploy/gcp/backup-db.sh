#!/usr/bin/env bash
# Nightly backup of the ThreatIntel database. Runs as the bot account from its
# crontab:
#   30 2 * * * bash ~/ThreatIntel-AI/deploy/gcp/backup-db.sh
#
# Connects with the plugin's own least-privilege role over verified TLS, using
# the settings in ~/.openclaw/.env (never printed). Writes a compressed
# custom-format dump to ~/backups (mode 600), checks it by listing its
# contents, keeps 14 days of dumps but always the newest 3, and logs one line
# per run to ~/backups/backup.log. Exits non-zero on any failure.
#
# Restore into a scratch database (never production) with restore-db.sh, which
# skips the public schema's creation and refuses the production host.
set -euo pipefail
umask 077

ENV_FILE="${HOME}/.openclaw/.env"
DIR="${HOME}/backups"
KEEP_DAYS=14
KEEP_NEWEST=3
MIN_TABLES=14
PG_BIN=/usr/lib/postgresql/17/bin

mkdir -p "$DIR"
LOG="$DIR/backup.log"
stamp=$(date -u +%Y%m%dT%H%MZ)
out="$DIR/threatintel-$stamp.dump"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$LOG"; }
fail() { log "FAILED: $*"; rm -f "$out"; exit 1; }

[ -r "$ENV_FILE" ] || fail "cannot read the settings file"

# Only the database settings, read without evaluating the file.
read_env() { grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2-; }
export PGHOST="$(read_env THREATINTEL_DB_HOST)"
export PGPORT="$(read_env THREATINTEL_DB_PORT)"
export PGDATABASE="$(read_env THREATINTEL_DB_NAME)"
export PGUSER="$(read_env THREATINTEL_DB_USER)"
export PGPASSWORD="$(read_env THREATINTEL_DB_PASSWORD)"
export PGSSLMODE=verify-full
export PGSSLROOTCERT="$(read_env THREATINTEL_DB_SSL_CA)"
export PGCONNECT_TIMEOUT=15

[ -n "$PGHOST" ] && [ -n "$PGUSER" ] && [ -n "$PGPASSWORD" ] || fail "database settings missing"
[ -r "$PGSSLROOTCERT" ] || fail "database CA certificate missing"

# Every table has row-level security on; the role's policies let it read all
# rows, and pg_dump refuses to dump under row-level security unless told to.
"$PG_BIN/pg_dump" --format=custom --compress=6 --schema=public --no-owner --no-privileges --enable-row-security --file="$out" 2>>"$LOG" \
    || fail "pg_dump failed"

# A dump that cannot be listed, or holds fewer tables than expected, is not a backup.
tables=$("$PG_BIN/pg_restore" --list "$out" 2>/dev/null | grep -c " TABLE DATA public ") || true
[ "${tables:-0}" -ge "$MIN_TABLES" ] || fail "dump holds ${tables:-0} tables, expected at least $MIN_TABLES"

chmod 600 "$out"

# Retention: drop dumps older than KEEP_DAYS, but never the newest KEEP_NEWEST.
mapfile -t dumps < <(ls -1t "$DIR"/threatintel-*.dump 2>/dev/null)
for i in "${!dumps[@]}"; do
    [ "$i" -lt "$KEEP_NEWEST" ] && continue
    find "${dumps[$i]}" -mtime +"$KEEP_DAYS" -delete
done

log "ok: $(basename "$out") $(du -h "$out" | cut -f1) tables=$tables kept=$(ls -1 "$DIR"/threatintel-*.dump | wc -l)"
