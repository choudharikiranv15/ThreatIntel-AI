#!/usr/bin/env bash
# Restores a backup made by backup-db.sh into a SCRATCH database, to test it or
# to recover data from it. Never into production: it refuses the production
# host named in ~/.openclaw/.env.
#
#   PGHOST=<scratch host or socket dir> PGPORT=<port> PGUSER=<user> PGDATABASE=<scratch db> \
#     bash restore-db.sh ~/backups/threatintel-<stamp>.dump
#
# The dump holds the public schema's creation; every new database already has
# a public schema, so that one entry is skipped instead of failing the restore.
# The plugin's role is created without a login if the target lacks it, since
# the tables' row-level security policies name it.
set -euo pipefail

dump="${1:?usage: restore-db.sh <dump file>  (target database from PGHOST, PGPORT, PGUSER, PGDATABASE)}"
PG_BIN=/usr/lib/postgresql/17/bin

[ -r "$dump" ] || { echo "Cannot read $dump" >&2; exit 1; }
[ -n "${PGDATABASE:-}" ] || { echo "Set PGDATABASE (and PGHOST, PGPORT, PGUSER) to the scratch database." >&2; exit 1; }

production_host="$(grep -E '^THREATINTEL_DB_HOST=' "$HOME/.openclaw/.env" 2>/dev/null | tail -1 | cut -d= -f2-)"
if [ -n "$production_host" ] && [ "${PGHOST:-}" = "$production_host" ]; then
    echo "Refusing: PGHOST is the production database. Restore into a scratch database only." >&2
    exit 1
fi

list="$(mktemp)"
trap 'rm -f "$list"' EXIT

"$PG_BIN/pg_restore" --list "$dump" | grep -vE ' SCHEMA - public | COMMENT - SCHEMA public ' > "$list"

# The tables' row-level security policies name the plugin's role; a scratch
# server does not have it, so it is created there without a login.
"$PG_BIN/psql" -v ON_ERROR_STOP=1 -qc "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatintel_app') THEN CREATE ROLE threatintel_app NOLOGIN; END IF; END \$\$;" >/dev/null
"$PG_BIN/pg_restore" --no-owner --no-privileges --exit-on-error --use-list="$list" --dbname="$PGDATABASE" "$dump"

echo "Restored $(basename "$dump") into ${PGDATABASE}: $(grep -c ' TABLE DATA public ' "$list") tables."
