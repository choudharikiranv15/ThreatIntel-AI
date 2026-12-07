#!/usr/bin/env bash
# Drives deploy/gcp/watchdog.sh through healthy and unhealthy states against
# stand-ins for systemd, OpenClaw's readiness endpoint, the journal, the disk
# and Healthchecks.
#   bash tests/deploy/test-watchdog.sh
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT="$ROOT/deploy/gcp/watchdog.sh"
PY=""
for candidate in python3 python; do
    if command -v "$candidate" > /dev/null && "$candidate" -c "" 2> /dev/null; then PY=$(command -v "$candidate"); break; fi
done
[ -n "$PY" ] || { echo "python is needed"; exit 1; }
PING="https://hc-ping.example/0123456789abcdef0123456789abcdef"
failures=0; cases=0

pass() { cases=$((cases + 1)); echo "  ✓ $1"; }
fail() { cases=$((cases + 1)); failures=$((failures + 1)); echo "  ✗ $1"; }
check() { if eval "$1"; then pass "$2"; else fail "$2"; fi; }
utc() { date -u -d "$1" +%Y-%m-%dT%H:%M:%SZ; }

readyz() {
    # $1 ready, $2 failing (a JSON list), $3 event loop degraded
    printf '{"ready":%s,"failing":%s,"uptimeMs":7200000,"eventLoop":{"degraded":%s,"reasons":["event_loop_delay"],"delayP99Ms":9554}}' "$1" "$2" "$3" > "$FAKE/readyz.json"
}

setup() {
    W=$(mktemp -d); export HOME="$W/home"; FAKE="$W/fake"; BIN="$W/bin"
    mkdir -p "$HOME/.config/threatintel" "$HOME/backups" "$FAKE" "$BIN"
    export FAKE TI_WATCHDOG_STATE="$W/state"
    echo "$PING" > "$HOME/.config/threatintel/healthcheck-url"
    echo "$(utc '-3 hours') ok: threatintel-x.dump 676K tables=14 kept=10" > "$HOME/backups/backup.log"
    echo active > "$FAKE/active"
    date -d "-2 hours" "+%a %Y-%m-%d %H:%M:%S %Z" > "$FAKE/started"
    readyz true '[]' false
    echo "127.0.0.1:18790" > "$FAKE/listening"
    : > "$FAKE/journal"; echo 28 > "$FAKE/disk"; : > "$FAKE/pings"; : > "$FAKE/curl-argv"

    printf '%s\n' '#!/usr/bin/env bash' \
        'case "$*" in' \
        '  *is-active*) [ "$(cat "$FAKE/active")" = active ] ;;' \
        '  *ActiveEnterTimestamp*) cat "$FAKE/started" ;;' \
        'esac' > "$BIN/systemctl"
    printf '%s\n' '#!/usr/bin/env bash' 'cat "$FAKE/journal"' > "$BIN/journalctl"
    printf '%s\n' '#!/usr/bin/env bash' 'echo "State Recv-Q Send-Q Local"' \
        'while read -r l; do echo "LISTEN 0 511 $l 0.0.0.0:*"; done < "$FAKE/listening"' > "$BIN/ss"
    printf '%s\n' '#!/usr/bin/env bash' 'echo "Filesystem 1024-blocks Used Available Capacity Mounted"' \
        'echo "/dev/root 30000000 1 1 $(cat "$FAKE/disk")% /"' > "$BIN/df"
    # The readiness request is answered from readyz.json; a ping records its URL (read from --config) and body.
    printf '%s\n' '#!/usr/bin/env bash' \
        'case "$*" in *127.0.0.1:18789/readyz*) [ -f "$FAKE/no-status" ] && exit 7; cat "$FAKE/readyz.json"; exit 0 ;; esac' \
        'echo "$*" >> "$FAKE/curl-argv"' \
        'url=""; prev=""' \
        'for a in "$@"; do [ "$prev" = "--config" ] && url=$(sed -n "s/^url = \"\\(.*\\)\"\$/\\1/p" "$a"); prev=$a; done' \
        'body=$(cat)' \
        'echo "$url | $body" >> "$FAKE/pings"' > "$BIN/curl"
    printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$PY" > "$BIN/python3"
    chmod +x "$BIN"/*
    export PATH="$BIN:$PATH"
}

run() { bash "$SCRIPT" > /dev/null 2>&1 < /dev/null; echo $? > "$W/rc"; }
pings() { wc -l < "$FAKE/pings" | tr -d ' '; }
last_ping() { tail -1 "$FAKE/pings"; }

echo "watchdog:"

setup; run
check '[ "$(cat "$W/rc")" = 0 ] && [ "$(pings)" = 1 ] && last_ping | grep -q "^$PING | ok$"' "healthy: one ping to the check, not /fail"
check '! grep -q "$PING" "$FAKE/curl-argv" && ! grep -q "$PING" "$TI_WATCHDOG_STATE/watchdog.log" 2>/dev/null' "the ping URL never appears in a command line or the log"

setup; rm "$HOME/.config/threatintel/healthcheck-url"; run
check '[ "$(pings)" = 0 ] && grep -q "no Healthchecks URL" "$TI_WATCHDOG_STATE/watchdog.log"' "no ping URL: checks run, nothing is sent, and it says so"

setup; readyz false '["discord"]' false; run
check '[ "$(cat "$W/rc")" = 1 ] && [ "$(pings)" = 0 ]' "Discord failing once: no alert yet (could be a restart)"
run
check '[ "$(pings)" = 1 ] && last_ping | grep -q "^$PING/fail | ThreatIntel gateway unhealthy: OpenClaw is not ready: discord (a channel is not running, disconnected, stuck, or silent for 30 minutes)"' "Discord failing twice in a row (disconnected, or silent like the 22-hour stall): /fail with the reason"
readyz true '[]' false; run
check '[ "$(pings)" = 2 ] && last_ping | grep -q " | ok$" && [ ! -f "$TI_WATCHDOG_STATE/failures" ]' "recovered: an ok ping, and the failure count is reset"

setup; readyz true '[]' true; run; run
check 'last_ping | grep -q "/fail | .*the event loop is degraded (event_loop_delay; p99 delay 9554 ms): the VM is starved"' "event loop starved for 10 minutes (the 2026-12-01 freeze): alerted"

setup; date -d "-2 minutes" "+%a %Y-%m-%d %H:%M:%S %Z" > "$FAKE/started"; readyz false '["discord"]' true; : > "$FAKE/listening"; run
check '[ "$(cat "$W/rc")" = 0 ] && last_ping | grep -q " | ok$"' "two minutes after a restart: readiness and the privacy gateway are not held against it"

setup; touch "$FAKE/no-status"; run; run
check 'last_ping | grep -q "the gateway did not answer its readiness check"' "the gateway does not answer: alerted"

setup; echo inactive > "$FAKE/active"; run; run
check 'last_ping | grep -q "the gateway service is not running"' "service stopped: alerted"

setup; : > "$FAKE/listening"; run; run
check 'last_ping | grep -q "the privacy gateway is not listening"' "privacy gateway down: alerted"

setup; echo '[plugins] watch: check cycle failed: error: password authentication failed for user "threatintel_app"' > "$FAKE/journal"; run; run
check 'last_ping | grep -q "database logins are failing"' "database password rejected (the 2026-11-30 incident): alerted"

setup; echo "[plugins] threatintel-ai-engine failed during load" > "$FAKE/journal"; run; run
check 'last_ping | grep -q "the plugin failed to load"' "plugin failed to load: alerted"

setup; echo "$(utc '-1 hours') FAILED: pg_dump failed" >> "$HOME/backups/backup.log"; run; run
check 'last_ping | grep -q "the last backup failed"' "last backup failed (as on 2026-12-01): alerted"

setup; echo "$(utc '-30 hours') ok: threatintel-old.dump 676K tables=14 kept=10" > "$HOME/backups/backup.log"; run; run
check 'last_ping | grep -q "no successful backup in 26 hours"' "no backup for 30 hours: alerted"

setup; echo 95 > "$FAKE/disk"; run; run
check 'last_ping | grep -q "disk 95% full"' "disk 95% full: alerted"

setup; echo inactive > "$FAKE/active"; echo 95 > "$FAKE/disk"; run; run
check 'last_ping | grep -q "the gateway service is not running; .*disk 95% full"' "several problems: all named in one alert"

echo
if [ "$failures" -gt 0 ]; then echo "Watchdog tests FAILED: $failures of $cases"; exit 1; fi
echo "Watchdog tests PASSED ($cases checks)"
