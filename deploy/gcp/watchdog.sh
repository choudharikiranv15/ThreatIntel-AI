#!/usr/bin/env bash
# Health watchdog for the gateway VM. Every 5 minutes (systemd user timer,
# install-watchdog.sh) it checks the bot and pings a Healthchecks.io check:
#
#   healthy              -> ping            (Healthchecks: up)
#   unhealthy twice      -> ping /fail      (Healthchecks alerts at once, with the reasons)
#   no ping at all       -> Healthchecks alerts after its grace time: the VM,
#                           the timer or this script is down
#
# Checks: the service is running; OpenClaw's own readiness (/readyz on the
# gateway's local port, a few milliseconds) says Discord is running, connected,
# not stuck and not silent for 30 minutes (a live but silent connection is how
# the 22-hour stall of 2026-11-30 looked), and its event loop is not degraded
# (how the freeze of 2026-12-01 looked); the privacy gateway listens; no plugin
# load failure or database login failure in the last 10 minutes; the last
# nightly backup succeeded within 26 hours; the disk is under 90% full. The
# first 6 minutes after a restart do not count against readiness.
#
# The ping URL is read from ~/.config/threatintel/healthcheck-url (mode 600)
# and passed to curl on stdin, never on a command line. Without it, nothing
# is sent. Log: ~/.local/state/threatintel-watchdog/watchdog.log
set -uo pipefail

STATE="${TI_WATCHDOG_STATE:-$HOME/.local/state/threatintel-watchdog}"
URL_FILE="${TI_HEALTHCHECK_URL_FILE:-$HOME/.config/threatintel/healthcheck-url}"
BACKUP_LOG="${TI_BACKUP_LOG:-$HOME/backups/backup.log}"
SERVICE="openclaw-gateway.service"
READYZ="${TI_READYZ_URL:-http://127.0.0.1:18789/readyz}"
GRACE_S=$((6 * 60))
DISK_LIMIT="${TI_DISK_LIMIT:-90}"

mkdir -p "$STATE"; chmod 700 "$STATE"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$STATE/watchdog.log"; }
problems=()

# 1. The service.
if ! systemctl --user is-active --quiet "$SERVICE"; then
    problems+=("the gateway service is not running")
fi
started=$(systemctl --user show "$SERVICE" -p ActiveEnterTimestamp --value 2> /dev/null)
uptime_s=$(( $(date +%s) - $(date -d "${started:-now}" +%s 2> /dev/null || date +%s) ))
starting=0; [ "$uptime_s" -lt "$GRACE_S" ] && starting=1

# 2. OpenClaw's readiness: its channel health (Discord) and its event loop.
ready=$(curl -sS --max-time 10 "$READYZ" 2> /dev/null)
verdict=$(printf '%s' "$ready" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("the gateway did not answer its readiness check"); sys.exit()
if not d.get("ready"):
    print("OpenClaw is not ready: %s (a channel is not running, disconnected, stuck, or silent for 30 minutes)" % ", ".join(map(str, d.get("failing") or ["unknown"])))
loop = d.get("eventLoop") or {}
if loop.get("degraded"):
    print("the event loop is degraded (%s; p99 delay %s ms): the VM is starved" % (", ".join(map(str, loop.get("reasons") or [])), loop.get("delayP99Ms", "?")))
' 2> /dev/null)
if [ -n "$verdict" ] && [ "$starting" = 0 ]; then
    while IFS= read -r line; do [ -n "$line" ] && problems+=("$line"); done <<< "$verdict"
fi

# 3. The privacy gateway (model calls go through it).
if [ "$starting" = 0 ] && ! ss -ltn 2> /dev/null | grep -q "127.0.0.1:18790"; then
    problems+=("the privacy gateway is not listening")
fi

# 4. Recent errors in the bot's own log.
recent=$(journalctl --user -u "$SERVICE" --since "-10min" --no-pager -o cat 2> /dev/null)
echo "$recent" | grep -qiE "failed during load|invalid config" && problems+=("the plugin failed to load")
echo "$recent" | grep -qi "password authentication failed" && problems+=("database logins are failing")

# 5. Last night's backup.
last=$(tail -1 "$BACKUP_LOG" 2> /dev/null)
when=$(echo "$last" | grep -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z')
if ! echo "$last" | grep -q " ok: "; then
    problems+=("the last backup failed")
elif [ -z "$when" ] || [ $(( $(date +%s) - $(date -d "$when" +%s) )) -gt $((26 * 3600)) ]; then
    problems+=("no successful backup in 26 hours")
fi

# 6. Disk.
used=$(df -P / 2> /dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}')
[ -n "$used" ] && [ "$used" -ge "$DISK_LIMIT" ] && problems+=("disk ${used}% full")

# Report.
ping() {
    # $1: "" or "/fail"; the body (stdin of the second curl) carries the reasons.
    [ -s "$URL_FILE" ] || return 0
    local url; url=$(head -1 "$URL_FILE" | tr -d '\r\n ')
    printf '%s\n' "${2:-ok}" | curl -fsS --max-time 20 --retry 2 -o /dev/null \
        --config <(printf 'url = "%s%s"\n' "$url" "$1") --data-binary @- || log "ping failed"
}

if [ ${#problems[@]} -eq 0 ]; then
    rm -f "$STATE/failures"
    ping ""
    [ -s "$URL_FILE" ] || { [ -f "$STATE/no-url-logged" ] || { log "no Healthchecks URL in $URL_FILE: checks run, nothing is sent"; touch "$STATE/no-url-logged"; }; }
    exit 0
fi

reason=$(printf '%s; ' "${problems[@]}"); reason=${reason%; }
count=$(( $(cat "$STATE/failures" 2> /dev/null || echo 0) + 1 ))
echo "$count" > "$STATE/failures"
log "unhealthy ($count in a row): $reason"
# One bad check can be a restart or a slow minute; two in a row (10 minutes) alert.
[ "$count" -ge 2 ] && ping "/fail" "ThreatIntel gateway unhealthy: $reason"
exit 1
