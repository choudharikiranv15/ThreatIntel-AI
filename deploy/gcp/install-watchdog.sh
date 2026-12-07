#!/usr/bin/env bash
# Health alerts for the gateway VM: a systemd user timer that runs watchdog.sh
# every 5 minutes and reports to a Healthchecks.io check. Run as the bot account:
#
#   bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh on       # install and start; asks for the ping URL if there is none
#   bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh url      # replace the ping URL
#   bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh check    # run the checks once now and show the result
#   bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh status   # timer and recent results
#   bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh off      # stop the checks (Healthchecks will then alert: pause it there first)
#
# Healthchecks.io: create a check with period 5 minutes and grace 10 minutes,
# add where it should alert you (email, Discord, phone), and copy its ping URL.
set -euo pipefail

CONF="$HOME/.config/threatintel"
UNITS="$HOME/.config/systemd/user"
STATE="$HOME/.local/state/threatintel-watchdog"
HERE="$(cd "$(dirname "$0")" && pwd)"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

set_url() {
    local value=""
    IFS= read -rsp "Healthchecks ping URL (https://hc-ping.com/...): " value || true
    echo >&2
    value=$(printf '%s' "$value" | tr -d '\r\n ')
    if ! [[ "$value" =~ ^https://[A-Za-z0-9.-]+/(ping/)?[A-Za-z0-9_-]{20,}(/[A-Za-z0-9_-]+)?$ ]]; then
        echo "That does not look like a Healthchecks ping URL; nothing changed." >&2
        exit 1
    fi
    # A first ping proves the URL works before it is kept.
    if ! printf 'watchdog installed\n' | curl -fsS --max-time 20 -o /dev/null --config <(printf 'url = "%s"\n' "$value") --data-binary @-; then
        echo "The ping URL did not answer; nothing changed." >&2
        exit 1
    fi
    mkdir -p "$CONF"; chmod 700 "$CONF"
    (umask 077; printf '%s\n' "$value" > "$CONF/healthcheck-url")
    unset value
    rm -f "$STATE/no-url-logged"
    echo "Ping URL stored in $CONF/healthcheck-url (mode 600); Healthchecks should now show the check as up."
}

install_units() {
    mkdir -p "$UNITS"
    cat > "$UNITS/threatintel-watchdog.service" << 'EOF'
[Unit]
Description=ThreatIntel AI health watchdog (reports to Healthchecks.io)

[Service]
Type=oneshot
Environment=PATH=%h/.npm-global/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/bin/bash %h/ThreatIntel-AI/deploy/gcp/watchdog.sh
Nice=10
TimeoutStartSec=3min
SuccessExitStatus=1
EOF
    cat > "$UNITS/threatintel-watchdog.timer" << 'EOF'
[Unit]
Description=Check the ThreatIntel AI gateway every 5 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
RandomizedDelaySec=20

[Install]
WantedBy=timers.target
EOF
    systemctl --user daemon-reload
}

case "${1:-}" in
    on)
        [ -s "$CONF/healthcheck-url" ] || set_url
        install_units
        systemctl --user enable --now threatintel-watchdog.timer
        echo "Health checks are on: every 5 minutes. Run '$0 check' to see the current result."
        ;;
    url) set_url ;;
    check)
        if bash "$HERE/watchdog.sh"; then echo "healthy"; else echo "unhealthy: $(tail -1 "$STATE/watchdog.log")"; fi
        ;;
    status)
        systemctl --user list-timers threatintel-watchdog.timer --no-pager 2> /dev/null || true
        echo "ping URL set: $([ -s "$CONF/healthcheck-url" ] && echo yes || echo no)"
        echo "failed checks in a row: $(cat "$STATE/failures" 2> /dev/null || echo 0)"
        tail -5 "$STATE/watchdog.log" 2> /dev/null || true
        ;;
    off)
        systemctl --user disable --now threatintel-watchdog.timer 2> /dev/null || true
        echo "Health checks are off. Pause the check in Healthchecks too, or it will alert."
        ;;
    *) sed -n '2,13p' "$0"; exit 1 ;;
esac
