#!/usr/bin/env bash
# Continuous deployment on the gateway VM: a systemd user timer that runs
# auto-deploy.sh every 5 minutes. Run as the bot account (see RUNBOOK.md):
#
#   bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh on       # install and start; asks for the token if there is none
#   bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh token    # replace the GitHub token
#   bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh status   # timer, last runs, what is deployed
#   bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh off      # stop automatic deploys
#
# The token: GitHub > Settings > Developer settings > Fine-grained tokens,
# resource owner your account, only this repository, permission
# Actions: read (Metadata: read is added by GitHub), nothing else.
set -euo pipefail

SLUG="choudharikiranv15/ThreatIntel-AI"
CONF="$HOME/.config/threatintel"
UNITS="$HOME/.config/systemd/user"
STATE="$HOME/.local/state/threatintel-deploy"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

set_token() {
    local value=""
    IFS= read -rsp "GitHub token (fine-grained, this repository only, Actions: read): " value || true
    echo >&2
    value=$(printf '%s' "$value" | tr -d '\r\n ')
    [ -n "$value" ] || { echo "Nothing entered; nothing changed." >&2; exit 1; }
    # Checked before it is stored: it must read this repository's Actions runs.
    if ! printf 'header = "Authorization: Bearer %s"\n' "$value" |
        curl -fsS --max-time 30 --config - -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/$SLUG/actions/runs?per_page=1" > /dev/null; then
        echo "GitHub refused that token for $SLUG's Actions; nothing changed." >&2
        exit 1
    fi
    mkdir -p "$CONF"; chmod 700 "$CONF"
    (umask 077; printf '%s\n' "$value" > "$CONF/github-token")
    unset value
    echo "Token stored in $CONF/github-token (mode 600)."
}

install_units() {
    mkdir -p "$UNITS"
    cat > "$UNITS/threatintel-deploy.service" << 'EOF'
[Unit]
Description=ThreatIntel AI continuous deployment (deploys main when CI passed)

[Service]
Type=oneshot
Environment=PATH=%h/.npm-global/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/bin/bash %h/ThreatIntel-AI/deploy/gcp/auto-deploy.sh
Nice=10
TimeoutStartSec=30min
EOF
    cat > "$UNITS/threatintel-deploy.timer" << 'EOF'
[Unit]
Description=Check for a new ThreatIntel AI release every 5 minutes

[Timer]
OnBootSec=10min
OnUnitActiveSec=5min
RandomizedDelaySec=30

[Install]
WantedBy=timers.target
EOF
    systemctl --user daemon-reload
}

case "${1:-}" in
    on)
        [ -s "$CONF/github-token" ] || set_token
        install_units
        systemctl --user enable --now threatintel-deploy.timer
        echo "Automatic deploys are on: every 5 minutes, main is deployed once CI has passed for it."
        echo "Log: $STATE/deploy.log"
        ;;
    token)
        set_token
        ;;
    off)
        systemctl --user disable --now threatintel-deploy.timer 2> /dev/null || true
        echo "Automatic deploys are off. Turn them on again with: $0 on"
        ;;
    status)
        systemctl --user list-timers threatintel-deploy.timer --no-pager 2> /dev/null || true
        echo "running: $(git -C "$HOME/ThreatIntel-AI" log --format='%h %s' -1)"
        echo "deployed by the pipeline: $(cat "$STATE/deployed" 2> /dev/null || echo none yet)"
        echo "commits that failed and will not be retried: $(wc -l < "$STATE/failed" 2> /dev/null || echo 0)"
        tail -5 "$STATE/deploy.log" 2> /dev/null || true
        ;;
    *)
        sed -n '2,13p' "$0"
        exit 1
        ;;
esac
