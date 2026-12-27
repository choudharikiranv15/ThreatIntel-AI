#!/usr/bin/env bash
# Continuous deployment for the gateway VM, pulled by the VM itself: GitHub
# has no access to Google Cloud. Runs as the bot account from a systemd user
# timer (install-auto-deploy.sh), or by hand:
#
#   bash ~/ThreatIntel-AI/deploy/gcp/auto-deploy.sh            # deploy if main moved
#   bash ~/ThreatIntel-AI/deploy/gcp/auto-deploy.sh --dry-run  # check and download only
#
# A commit is deployed only when all of these hold:
#   - it is the head of main, and a fast-forward of what runs now;
#   - CI passed for exactly that commit (GitHub Actions, push to main);
#   - CI's package for it downloads, its checksum matches, and the commit and
#     version written inside it match;
#   - it has not failed a deploy before.
# Then: fast-forward the checkout, reinstall packages only if the lock file
# changed, swap in the built dist/ (no build on this VM), restart, and check
# health for up to 6 minutes. If the bot does not come back healthy, the
# previous version is put back and restarted, and the commit is never retried.
#
# Needs a read-only GitHub token (fine-grained, this repository only,
# Actions: read) in ~/.config/threatintel/github-token; without it, nothing
# happens. Log: ~/.local/state/threatintel-deploy/deploy.log
set -euo pipefail

SLUG="${TI_SLUG:-choudharikiranv15/ThreatIntel-AI}"
API="${TI_GITHUB_API:-https://api.github.com}"
APP="${TI_APP_DIR:-$HOME/ThreatIntel-AI}"
STATE="${TI_STATE_DIR:-$HOME/.local/state/threatintel-deploy}"
TOKEN_FILE="${TI_TOKEN_FILE:-$HOME/.config/threatintel/github-token}"
NOTIFY_FILE="${TI_NOTIFY_FILE:-$HOME/.config/threatintel/deploy-notify}"
SERVICE="openclaw-gateway.service"
# Channels checked after a restart for questions sent while the bot was down:
# TI_MENTION_CHANNELS (space-separated ids), else ~/.config/threatintel/mention-channels.
# Only Discord ids are kept: the list goes on a command line.
MENTION_FILE="${TI_MENTION_FILE:-$HOME/.config/threatintel/mention-channels}"
MENTION_CHANNELS="${TI_MENTION_CHANNELS:-}"
if [ -z "$MENTION_CHANNELS" ] && [ -r "$MENTION_FILE" ]; then MENTION_CHANNELS=$(cat "$MENTION_FILE"); fi
MENTION_CHANNELS=$(printf '%s' "$MENTION_CHANNELS" | tr -s '[:space:]' '\n' | grep -xE '[0-9]{17,20}' | tr '\n' ' ' || true)
HEALTH_SECONDS="${TI_HEALTH_SECONDS:-360}"
HEALTH_POLL="${TI_HEALTH_POLL:-10}"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

mkdir -p "$STATE"
chmod 700 "$STATE"

# A deploy updates this very file; bash reads scripts as it runs, so run a copy.
if [ -z "${TI_DEPLOY_COPY:-}" ]; then
    cp "$0" "$STATE/auto-deploy.running.sh"
    TI_DEPLOY_COPY=1 exec bash "$STATE/auto-deploy.running.sh" "$@"
fi

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$STATE/deploy.log"; }
notify() {
    # Optional: one line to a Discord channel named in deploy-notify (channel:<id>).
    [ -s "$NOTIFY_FILE" ] || return 0
    timeout 60 openclaw message send --channel discord --target "$(head -1 "$NOTIFY_FILE")" -m "$1" --json > /dev/null 2>&1 || true
}

# One deploy at a time.
if command -v flock > /dev/null; then
    exec 9> "$STATE/lock"
    flock -n 9 || exit 0
fi

[ -s "$TOKEN_FILE" ] || { [ -f "$STATE/no-token-logged" ] || { log "no GitHub token in $TOKEN_FILE: automatic deploys are off"; touch "$STATE/no-token-logged"; }; exit 0; }
rm -f "$STATE/no-token-logged"
TOKEN=$(head -1 "$TOKEN_FILE" | tr -d '\r\n ')

gh_api() {
    # Prints the body; fails on any HTTP error. The token never reaches argv:
    # curl reads the header from stdin.
    printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
        curl -fsS --max-time 60 --config - -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" "$@"
}
json() { python3 -c "import json,sys; d=json.load(sys.stdin); $1"; }

git -C "$APP" fetch -q origin main
TARGET=$(git -C "$APP" rev-parse origin/main)
CURRENT=$(git -C "$APP" rev-parse HEAD)

[ "$TARGET" = "$CURRENT" ] && exit 0
if grep -qx "$TARGET" "$STATE/failed" 2> /dev/null; then exit 0; fi
short=${TARGET:0:7}

if ! git -C "$APP" merge-base --is-ancestor "$CURRENT" "$TARGET"; then
    log "refused $short: not a fast-forward of the running ${CURRENT:0:7} (history rewritten?)"
    echo "$TARGET" >> "$STATE/failed"; notify "Deploy refused: $short is not a fast-forward of what runs."; exit 1
fi

# CI must have passed for exactly this commit.
runs=$(gh_api "$API/repos/$SLUG/actions/runs?head_sha=$TARGET&branch=main&event=push&per_page=20") || { log "GitHub API refused the request (token expired or wrong permissions?)"; exit 1; }
run_id=$(echo "$runs" | json 'r=[w for w in d.get("workflow_runs",[]) if w.get("name")=="CI" and w.get("conclusion")=="success"]; print(r[0]["id"] if r else "")')
if [ -z "$run_id" ]; then
    failed=$(echo "$runs" | json 'print(any(w.get("name")=="CI" and w.get("status")=="completed" and w.get("conclusion")!="success" for w in d.get("workflow_runs",[])))')
    if [ "$failed" = "True" ]; then
        log "skipped $short: CI did not pass"; echo "$TARGET" >> "$STATE/failed"; notify "Deploy skipped: CI failed for $short."
    fi
    exit 0   # otherwise CI is still running: try again on the next timer run
fi

# CI's package for this commit, checked before anything changes.
STAGE="$STATE/stage-$TARGET"
rm -rf "$STATE"/stage-*
mkdir -p "$STAGE"
artifacts=$(gh_api "$API/repos/$SLUG/actions/runs/$run_id/artifacts")
url=$(echo "$artifacts" | json "a=[x for x in d.get('artifacts',[]) if x['name']=='plugin-$TARGET' and not x.get('expired')]; print(a[0]['archive_download_url'] if a else '')")
[ -n "$url" ] || { log "no package from CI run $run_id for $short"; exit 1; }
gh_api -L -o "$STAGE/package.zip" "$url"
python3 -c "import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$STAGE/package.zip" "$STAGE"
(cd "$STAGE" && sha256sum -c --quiet "plugin-$TARGET.tar.gz.sha256") || { log "refused $short: package checksum does not match"; echo "$TARGET" >> "$STATE/failed"; exit 1; }
tar -xzf "$STAGE/plugin-$TARGET.tar.gz" -C "$STAGE"
want_version=$(git -C "$APP" show "$TARGET:package.json" | json 'print(d["version"])')
info_ok=$(json "print(d.get('commit')=='$TARGET' and d.get('version')=='$want_version')" < "$STAGE/dist/build-info.json")
[ "$info_ok" = "True" ] && [ -f "$STAGE/dist/index.js" ] || { log "refused $short: the package is not commit $short version $want_version"; echo "$TARGET" >> "$STATE/failed"; exit 1; }

if [ "$DRY_RUN" = 1 ]; then
    log "dry run: $short (version $want_version) passed CI run $run_id and its package checks out; nothing changed"
    rm -rf "$STAGE"; exit 0
fi

# Packages are reinstalled only when a dependency changed. Every release bumps
# the version inside package-lock.json too, and npm ci on this VM starves the
# bot for many minutes (2026-12-02), so the plugin's own version is ignored.
lock_deps() {
    git -C "$APP" show "$1:package-lock.json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
d.pop("version", None)
d.get("packages", {}).get("", {}).pop("version", None)
print(json.dumps(d, sort_keys=True))'
}
lock_changed=0
[ "$(lock_deps "$CURRENT")" = "$(lock_deps "$TARGET")" ] || lock_changed=1
running_version=$(json 'print(d["version"])' < "$APP/package.json")

healthy() {
    # The service is up, Discord connected, the privacy gateway listens, and the plugin loaded.
    local since=$1 waited=0 out
    while [ "$waited" -lt "$HEALTH_SECONDS" ]; do
        sleep "$HEALTH_POLL"; waited=$((waited + HEALTH_POLL))
        out=$(journalctl --user -u "$SERVICE" --since "$since" --no-pager -o cat 2> /dev/null || true)
        if echo "$out" | grep -qiE "failed during load|invalid config"; then return 1; fi
        if systemctl --user is-active --quiet "$SERVICE" &&
            echo "$out" | grep -q "channels resolved" &&
            echo "$out" | grep -q "privacy gateway listening"; then return 0; fi
    done
    return 1
}

restart_and_check() {
    local since
    since=$(date '+%Y-%m-%d %H:%M:%S')
    install -m 600 "$APP/deploy/workspace/AGENTS.md" "$HOME/.openclaw/workspace/AGENTS.md"
    RESTARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    systemctl --user restart "$SERVICE"
    healthy "$since"
}

# Discord does not deliver messages again to a bot that was offline: list the questions the restart dropped.
report_missed_mentions() {
    [ -n "$MENTION_CHANNELS" ] || return 0
    local out count
    # shellcheck disable=SC2086
    out=$(bash "$APP/deploy/gcp/missed-mentions.sh" "$RESTARTED_AT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" $MENTION_CHANNELS 2>&1) || true
    while IFS= read -r line; do [ -n "$line" ] && log "$line"; done <<< "$out"
    count=$(echo "$out" | grep -oE "during the restart: [0-9]+" | grep -oE "[0-9]+$" || echo 0)
    if [ "${count:-0}" -gt 0 ]; then notify "$count question(s) to the bot were sent during the restart and not answered: see deploy.log."; fi
    return 0
}

log "deploying $short (version $running_version -> $want_version), CI run $run_id"
git -C "$APP" merge -q --ff-only "$TARGET"
if [ "$lock_changed" = 1 ]; then
    log "package-lock.json changed: npm ci"
    if ! (cd "$APP" && NODE_OPTIONS=--max-old-space-size=700 nice -n 10 npm ci --no-fund --no-audit > "$STATE/npm-ci.log" 2>&1); then
        log "npm ci failed for $short: putting ${CURRENT:0:7} back"
        git -C "$APP" reset -q --hard "$CURRENT"
        (cd "$APP" && NODE_OPTIONS=--max-old-space-size=700 nice -n 10 npm ci --no-fund --no-audit > "$STATE/npm-ci-restore.log" 2>&1) || log "WARNING: npm ci for ${CURRENT:0:7} also failed: see npm-ci-restore.log before the next restart"
        echo "$TARGET" >> "$STATE/failed"; notify "Deploy of $short failed (npm ci); the running version was kept."; exit 1
    fi
fi

rm -rf "$APP/dist.previous"
mv "$APP/dist" "$APP/dist.previous"
mv "$STAGE/dist" "$APP/dist"
rm -rf "$STAGE"

if restart_and_check; then
    echo "$TARGET" > "$STATE/deployed"
    log "deployed $short (version $want_version): healthy"
    notify "Deployed $want_version ($short): healthy."
    report_missed_mentions
    exit 0
fi

log "$short was not healthy within ${HEALTH_SECONDS}s: rolling back to ${CURRENT:0:7}"
echo "$TARGET" >> "$STATE/failed"
rm -rf "$APP/dist.failed"
mv "$APP/dist" "$APP/dist.failed"
mv "$APP/dist.previous" "$APP/dist"
git -C "$APP" reset -q --hard "$CURRENT"
if [ "$lock_changed" = 1 ]; then
    (cd "$APP" && NODE_OPTIONS=--max-old-space-size=700 nice -n 10 npm ci --no-fund --no-audit > "$STATE/npm-ci-restore.log" 2>&1) || log "WARNING: npm ci for ${CURRENT:0:7} failed during rollback"
fi
if restart_and_check; then
    log "rolled back to ${CURRENT:0:7} (version $running_version): healthy"
    notify "Deploy of $want_version ($short) failed its health check and was rolled back to $running_version."
else
    log "ROLLBACK UNHEALTHY: ${CURRENT:0:7} did not come back healthy either: check the gateway now"
    notify "Deploy of $short failed and the rollback is not healthy: the bot needs attention."
fi
exit 1
