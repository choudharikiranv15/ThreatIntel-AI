#!/usr/bin/env bash
# After a restart: lists questions to the bot sent while the gateway was down,
# so someone can answer them. Read-only: it reads recent channel messages and
# posts nothing. Run as the bot user.
#   bash missed-mentions.sh <since ISO> <until ISO> <channel id> [<channel id> ...]
# The bot's user id is read from OpenClaw's Discord account status.
set -uo pipefail

[ $# -ge 3 ] || { echo "usage: missed-mentions.sh <since ISO> <until ISO> <channel id> [...]"; exit 2; }
SINCE=$1; UNTIL=$2; shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/.npm-global/bin:$PATH"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

BOT=${TI_BOT_USER_ID:-}
if [ -z "$BOT" ]; then
    BOT=$(journalctl --user -u openclaw-gateway.service --since "-30min" --no-pager -o cat 2> /dev/null | grep -oE "client initialized as [0-9]+" | tail -1 | grep -oE "[0-9]+$")
fi
[ -n "$BOT" ] || { echo "missed mentions: the bot's user id is unknown (set TI_BOT_USER_ID)"; exit 0; }

pages=()
for channel in "$@"; do
    if openclaw message read --channel discord --target "channel:$channel" --limit 50 --json > "$WORK/$channel.json" 2> /dev/null; then
        pages+=("$WORK/$channel.json")
    else
        echo "missed mentions: could not read channel $channel"
    fi
done

[ ${#pages[@]} -gt 0 ] || exit 0
node "$HERE/missed-mentions.mjs" "$BOT" "$SINCE" "$UNTIL" "${pages[@]}"
