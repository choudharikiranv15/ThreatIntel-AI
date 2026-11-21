#!/usr/bin/env bash
# Lets many analysts use the bot at once without requests being lost.
#
#   bash concurrency.sh <guild id> <channel id> [<channel id> ...]
#
# - Each request in the listed channels gets its own Discord thread, so it is
#   its own session and runs in parallel with other people's requests (one
#   channel is otherwise one session, served one turn at a time).
#   Thread names come from the message, so no model call is spent on them.
# - The listed channels become the only ones the bot answers in.
# - Queued messages each get their own turn ("followup") instead of being
#   folded into someone else's, and up to 50 may wait per session.
# - Up to 6 turns run at once; the privacy gateway paces the model calls.
#
# Backs up openclaw.json first and restarts the gateway once.
set -euo pipefail
umask 077
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

[ $# -ge 2 ] || { sed -n '2,15p' "$0"; exit 1; }

S="$HOME/.openclaw"
backup="$S/openclaw.json.before-concurrency-$(date -u +%Y%m%d%H%M%S)"
cp -p "$S/openclaw.json" "$backup"

node -e '
const fs = require("fs");
const [guild, ...channels] = process.argv.slice(1);
for (const id of [guild, ...channels]) if (!/^\d{17,20}$/.test(id)) { console.error("not a Discord id: " + id); process.exit(1); }
const f = process.env.HOME + "/.openclaw/openclaw.json";
const c = JSON.parse(fs.readFileSync(f, "utf8"));
const g = (c.channels.discord.guilds = c.channels.discord.guilds || {})[guild] = c.channels.discord.guilds[guild] || {};
g.channels = g.channels || {};
for (const id of channels) {
  g.channels[id] = { ...(g.channels[id] || {}), enabled: true, autoThread: true, autoThreadName: "message", autoArchiveDuration: "1440" };
}
c.messages = c.messages || {};
c.messages.queue = { ...(c.messages.queue || {}), mode: "followup", byChannel: { ...((c.messages.queue || {}).byChannel || {}), discord: "followup" }, cap: 50, drop: "summarize", debounceMs: 500 };
c.agents.defaults.maxConcurrent = 6;
fs.writeFileSync(f, JSON.stringify(c, null, 2) + "\n", { mode: 0o600 });
console.log("channels with threads:", Object.keys(g.channels).length, "| queue:", c.messages.queue.mode, "cap", c.messages.queue.cap, "| parallel turns:", c.agents.defaults.maxConcurrent);' "$@"

since=$(date -u '+%Y-%m-%d %H:%M:%S')
systemctl --user restart --no-block openclaw-gateway.service
for i in $(seq 1 72); do
    journalctl --user -u openclaw-gateway.service --since "$since" --no-pager -o cat | grep -q 'channels resolved' && break
    sleep 5
done
J() { journalctl --user -u openclaw-gateway.service --since "$since" --no-pager -o cat; }
echo "service: $(systemctl --user is-active openclaw-gateway.service), discord reconnected: $(J | grep -c 'channels resolved')"
echo "config errors: $(J | grep -ciE 'invalid config' || true)"
echo "backup: ${backup/#$HOME/~} (restore it and restart to undo)"
