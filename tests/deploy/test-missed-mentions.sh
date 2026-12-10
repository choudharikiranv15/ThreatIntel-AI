#!/usr/bin/env bash
# Checks deploy/gcp/missed-mentions.mjs against a channel page shaped like
# `openclaw message read --json`, using the cases seen in #general.
#   bash tests/deploy/test-missed-mentions.sh
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT="$ROOT/deploy/gcp/missed-mentions.mjs"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
failures=0; cases=0
check() { cases=$((cases + 1)); if eval "$1"; then echo "  ✓ $2"; else failures=$((failures + 1)); echo "  ✗ $2"; fi; }

BOT=1538204745137655858
cat > "$W/page.json" << EOF
{ "payload": { "messages": [
  { "id": "100", "channel_id": "9", "type": 0, "flags": 0, "timestamp": "2026-12-08T06:26:25.455000+00:00", "content": "<@$BOT> investigate 35.239.162.20", "author": { "username": "analyst", "bot": false }, "mentions": [ { "id": "$BOT" } ] },
  { "id": "101", "channel_id": "9", "type": 0, "flags": 32, "timestamp": "2026-12-08T06:23:00.000000+00:00", "content": "<@$BOT> answered in its thread", "author": { "username": "analyst", "bot": false }, "mentions": [ { "id": "$BOT" } ], "thread": { "id": "101" } },
  { "id": "102", "channel_id": "9", "type": 0, "flags": 0, "timestamp": "2026-12-08T06:24:00.000000+00:00", "content": "<@$BOT> answered with a reply", "author": { "username": "analyst", "bot": false }, "mentions": [ { "id": "$BOT" } ] },
  { "id": "103", "channel_id": "9", "type": 19, "flags": 0, "timestamp": "2026-12-08T06:24:05.000000+00:00", "content": "here you go", "author": { "username": "ThreatIntel AI", "bot": true }, "message_reference": { "message_id": "102" } },
  { "id": "104", "channel_id": "9", "type": 0, "flags": 0, "timestamp": "2026-12-08T06:25:00.000000+00:00", "content": "no mention, just chat", "author": { "username": "analyst", "bot": false }, "mentions": [] },
  { "id": "105", "channel_id": "9", "type": 7, "flags": 0, "timestamp": "2026-12-08T06:25:10.000000+00:00", "content": "", "author": { "username": "newcomer", "bot": false }, "mentions": [] },
  { "id": "106", "channel_id": "9", "type": 0, "flags": 0, "timestamp": "2026-12-08T05:00:00.000000+00:00", "content": "<@$BOT> before the restart", "author": { "username": "analyst", "bot": false }, "mentions": [ { "id": "$BOT" } ] }
] } }
EOF

out=$(node "$SCRIPT" "$BOT" 2026-12-08T06:22:00Z 2026-12-08T06:27:00Z "$W/page.json")
check 'echo "$out" | grep -q "missed: 2026-12-08T06:26:25Z channel 9 message 100 from analyst: investigate 35.239.162.20"' "a mention in the restart window with no thread or reply is listed, without the mention markup"
check 'echo "$out" | grep -qx "missed mentions during the restart: 1"' "answered mentions (thread or reply), plain chat, join notices and messages outside the window are not"
check '! echo "$out" | grep -q "<@"' "no mention markup or user ids in the output"

echo "not json" > "$W/bad.json"
out=$(node "$SCRIPT" "$BOT" 2026-12-08T06:22:00Z 2026-12-08T06:27:00Z "$W/bad.json")
check 'echo "$out" | grep -q "could not read" && echo "$out" | grep -qx "missed mentions during the restart: 0"' "an unreadable page is reported, not fatal"

node "$SCRIPT" > /dev/null 2>&1; code=$?
check '[ "$code" = 2 ]' "missing arguments are refused"

echo "$cases cases, $failures failed"
if [ "$failures" -eq 0 ]; then echo "Missed mention tests PASSED"; else echo "Missed mention tests FAILED"; exit 1; fi
