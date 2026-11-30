#!/usr/bin/env bash
# Live evaluation: posts each question in deploy/eval/questions.json to a
# Discord channel, labelled as an automated test question, lets the bot answer
# there in its own session, and keeps each JSON result in /tmp/eval for grading.
# Run on the VM as the bot account. It posts in the channel, so use a test
# channel or tell the team first.
#
#   bash deploy/eval/run.sh channel:<id> [first-id] [last-id]
#   python3 deploy/eval/extract.py > /tmp/eval-summary.json
#
# Grade each answer against its "expect" list and the tool evidence the
# extractor collects. Never grade from the answer alone.
set -uo pipefail
export PATH="$HOME/.npm-global/bin:$HOME/.local/bin:/usr/local/bin:$PATH"

CH="${1:?usage: run.sh channel:<id> [first-id] [last-id]}"
FIRST="${2:-01}"
LAST="${3:-99}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT=/tmp/eval
STAMP="$(date -u +%Y%m%d%H%M)"

mkdir -p "$OUT"
rm -f "$OUT"/q*.json "$OUT"/q*.err "$OUT"/q*.txt "$OUT"/q*.label "$OUT"/progress.log

node "$REPO/deploy/eval/prepare.cjs" "$REPO" "$OUT" "$FIRST" "$LAST"

for f in "$OUT"/q*.txt; do
  n="$(basename "$f" .txt)"; n="${n#q}"
  timeout 60 openclaw message send --channel discord --target "$CH" \
    -m "**Evaluation ${n}** (automated test question): $(cat "$OUT/q${n}.label")" --json > /dev/null 2>&1
  start=$(date +%s)
  timeout 460 openclaw agent --session-key "agent:main:eval-${STAMP}-q${n}" --message-file "$f" \
    --deliver --reply-channel discord --reply-to "$CH" --json --timeout 420 > "$OUT/q${n}.json" 2> "$OUT/q${n}.err"
  echo "q${n} exit $? $(( $(date +%s) - start ))s" >> "$OUT/progress.log"
  sleep 60   # one question at a time: the VM and the model quotas are small
done

echo "done" >> "$OUT/progress.log"
