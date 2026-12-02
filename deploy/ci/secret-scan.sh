#!/usr/bin/env bash
# Fails if any tracked file holds something shaped like a credential.
# The only exceptions are the fake values the redaction tests need, listed
# below exactly; a real secret never matches one of them. Matches are shown
# with the value masked, so the CI log never repeats a secret.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

PATTERN='[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}'   # Discord bot token
PATTERN+='|\bsk-[A-Za-z0-9_-]{20,}'                                          # OpenAI / OpenRouter style key
PATTERN+='|AIza[0-9A-Za-z_-]{30,}'                                           # Google API key
PATTERN+='|postgres(ql)?://[^ :@/'"'"'"`]+:[^ @/'"'"'"`$<]+@'                # connection string with a password
PATTERN+='|-----BEGIN [A-Z ]*PRIVATE KEY-----'                               # private key
PATTERN+='|\b(AKIA|ASIA)[0-9A-Z]{16}\b'                                      # AWS access key
PATTERN+='|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}'    # GitHub token
PATTERN+='|\bxox[abprs]-[A-Za-z0-9-]{10,}'                                   # Slack token

# Fake values used by tests/test-disclosure-guard.ts and tests/test-privacy-logic.ts.
ALLOWED=(
    'postgresql://threatintel_app:hunter2hunter2@'
    '-----BEGIN OPENSSH PRIVATE KEY-----'
    'AKIAABCDEFGHIJKLMNOP'
    'sk-or-v1-0123456789abcdef0123456789abcdef'
)

found=0
while IFS= read -r hit; do
    file=${hit%%:*}; rest=${hit#*:}; line=${rest%%:*}; value=${rest#*:}
    allowed=0
    for fake in "${ALLOWED[@]}"; do [ "$value" = "$fake" ] && allowed=1; done
    [ "$allowed" = 1 ] && continue
    echo "possible secret: $file:$line: ${value:0:6}... (${#value} characters)"
    found=$((found + 1))
done < <(git ls-files -z | xargs -0 grep -nIoE "$PATTERN" 2>/dev/null || true)

if [ "$found" -gt 0 ]; then
    echo "Secret scan FAILED: $found possible secret(s). Remove them and rotate any that were real."
    exit 1
fi
echo "Secret scan passed: no credential-shaped values in tracked files."
