#!/usr/bin/env bash
# Drives deploy/gcp/auto-deploy.sh through every outcome against stand-ins for
# GitHub, systemd and the journal: no network, no real service. Each case gets
# a fresh origin repository, app checkout and CI package.
#   bash tests/deploy/test-auto-deploy.sh
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT="$ROOT/deploy/gcp/auto-deploy.sh"
PY=""
for candidate in python3 python; do
    if command -v "$candidate" > /dev/null && "$candidate" -c "" 2> /dev/null; then PY=$(command -v "$candidate"); break; fi
done
[ -n "$PY" ] || { echo "python is needed"; exit 1; }
# Throwaway repositories: no line-ending conversion, whatever the machine's git settings.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=false
TOKEN="github_pat_TESTTOKEN_never_in_argv_0123456789"
failures=0; cases=0

pass() { cases=$((cases + 1)); echo "  ✓ $1"; }
fail() { cases=$((cases + 1)); failures=$((failures + 1)); echo "  ✗ $1"; }
check() { if eval "$1"; then pass "$2"; else fail "$2"; fi; }

setup() {
    W=$(mktemp -d); export HOME="$W/home"; FAKE="$W/fake"; BIN="$W/bin"
    mkdir -p "$HOME/.config/threatintel" "$HOME/.openclaw/workspace" "$FAKE" "$BIN"
    export FAKE TI_STATE_DIR="$W/state" TI_APP_DIR="$W/app" TI_HEALTH_SECONDS=3 TI_HEALTH_POLL=1
    export TI_GITHUB_API="https://api.test" TI_SLUG="owner/repo"

    git init -q --bare "$W/origin.git"
    git clone -q "$W/origin.git" "$W/seed" 2> /dev/null
    (cd "$W/seed" && git config user.email t@t && git config user.name t &&
        mkdir -p deploy/workspace deploy/gcp && echo "agents v1" > deploy/workspace/AGENTS.md &&
        printf '#!/usr/bin/env bash\necho "missed-mentions channels: ${*:3}"\necho "missed mentions during the restart: 2"\n' > deploy/gcp/missed-mentions.sh &&
        echo '{"version":"1.0.0"}' > package.json && lock 1.0.0 8.23.0 > package-lock.json &&
        git add -A && git commit -q -m c0 && git push -q origin HEAD:main 2> /dev/null)
    OLD=$(git -C "$W/seed" rev-parse HEAD)
    git clone -q -b main "$W/origin.git" "$TI_APP_DIR" 2> /dev/null
    mkdir -p "$TI_APP_DIR/dist" && echo "old build" > "$TI_APP_DIR/dist/index.js"
    (cd "$W/seed" && echo '{"version":"1.0.1"}' > package.json && lock 1.0.1 "${PG_NEXT:-8.23.0}" > package-lock.json && echo "agents v2" > deploy/workspace/AGENTS.md &&
        git commit -qam c1 && git push -q origin HEAD:main 2> /dev/null)
    NEW=$(git -C "$W/seed" rev-parse HEAD)
    echo "$TOKEN" > "$HOME/.config/threatintel/github-token"

    make_package "$NEW" "1.0.1"
    runs_json success
    printf '{"artifacts":[{"name":"plugin-%s","expired":false,"archive_download_url":"https://api.test/download/1"}]}' "$NEW" > "$FAKE/artifacts.json"
    : > "$FAKE/restarts"; : > "$FAKE/curl-argv"; : > "$FAKE/curl-stdin"

    cat > "$BIN/curl" << 'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FAKE/curl-argv"; cat >> "$FAKE/curl-stdin"
[ -f "$FAKE/api-down" ] && exit 22
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift 2;; http*) url=$1; shift;; *) shift;; esac; done
case "$url" in
  */actions/runs\?*) cat "$FAKE/runs.json";;
  */artifacts) cat "$FAKE/artifacts.json";;
  */download/*) cp "$FAKE/package.zip" "$out";;
  *) exit 22;;
esac
EOF
    cat > "$BIN/systemctl" << 'EOF'
#!/usr/bin/env bash
case "$*" in *restart*) echo restart >> "$FAKE/restarts";; esac
exit 0
EOF
    cat > "$BIN/journalctl" << 'EOF'
#!/usr/bin/env bash
n=$(wc -l < "$FAKE/restarts")
if [ -f "$FAKE/unhealthy-restarts" ] && [ "$n" -le "$(cat "$FAKE/unhealthy-restarts")" ]; then
  echo "[plugins] threatintel-ai-engine failed during load"
else
  echo "[discord] channels resolved: guild/channel"; echo "[plugins] threatintel privacy gateway listening on 127.0.0.1:18790"
fi
EOF
    printf '#!/usr/bin/env bash\necho "$*" >> "$FAKE/openclaw-calls"\nexit 0\n' > "$BIN/openclaw"
    printf '#!/usr/bin/env bash\necho "$*" >> "$FAKE/npm-calls"\nexit 0\n' > "$BIN/npm"
    printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$PY" > "$BIN/python3"
    chmod +x "$BIN"/*
    export PATH="$BIN:$PATH"
}

lock() { printf '{"name":"p","version":"%s","lockfileVersion":3,"packages":{"":{"name":"p","version":"%s"},"node_modules/pg":{"version":"%s"}}}' "$1" "$1" "$2"; }

make_package() {
    local commit=$1 version=$2 p="$FAKE/pkg"
    rm -rf "$p"; mkdir -p "$p/dist"
    echo "new build $version" > "$p/dist/index.js"
    printf '{"commit":"%s","version":"%s"}' "$commit" "$version" > "$p/dist/build-info.json"
    (cd "$p" && tar -czf "plugin-$commit.tar.gz" dist && sha256sum "plugin-$commit.tar.gz" > "plugin-$commit.tar.gz.sha256")
    "$PY" -c "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1],'w'); [z.write(sys.argv[2]+'/'+n, n) for n in sys.argv[3:]]" \
        "$FAKE/package.zip" "$p" "plugin-$commit.tar.gz" "plugin-$commit.tar.gz.sha256"
}

runs_json() {
    case $1 in
        success) printf '{"workflow_runs":[{"id":7,"name":"CI","status":"completed","conclusion":"success"}]}' ;;
        running) printf '{"workflow_runs":[{"id":7,"name":"CI","status":"in_progress","conclusion":null}]}' ;;
        failed) printf '{"workflow_runs":[{"id":7,"name":"CI","status":"completed","conclusion":"failure"}]}' ;;
    esac > "$FAKE/runs.json"
}

run_deploy() { bash "$SCRIPT" "$@" > "$W/out" 2>&1; echo $? > "$W/rc"; }
head_is() { [ "$(git -C "$TI_APP_DIR" rev-parse HEAD)" = "$1" ]; }
restarts() { wc -l < "$FAKE/restarts" | tr -d ' '; }

echo "auto-deploy:"

setup; rm "$HOME/.config/threatintel/github-token"; run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && grep -q "no GitHub token" "$TI_STATE_DIR/deploy.log"' "no token: nothing happens, and it says why"

setup; git -C "$TI_APP_DIR" fetch -q; git -C "$TI_APP_DIR" merge -q --ff-only "origin/main"; run_deploy
check '[ "$(cat "$W/rc")" = 0 ] && [ "$(restarts)" = 0 ] && [ ! -s "$FAKE/curl-argv" ]' "main has not moved: no GitHub call, no restart"

setup; runs_json running; run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && [ ! -s "$TI_STATE_DIR/failed" ]' "CI still running: waits, retries later"

setup; runs_json failed; run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && grep -qx "$NEW" "$TI_STATE_DIR/failed"' "CI failed: not deployed, never retried"

setup; run_deploy
check 'head_is "$NEW" && [ "$(restarts)" = 1 ] && grep -q "new build 1.0.1" "$TI_APP_DIR/dist/index.js" && grep -q "old build" "$TI_APP_DIR/dist.previous/index.js" && grep -qx "$NEW" "$TI_STATE_DIR/deployed" && grep -q "agents v2" "$HOME/.openclaw/workspace/AGENTS.md"' "green CI and a good package: deployed, restarted once, healthy, previous build kept"
check '! grep -q "$TOKEN" "$FAKE/curl-argv" && grep -q "$TOKEN" "$FAKE/curl-stdin" && ! grep -q "$TOKEN" "$TI_STATE_DIR/deploy.log" "$W/out"' "the token is passed on stdin, never in a command line, log or output"
run_deploy
check '[ "$(restarts)" = 1 ]' "run again: already deployed, nothing happens"

check '[ ! -s "$FAKE/npm-calls" ]' "only the plugin's version changed in the lock file: no npm ci"

PG_NEXT=8.24.0 setup; run_deploy
check 'head_is "$NEW" && grep -q "^ci" "$FAKE/npm-calls"' "a dependency changed: npm ci before the restart"

setup; echo 1 > "$FAKE/unhealthy-restarts"; run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 2 ] && grep -q "old build" "$TI_APP_DIR/dist/index.js" && grep -qx "$NEW" "$TI_STATE_DIR/failed" && grep -q "rolled back" "$TI_STATE_DIR/deploy.log" && grep -q "agents v1" "$HOME/.openclaw/workspace/AGENTS.md"' "unhealthy after restart: rolled back to the previous build and commit, restarted again"
run_deploy
check '[ "$(restarts)" = 2 ]' "a commit that failed is not retried"

setup; echo "tampered" >> "$FAKE/pkg/dist/index.js"; (cd "$FAKE/pkg" && tar -czf "plugin-$NEW.tar.gz" dist && "$PY" -c "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1],'w'); [z.write(sys.argv[2]+'/'+n, n) for n in sys.argv[3:]]" "$FAKE/package.zip" "$FAKE/pkg" "plugin-$NEW.tar.gz" "plugin-$NEW.tar.gz.sha256"); run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && grep -q "checksum" "$TI_STATE_DIR/deploy.log"' "package does not match its checksum: refused"

setup; make_package "$OLD" "1.0.1"; printf '{"artifacts":[{"name":"plugin-%s","expired":false,"archive_download_url":"https://api.test/download/1"}]}' "$NEW" > "$FAKE/artifacts.json"; (cd "$FAKE/pkg" && mv "plugin-$OLD.tar.gz" "plugin-$NEW.tar.gz" && sha256sum "plugin-$NEW.tar.gz" > "plugin-$NEW.tar.gz.sha256" && "$PY" -c "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1],'w'); [z.write(sys.argv[2]+'/'+n, n) for n in sys.argv[3:]]" "$FAKE/package.zip" "$FAKE/pkg" "plugin-$NEW.tar.gz" "plugin-$NEW.tar.gz.sha256"); run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && grep -q "is not commit" "$TI_STATE_DIR/deploy.log"' "package built from another commit: refused"

setup; git -C "$TI_APP_DIR" fetch -q; git -C "$TI_APP_DIR" merge -q --ff-only origin/main; (cd "$W/seed" && git reset -q --hard HEAD~1 && echo x > other && git add other && git commit -qm rewritten && git push -qf origin HEAD:main 2> /dev/null); run_deploy
check 'head_is "$NEW" && [ "$(restarts)" = 0 ] && grep -q "not a fast-forward" "$TI_STATE_DIR/deploy.log"' "main rewritten under the running commit: refused"

setup; run_deploy
check '! grep -q "missed-mentions" "$TI_STATE_DIR/deploy.log"' "no mention channels configured: no missed-mention check"

setup; printf '111111111111111111 abc;touch-x\n222222222222222222\n' > "$HOME/.config/threatintel/mention-channels"; echo "channel:333333333333333333" > "$HOME/.config/threatintel/deploy-notify"; run_deploy
check 'grep -q "missed-mentions channels: 111111111111111111 222222222222222222 *$" "$TI_STATE_DIR/deploy.log"' "mention channels from the file: only the ids are passed to the check"
check 'grep -q "2 question(s) to the bot" "$FAKE/openclaw-calls"' "missed questions are reported to the deploy-notify channel"

setup; touch "$FAKE/api-down"; run_deploy
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && grep -q "GitHub API refused" "$TI_STATE_DIR/deploy.log"' "GitHub API refuses the token: nothing changes"

setup; run_deploy --dry-run
check 'head_is "$OLD" && [ "$(restarts)" = 0 ] && grep -q "old build" "$TI_APP_DIR/dist/index.js" && grep -q "dry run" "$TI_STATE_DIR/deploy.log"' "dry run: checks CI and the package, changes nothing"

echo
if [ "$failures" -gt 0 ]; then echo "Auto-deploy tests FAILED: $failures of $cases"; exit 1; fi
echo "Auto-deploy tests PASSED ($cases checks)"
