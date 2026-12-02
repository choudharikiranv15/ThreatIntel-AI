#!/usr/bin/env bash
# Packages the tested production build for the gateway VM, which installs it
# without building (a build on the 1 GB VM starves the bot). Runs in CI after
# every test has passed, on the exact commit that was tested.
#   release/plugin-<commit>.tar.gz          dist/ with dist/build-info.json
#   release/plugin-<commit>.tar.gz.sha256   its checksum
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

commit=$(git rev-parse HEAD)
version=$(node -p "require('./package.json').version")

[ -f dist/index.js ] || { echo "no dist/index.js: build first"; exit 1; }
grep -q "\"$version\"" dist/version.js || { echo "dist/version.js is not version $version"; exit 1; }
if find dist \( -name 'test-*.js' -o -name '*.test.js' \) | grep -q .; then
    echo "dist/ holds test files: the production build must not"; exit 1
fi

node -e '
const fs = require("fs"), crypto = require("crypto");
const [commit, version] = process.argv.slice(1);
const lock = crypto.createHash("sha256").update(fs.readFileSync("package-lock.json")).digest("hex");
fs.writeFileSync("dist/build-info.json", JSON.stringify({ commit, version, lockSha256: lock, node: process.version, builtAt: new Date().toISOString() }, null, 2) + "\n");
' "$commit" "$version"

mkdir -p release
tar -czf "release/plugin-$commit.tar.gz" dist
(cd release && sha256sum "plugin-$commit.tar.gz" > "plugin-$commit.tar.gz.sha256")

echo "packaged $version at $commit: $(du -h "release/plugin-$commit.tar.gz" | cut -f1), $(find dist -name '*.js' | wc -l) files"
