#!/bin/bash
# Replaces src/trusted_root.json with the current one of the Sigstore public
# good instance, and writes its hash to tools/trusted_root.lock.
#   tools/update_trusted_root.sh COMMIT   (a full commit ID of sigstore/root-signing)
# Do this on a machine with a network, before a release, when Sigstore has
# published new keys. Needs cosign, which checks the file through TUF, starting
# from the root that is built into cosign. GitHub alone is not trusted.
set -euo pipefail
commit=${1:?usage: tools/update_trusted_root.sh COMMIT}
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "give the full commit ID" >&2; exit 2; }
cd "$(dirname "$0")/.."
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
url="https://raw.githubusercontent.com/sigstore/root-signing/$commit/targets/trusted_root.json"
curl -fsSL --retry 3 -o "$work/new.json" "$url"
HOME="$work" TUF_ROOT="$work/tuf" cosign initialize > "$work/log" 2>&1 || { cat "$work/log" >&2; exit 1; }
# cosign keeps the files in a folder named after the server.
if ! cmp "$work/new.json" "$work"/tuf/*/targets/trusted_root.json; then
    echo "this commit does not have the file that Sigstore distributes now" >&2; exit 1
fi
cp "$work/new.json" src/trusted_root.json
sha256=$(sha256sum src/trusted_root.json | cut -d' ' -f1)
sed -i "s|^trusted_root.json .*|trusted_root.json $sha256 $url|" tools/trusted_root.lock
git --no-pager diff --stat -- src/trusted_root.json tools/trusted_root.lock
