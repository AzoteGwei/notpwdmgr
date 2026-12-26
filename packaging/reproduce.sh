#!/bin/bash
# Builds the AppImage in the container of packaging/Containerfile and prints its
# SHA-256. Two people who run this on the same commit get the same number. Also
# writes the source of sq, which the LGPL requires beside the AppImage; its number
# may differ, because Cargo notes there when it asked the registry.
#
#   packaging/reproduce.sh [OUTPUT_FOLDER]      default: dist/
#
# Needs docker or podman, about 6 GB of disk, and 10 to 30 minutes. In a git
# clone it builds the last commit, not uncommitted changes. The network is only
# used to make the container and to download the pinned sources; the build itself
# runs without one.
#
#   NPW_ENGINE     docker or podman; default: the first one found
#   NPW_MIRROR     see tools/build-deps.sh
#   NPW_SIGNING_IDENTITY, NPW_SIGNING_ISSUER
#                  whose signature the program checks, compiled in. Public
#                  values; to reproduce a signed release, set what it was built with.
#   NPW_WORKDIR    path of the source inside the container; must not matter
#   NPW_RUN_ARGS   more arguments for the build container; must not matter either
#   NPW_EXTRA_CA   PEM file, when a proxy re-signs TLS. HTTPS_PROXY is passed on.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(realpath -m "${1:-dist}")
engine=${NPW_ENGINE:-$(command -v docker || command -v podman)} || { echo "docker or podman is needed" >&2; exit 1; }
inside=${NPW_WORKDIR:-/work/notpwdmgr}

build_net=() run_net=()
if [ -n "${NPW_EXTRA_CA:-}" ]; then
    build_net+=(--secret "id=extra_ca,src=$NPW_EXTRA_CA")
    run_net+=(-v "$(realpath "$NPW_EXTRA_CA"):/run/extra_ca.pem:ro" -e CURL_CA_BUNDLE=/run/extra_ca.pem -e SSL_CERT_FILE=/run/extra_ca.pem -e CARGO_HTTP_CAINFO=/run/extra_ca.pem)
fi
if [ -n "${HTTPS_PROXY:-}" ]; then
    # The proxy may listen on this machine's loopback address.
    build_net+=(--network host --build-arg HTTPS_PROXY)
    run_net+=(--network host -e HTTPS_PROXY)
fi
[ -z "${NPW_MIRROR:-}" ] || run_net+=(-e NPW_MIRROR)

work=$(mktemp -d "${TMPDIR:-/tmp}/npw-reproduce.XXXXXX"); trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
if git rev-parse --git-dir > /dev/null 2>&1; then
    git archive HEAD | tar x -C "$work/src"
    echo "source: commit $(git rev-parse HEAD)"
else
    tar c --exclude=./assets --exclude=./dist --exclude=./deps --exclude='./build*' . | tar x -C "$work/src"
    echo "source: this folder (not a git clone)"
fi

"$engine" build "${build_net[@]}" --target build --iidfile "$work/image" -f packaging/Containerfile packaging
image=$(cat "$work/image")

# The files made in the container should belong to the caller, not to root.
as_caller=(--user "$(id -u):$(id -g)")
if [ "$(id -u)" != 0 ]; then
    case "$("$engine" --version)" in *podman*) as_caller+=(--userns=keep-id) ;; esac
fi
in_container() { "$engine" run --rm --security-opt label=disable "${as_caller[@]}" -v "$work/src:$inside" "$@"; }
signing=(-e "NPW_SIGNING_IDENTITY=${NPW_SIGNING_IDENTITY:-}" -e "NPW_SIGNING_ISSUER=${NPW_SIGNING_ISSUER:-}")
read -ra more <<< "${NPW_RUN_ARGS:-}"
in_container "${run_net[@]}" "${signing[@]}" "$image" "$inside/packaging/container-build.sh" fetch
in_container --network none "${signing[@]}" "${more[@]}" "$image" "$inside/packaging/container-build.sh" build

mkdir -p "$out"
cp "$work"/src/dist/* "$out/"
echo
cat "$work"/src/dist/*.sha256
