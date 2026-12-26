#!/bin/bash
# apt-snapshot SNAPSHOT PACKAGE...: installs packages from Ubuntu's archive as
# it was at SNAPSHOT. Runs in packaging/Containerfile, which says why.
set -euo pipefail
snapshot=$1; shift
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
dpkg-deb -x /opt/ca-certificates.deb "$work/ca"
cat "$work"/ca/usr/share/ca-certificates/mozilla/*.crt > "$work/ca.pem"
[ ! -s /run/secrets/extra_ca ] || cat /run/secrets/extra_ca >> "$work/ca.pem"
chmod -R a+rX "$work"  # apt downloads as the user _apt

rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/*
cat > /etc/apt/sources.list.d/snapshot.sources <<SOURCES
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/$snapshot
Suites: noble noble-updates noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
cat > "$work/apt.conf" <<CONF
Acquire::https::CAInfo "$work/ca.pem";
Acquire::Retries "5";
CONF
export APT_CONFIG="$work/apt.conf" DEBIAN_FRONTEND=noninteractive
apt-get update --error-on=any
apt-get install -y --no-install-recommends "$@"
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
