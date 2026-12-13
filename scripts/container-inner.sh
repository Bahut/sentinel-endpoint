#!/usr/bin/env bash
# Runs inside the container started by container-build.sh.
set -euo pipefail
dnf install -y -q git gcc rust cargo gtk3-devel webkit2gtk4.1-devel dbus-devel openssl-devel nodejs npm python3 rpm-build \
    systemd-rpm-macros desktop-file-utils libappstream-glib rpmlint tar gzip >/dev/null
rm -rf /build && mkdir /build && cp -a /src/. /build/ && cd /build
export CARGO_HOME=/tmp/cargo
DIST_DIR=/out scripts/build-portable.sh
DIST_DIR=/out scripts/build-rpm.sh /out
{ echo "built-from-commit: ${SENTINEL_COMMIT:-unknown}"; echo "source-date-epoch: ${SOURCE_DATE_EPOCH:-unset}"; . /etc/os-release; echo "os: $PRETTY_NAME"; rpm -q rust cargo gcc rpm-build glibc webkit2gtk4.1-devel gtk3-devel; echo "node: $(node --version) npm: $(npm --version)"; } > /out/BUILD-INFO.txt
chown -R "$HOST_UID:$HOST_UID" /out
