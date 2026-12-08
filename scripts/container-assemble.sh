#!/usr/bin/env bash
# Re-assemble archive + RPM from PREBUILT binaries (BIN_DIR with sentinel and sentinel-desktop) and the current scripts/docs,
# inside a clean fedora:44 container. Used when only packaging files changed after the binaries were built.
# Usage: container-assemble.sh BIN_DIR THIRD_PARTY_FILE OUT_DIR
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
bins=$(cd "${1:?BIN_DIR}" && pwd); third=$(readlink -f "${2:?THIRD_PARTY_FILE}"); out=${3:?OUT_DIR}; mkdir -p "$out"; out=$(cd "$out" && pwd)
epoch=$(git -C "$repo" log -1 --format=%ct); commit=$(git -C "$repo" rev-parse --short=12 HEAD)
src=$(mktemp -d); trap 'rm -rf -- "$src"' EXIT
(cd "$repo" && git ls-files -co --exclude-standard -z | tar --null -T - -cf - | tar -C "$src" -xf -)
docker run --rm -v "$src:/src:ro" -v "$bins:/bins:ro" -v "$third:/third.txt:ro" -v "$out:/out" \
    -e SOURCE_DATE_EPOCH="$epoch" -e SENTINEL_COMMIT="$commit" -e HOST_UID="$(id -u)" fedora:44 bash -c '
set -euo pipefail
dnf install -y -q git rpm-build systemd-rpm-macros tar gzip python3 >/dev/null
cp -a /src /build && cd /build
SENTINEL_BIN=/bins/sentinel SENTINEL_DESKTOP_BIN=/bins/sentinel-desktop THIRD_PARTY=/third.txt DIST_DIR=/out scripts/build-portable.sh
DIST_DIR=/out scripts/build-rpm.sh /out
chown -R "$HOST_UID:$HOST_UID" /out'
