#!/usr/bin/env bash
# Build everything (portable archive, RPM) from the working tree inside a clean Fedora 44 container whose base image is
# pinned by digest (override with FEDORA_IMAGE). Packages installed by dnf at build time are NOT pinned; BUILD-INFO.txt
# records their versions so that drift between two builds is visible.
# Usage: container-build.sh OUT_DIR   (OUT_DIR receives the artifacts; the source tree is mounted read-only)
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:?output directory}; mkdir -p "$out"; out=$(cd "$out" && pwd)
epoch=$(git -C "$repo" log -1 --format=%ct); commit=$(git -C "$repo" rev-parse --short=12 HEAD)
src=$(mktemp -d); trap 'rm -rf -- "$src"' EXIT
(cd "$repo" && git ls-files -co --exclude-standard -z | tar --null -T - -cf - | tar -C "$src" -xf -)
docker run --rm -v "$src:/src:ro" -v "$out:/out" -e SOURCE_DATE_EPOCH="$epoch" -e SENTINEL_COMMIT="$commit" -e HOST_UID="$(id -u)" \
    "${FEDORA_IMAGE:-fedora@sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e}" bash /src/scripts/container-inner.sh
