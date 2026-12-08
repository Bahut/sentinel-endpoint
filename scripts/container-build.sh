#!/usr/bin/env bash
# Build everything (portable archive, RPM) from the working tree inside a clean fedora:latest container.
# Usage: container-build.sh OUT_DIR   (OUT_DIR receives the artifacts; the source tree is mounted read-only)
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:?output directory}; mkdir -p "$out"; out=$(cd "$out" && pwd)
epoch=$(git -C "$repo" log -1 --format=%ct); commit=$(git -C "$repo" rev-parse --short=12 HEAD)
src=$(mktemp -d); trap 'rm -rf -- "$src"' EXIT
(cd "$repo" && git ls-files -co --exclude-standard -z | tar --null -T - -cf - | tar -C "$src" -xf -)
docker run --rm -v "$src:/src:ro" -v "$out:/out" -e SOURCE_DATE_EPOCH="$epoch" -e SENTINEL_COMMIT="$commit" -e HOST_UID="$(id -u)" \
    fedora:${FEDORA_RELEASE:-44} bash /src/scripts/container-inner.sh
