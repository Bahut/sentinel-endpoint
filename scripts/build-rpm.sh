#!/usr/bin/env bash
# Build the RPM from an existing portable archive: build-rpm.sh [DIST_DIR]. Needs rpm-build (see container-build.sh).
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
dist=${1:-${DIST_DIR:-$repo/dist}}
version=$(sed -n '0,/^version = "\(.*\)"/s//\1/p' "$repo/crates/sentinel/Cargo.toml")
tarball=$dist/sentinel-$version-linux-x86_64.tar.gz
[[ -f $tarball ]] || { echo "missing $tarball (run scripts/build-portable.sh first)" >&2; exit 1; }
grep -q "^Version:        $version\$" "$repo/packaging/rpm/sentinel.spec" || { echo "spec version differs from Cargo.toml" >&2; exit 1; }
top=$(mktemp -d); trap 'rm -rf -- "$top"' EXIT
mkdir -p "$top"/{SOURCES,SPECS,BUILD,RPMS,SRPMS}
cp "$tarball" "$top/SOURCES/"; cp "$repo/packaging/rpm/sentinel.spec" "$top/SPECS/"
rpmbuild -bb --define "_topdir $top" --define "_buildhost sentinel-build" --define "_source_date_epoch_from_changelog 1" \
    --define "use_source_date_epoch_as_buildtime 1" --define "clamp_mtime_to_source_date_epoch 1" "$top/SPECS/sentinel.spec"
cp "$top"/RPMS/x86_64/*.rpm "$dist/"
(cd "$dist" && sha256sum sentinel-*.rpm)
