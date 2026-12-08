#!/usr/bin/env bash
# Build dist/sentinel-VERSION-linux-x86_64.tar.gz (+ SHA256SUMS). Builds from source unless SENTINEL_BIN and
# SENTINEL_DESKTOP_BIN point at prebuilt binaries (used by tests and by the RPM build, which repackages these bytes).
# Deterministic packing: sorted names, fixed mtime (SOURCE_DATE_EPOCH or the last commit time), root ownership, gzip -n.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
version=$(sed -n '0,/^version = "\(.*\)"/s//\1/p' crates/sentinel/Cargo.toml)
dist=${DIST_DIR:-$repo/dist}
name=sentinel-$version-linux-x86_64
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 1700000000)}
export SOURCE_DATE_EPOCH=$epoch

cli=${SENTINEL_BIN:-}; gui=${SENTINEL_DESKTOP_BIN:-}
if [[ -z $cli ]]; then
    cargo build --release --locked
    cli=$repo/target/release/sentinel
fi
if [[ -z $gui ]]; then
    (cd desktop && npm ci --ignore-scripts && npm run build)
    (cd desktop/src-tauri && cargo build --release --locked)
    gui=$repo/desktop/src-tauri/target/release/sentinel-desktop
fi

stage=$(mktemp -d); trap 'rm -rf -- "$stage"' EXIT
root=$stage/$name
mkdir -p "$root"/{bin,share/{applications,icons,metainfo,sentinel/examples,licenses/sentinel,doc/sentinel}}
install -m 755 "$cli" "$root/bin/sentinel"
install -m 755 "$gui" "$root/bin/sentinel-desktop"
install -m 644 deploy/sentinel-desktop.desktop "$root/share/applications/"
install -m 644 desktop/src-tauri/icons/icon.png "$root/share/icons/sentinel-desktop.png"
install -m 644 packaging/appstream/io.github.bahut.sentinel.metainfo.xml "$root/share/metainfo/"
install -m 644 deploy/sentinel.service "$root/share/sentinel/sentinel.service"
install -m 644 deploy/trusted-apps.example.txt deploy/clamd-scan.example.conf "$root/share/sentinel/examples/"
install -m 644 deploy/sentinel.service.d/example.conf "$root/share/sentinel/examples/sentinel.service.d-example.conf"
# system sampler units: shipped for manual installation by an administrator; the RPM installs them (disabled)
install -m 644 deploy/sentinel-system.service deploy/sentinel-system.timer "$root/share/sentinel/examples/"
install -m 644 LICENSE "$root/share/licenses/sentinel/LICENSE"
if [[ -f ${THIRD_PARTY:-} ]]; then install -m 644 "$THIRD_PARTY" "$root/share/licenses/sentinel/THIRD_PARTY_LICENSES.txt"
else python3 scripts/third-party.py "$root/share/licenses/sentinel/THIRD_PARTY_LICENSES.txt"; chmod 644 "$root/share/licenses/sentinel/THIRD_PARTY_LICENSES.txt"; fi
for d in README.md CHANGELOG.md docs/INSTALL.md docs/PACKAGING.md docs/MIGRATION.md docs/KNOWN_LIMITATIONS.md; do
    [[ -f $d ]] && install -m 644 "$d" "$root/share/doc/sentinel/$(basename "$d")"
done
for f in install.sh uninstall.sh check-deps.sh; do install -m 755 "packaging/portable/$f" "$root/$f"; done
install -m 644 packaging/portable/sentinel-lib.sh "$root/sentinel-lib.sh"
printf 'version=%s\narch=x86_64\ntarget=fedora\ncommit=%s\n' "$version" "${SENTINEL_COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}" > "$root/VERSION"
chmod 644 "$root/VERSION"
(cd "$root" && find . -type f ! -name MANIFEST.sha256 -printf '%P\n' | LC_ALL=C sort | xargs sha256sum > MANIFEST.sha256 && chmod 644 MANIFEST.sha256)
find "$stage" -exec touch -h -d "@$epoch" {} +

mkdir -p "$dist"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" -C "$stage" -cf - "$name" | gzip -n -9 > "$dist/$name.tar.gz"
(cd "$dist" && sha256sum "$name.tar.gz")
