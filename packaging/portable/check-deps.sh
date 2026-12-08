#!/usr/bin/env bash
# Dependency checker. Exit 0: required pieces present; 1: something required is missing. Never changes the system.
set -uo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
quiet=0; [[ ${1:-} == --quiet ]] && quiet=1
missing=0
say() { [[ $quiet == 1 ]] || printf '%s\n' "$*"; }
need() { if command -v "$1" >/dev/null 2>&1; then say "ok       $1"; else printf 'MISSING  %s (%s)\n' "$1" "$2" >&2; missing=1; fi; }
want() { if command -v "$1" >/dev/null 2>&1; then say "ok       $1"; else say "optional $1 not found ($2)"; fi; }

arch=$(uname -m)
if [[ $arch != x86_64 ]]; then printf 'MISSING  x86_64 CPU (found %s); this build targets x86_64 only\n' "$arch" >&2; missing=1; fi
. /etc/os-release 2>/dev/null || true
if [[ ${ID:-} == fedora ]]; then say "ok       Fedora ${VERSION_ID:-?} (the tested target)"
else say "note     ${PRETTY_NAME:-unknown OS}: this release is tested on Fedora only; other distributions are unsupported"; fi

for c in sha256sum tar install ln mv cp; do need "$c" coreutils/tar; done
need ss "package iproute: network view"
need systemctl "package systemd: user service"
need journalctl "package systemd: boot and journal diagnostics"
want curl "package curl: 'sentinel update check'"
want clamdscan "package clamd: antivirus scanning"
want firewall-cmd "package firewalld: optional network blocking"

# Shared libraries of the shipped binaries (statically linked Rust code still needs GTK/WebKit for the GUI).
for b in sentinel sentinel-desktop; do
    f=$root/bin/$b; [[ -n ${SENTINEL_BIN_DIR:-} ]] && f=$SENTINEL_BIN_DIR/$b
    [[ -f $f ]] || continue
    if command -v ldd >/dev/null 2>&1; then
        libs=$(ldd "$f" 2>/dev/null | awk '/not found/ {print $1}' | sort -u | tr '\n' ' ')
        if [[ -n $libs ]]; then printf 'MISSING  libraries for %s: %s\n' "$b" "$libs" >&2; missing=1; else say "ok       libraries for $b"; fi
    else say "optional ldd not found; library check skipped"; fi
done
exit "$missing"
