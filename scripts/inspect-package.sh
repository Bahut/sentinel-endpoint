#!/usr/bin/env bash
# Inspect release artifacts in DIST_DIR: checksums, archive layout, ownership/permissions, forbidden content, secret/
# personal-data patterns, RPM metadata and scriptlets. Exit non-zero on any finding. Read-only.
set -uo pipefail
dist=$(cd -- "${1:?usage: inspect-package.sh DIST_DIR}" && pwd)
fail=0
bad() { printf 'FINDING  %s\n' "$*"; fail=1; }
good() { printf 'ok       %s\n' "$*"; }
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT

# Patterns that must never appear in a shipped text file. Documentation of the patterns themselves is kept out of the package.
secret_re='-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{24,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}'
personal_re='/home/[a-z][a-z0-9_-]*/|[A-Za-z0-9._%+-]+@(gmail|outlook|hotmail|yahoo)\.[a-z]+|\b192\.168\.[0-9]+\.[0-9]+\b|\b10\.[0-9]+\.[0-9]+\.[0-9]+\b'
forbidden_name='(^|/)(baseline(-history)?(\.json)?|events\.jsonl|telemetry(\.previous)?\.jsonl|quarantine|collector-status\.json|\.env[^/]*|id_[a-z0-9]+|[^/]*\.(pem|key|p12|pfx|kdbx)|[^/]*\.sqlite[0-9]?)$'

scan_tree() { # scan_tree DIR LABEL
    local dir=$1 label=$2 hits
    hits=$(find "$dir" -type f -print0 | xargs -0 grep -aIlE "$secret_re" 2>/dev/null)
    [[ -z $hits ]] && good "$label: no credential patterns" || bad "$label: credential-like text in: $hits"
    # personal-data patterns are checked outside third-party license texts, where example paths are common
    hits=$(find "$dir" -type f ! -name 'THIRD_PARTY_LICENSES.txt' ! -path '*/bin/*' ! -name 'sentinel' ! -name 'sentinel-desktop' -print0 | xargs -0 grep -aIE "$personal_re" 2>/dev/null | grep -vE '/home/(u|alice|fixture|user|example|f)/|%h|\$HOME' | head -5)
    [[ -z $hits ]] && good "$label: no personal paths, addresses or private IPs in text files" || bad "$label: personal-data pattern: $hits"
    hits=$(find "$dir" -type f -print | grep -E "$forbidden_name")
    [[ -z $hits ]] && good "$label: no production-data or key file names" || bad "$label: forbidden file names: $hits"
    hits=$(find "$dir" \( -perm /6000 -o -perm -0002 \) ! -type l -print)
    [[ -z $hits ]] && good "$label: no setuid/setgid/world-writable files" || bad "$label: unsafe modes: $hits"
    local host; host=$(hostname)
    if [[ $host == fedora || $host == localhost* ]]; then good "$label: build host name check skipped (generic name '$host')"
    elif grep -arlF "$host" "$dir" >/dev/null 2>&1; then bad "$label: build host name '$host' appears in content"; else good "$label: build host name absent"; fi
}

[[ -f $dist/SHA256SUMS ]] && (cd "$dist" && sha256sum --quiet -c SHA256SUMS) && good "SHA256SUMS verifies" || bad "SHA256SUMS missing or failing"

for t in "$dist"/sentinel-*-linux-x86_64.tar.gz; do
    [[ -f $t ]] || { bad "no portable archive in $dist"; break; }
    echo "== $(basename "$t")"
    tar -tzf "$t" > "$work/list" || bad "archive unreadable"
    grep -qE '(^/|(^|/)\.\.(/|$))' "$work/list" && bad "absolute or parent-relative path in archive" || good "archive paths are relative and contained"
    top=$(cut -d/ -f1 "$work/list" | sort -u); [[ $(wc -l <<<"$top") == 1 ]] && good "single top-level directory: $top" || bad "multiple top-level entries"
    tar --numeric-owner -tvzf "$t" | awk '{print $2}' | sort -u | grep -vxE '0/0' >/dev/null && bad "archive entries not owned by 0/0" || good "all entries owned by 0/0"
    d=$work/ar; rm -rf "$d"; mkdir "$d"; tar -C "$d" -xzf "$t"
    r=$d/$top
    (cd "$r" && sha256sum --quiet -c MANIFEST.sha256) && good "internal MANIFEST.sha256 verifies" || bad "internal manifest mismatch"
    for f in bin/sentinel bin/sentinel-desktop install.sh uninstall.sh check-deps.sh VERSION share/licenses/sentinel/LICENSE share/licenses/sentinel/THIRD_PARTY_LICENSES.txt \
             share/applications/sentinel-desktop.desktop share/metainfo/io.github.bahut.sentinel.metainfo.xml share/icons/sentinel-desktop.png; do
        [[ -f $r/$f ]] || bad "missing $f"
    done
    command -v desktop-file-validate >/dev/null && { desktop-file-validate "$r/share/applications/sentinel-desktop.desktop" && good "desktop file valid" || bad "desktop file invalid"; }
    command -v appstreamcli >/dev/null && { appstreamcli validate --no-net "$r/share/metainfo/"*.xml >/dev/null 2>&1 && good "AppStream metadata valid" || bad "AppStream metadata invalid"; }
    grep -q 'MISSING:' "$r/share/licenses/sentinel/THIRD_PARTY_LICENSES.txt" && bad "third-party bundle has a Linux-built component without license text" || good "third-party bundle: every Linux-built component has a license text"
    scan_tree "$r" "archive"
    for b in bin/sentinel bin/sentinel-desktop; do
        if strings -a "$r/$b" 2>/dev/null | grep -qE '/home/[a-z][a-z0-9_-]*/\.cargo|/home/[a-z][a-z0-9_-]*/sentinel'; then bad "$b embeds a developer home path"; else good "$b embeds no developer home path"; fi
    done
done

for p in "$dist"/sentinel-*.rpm; do
    [[ -f $p ]] || { echo "(no RPM in $dist)"; break; }
    echo "== $(basename "$p")"
    arch=$(rpm -qp --qf '%{ARCH}' "$p"); [[ $arch == x86_64 ]] && good "architecture x86_64" || bad "architecture $arch"
    rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} license=%{LICENSE}\n' "$p"
    rpm -qp --scripts "$p" > "$work/scripts"
    # allowed: only the standard systemd macros for the optional sentinel-system.timer; nothing that enables or starts anything
    if grep -qE 'systemctl (enable|start|restart|preset|--user)|useradd|groupadd|setenforce|semanage|chmod|chown|rm -|curl|wget' "$work/scripts"; then bad "scriptlet changes system state"; else good "scriptlets contain no enable/start/user/SELinux/file operations"; fi
    grep -E 'sentinel-system.timer' "$work/scripts" >/dev/null && ! grep -qE 'systemctl .*enable' "$work/scripts" && good "scriptlets only manage the optional system timer on removal"
    rpm -qp --requires "$p" | sort -u > "$work/req"; echo "requires: $(grep -vc '^rpmlib' "$work/req") entries (incl. generated library deps)"
    grep -q 'libwebkit2gtk' "$work/req" && good "auto-generated WebKitGTK library requirement present" || bad "no generated library requirement for the GUI"
    rpm -qplv --noconfig "$p" 2>/dev/null > "$work/files"
    awk '$3 != "root" || $4 != "root" {print}' "$work/files" | grep -q . && bad "files not owned by root:root" || good "all files owned by root:root"
    awk '{print $1}' "$work/files" | grep -qE '^-[rwx-]{5}[w]|^.{8}w|s' && bad "writable-by-others or setuid file in RPM" || good "no unsafe modes in RPM"
    rpm -qpl "$p" | grep -qE '^/(home|root|var/lib|var/log|etc/sentinel)' && bad "RPM owns user/runtime paths" || good "RPM owns no user data, state, log or config paths"
    rpm -qpl "$p" | grep -E "$forbidden_name" && bad "forbidden file names in RPM" || good "no production-data or key file names in RPM"
    d=$work/rpm; rm -rf "$d"; mkdir "$d"; (cd "$d" && rpm2cpio "$p" | cpio -idm --quiet 2>/dev/null)
    scan_tree "$d" "rpm"
    command -v systemd-analyze >/dev/null && systemd-analyze verify --man=no "$d/usr/lib/systemd/system/sentinel-system.service" "$d/usr/lib/systemd/system/sentinel-system.timer" 2>&1 | grep -iE 'error|fail' && bad "system unit verification reported errors"
    command -v rpmlint >/dev/null && { echo "-- rpmlint (informational)"; rpmlint "$p" 2>&1 | tail -15; }
done
echo
((fail)) && echo "RESULT: findings present" || echo "RESULT: clean"
exit $fail
