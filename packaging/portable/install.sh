#!/usr/bin/env bash
# SENTINEL portable installer: user-level, no root, v0.7.0-compatible layout. Never enables or starts a service and
# never touches config, baseline, quarantine, evidence or logs.
set -Eeuo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=sentinel-lib.sh
source "$ROOT/sentinel-lib.sh"

usage() {
    cat <<'EOF'
Usage: install.sh [--dry-run] [--yes] [--cli-only] [--restart-service] [--allow-downgrade] [--rollback [BACKUP_ID]]
  --dry-run          verify the archive, check dependencies and conflicts, print the plan, change nothing
  --yes              do not ask for confirmation
  --cli-only         skip the desktop application, launcher and icon
  --restart-service  after a successful upgrade restart sentinel.service if it was running
  --allow-downgrade  permit installing an older version over a newer one
  --rollback [ID]    restore the files saved by a previous install (latest if no ID); state is never modified
EOF
}

DRY=0 YES=0 CLI_ONLY=0 RESTART=0 DOWNGRADE=0 ROLLBACK=0 ROLLBACK_ID=
while (($#)); do
    case $1 in
        --dry-run) DRY=1 ;; --yes) YES=1 ;; --cli-only) CLI_ONLY=1 ;; --restart-service) RESTART=1 ;;
        --allow-downgrade) DOWNGRADE=1 ;;
        --rollback) ROLLBACK=1; if [[ ${2:-} && $2 != --* ]]; then ROLLBACK_ID=$2; shift; fi ;;
        -h|--help) usage; exit 0 ;; *) usage >&2; exit 2 ;;
    esac
    shift
done

init_paths

# ---- rollback from a journal -------------------------------------------------------------------------------------
restore_journal() { # restore_journal BACKUP_DIR
    local dir=$1 kind a b
    [[ -f $dir/journal ]] || die "no journal in $dir"
    while IFS='|' read -r kind a b; do
        rm -f -- "$a.sentinel-new"
        case $kind in
            F) cp -p -- "$dir/$b" "$a.sentinel-new" && mv -fT -- "$a.sentinel-new" "$a" ;;
            L) ln -sfn -- "$b" "$a.sentinel-new" && mv -fT -- "$a.sentinel-new" "$a" ;;
            N) rm -f -- "$a" ;;
        esac
    done < <(tac "$dir/journal")
}

if ((ROLLBACK)); then
    [[ -d $BACKUPS ]] || die "no backups under $BACKUPS"
    id=${ROLLBACK_ID:-$(ls -1 "$BACKUPS" | sort | tail -n 1)}
    [[ $id =~ ^[0-9]{8}-[0-9]{6}-[0-9]+$ && -d $BACKUPS/$id ]] || die "unknown backup id"
    say "Rollback restores the program files saved in $BACKUPS/$id. Config, state and quarantine are not touched."
    ((DRY)) && { say "(dry run: nothing changed)"; exit 0; }
    confirm "Restore the previous installation?" || die "cancelled"
    restore_journal "$BACKUPS/$id"
    systemd_reload
    say "Restored. Restart the collector yourself if it is running: "$SYSTEMCTL" --user restart sentinel"
    exit 0
fi

# ---- verify the archive ------------------------------------------------------------------------------------------
[[ -f $ROOT/VERSION && -f $ROOT/MANIFEST.sha256 ]] || die "this directory is not a SENTINEL archive"
NEW=$(sed -n 's/^version=//p' "$ROOT/VERSION")
[[ $NEW =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid VERSION file"
(cd -- "$ROOT" && sha256sum --quiet -c MANIFEST.sha256) || die "archive is corrupted or modified (MANIFEST.sha256 mismatch); nothing was changed"
"$ROOT/check-deps.sh" --quiet || die "missing dependencies (run $ROOT/check-deps.sh for details); nothing was changed"
declare -a GUI_FILES=()
((CLI_ONLY)) || GUI_FILES=(bin/sentinel-desktop share/applications/sentinel-desktop.desktop share/icons/sentinel-desktop.png share/metainfo/io.github.bahut.sentinel.metainfo.xml)
for f in bin/sentinel share/sentinel/sentinel.service; do [[ -f $ROOT/$f ]] || die "archive is missing $f"; done

# ---- detect existing installation and conflicts ------------------------------------------------------------------
if command -v rpm >/dev/null 2>&1 && rpm -q sentinel >/dev/null 2>&1; then
    die "the sentinel RPM is installed; installing a user-level copy too would shadow it and risk two collectors. Remove one of them first"
fi
OLD= MODE=fresh
if [[ -e $LIB || -L $LIB ]]; then
    [[ -d $LIB && ! -L $LIB && -O $LIB && -f $LIB/installed-by-sentinel && ! -L $LIB/installed-by-sentinel ]] \
        || die "$LIB exists but is not a SENTINEL install; refusing to touch it"
    [[ -L $BIN/sentinel && $(readlink -- "$BIN/sentinel") == "$LIB/sentinel" ]] || die "$BIN/sentinel does not point to $LIB/sentinel; refusing"
    if [[ -e $UNIT || -L $UNIT ]]; then
        [[ -L $UNIT && $(readlink -- "$UNIT") == "$LIB/sentinel.service" ]] || die "$UNIT is not the SENTINEL unit link; refusing"
    fi
    MODE=upgrade OLD=$(installed_version)
else
    for p in "$BIN/sentinel" "$UNIT"; do
        [[ ! -e $p && ! -L $p ]] || die "$p already exists and is not part of a SENTINEL install; refusing to overwrite"
    done
fi
if [[ -n $OLD ]]; then
    newest=$(printf '%s\n%s\n' "$OLD" "$NEW" | sort -V | tail -n 1)
    if [[ $OLD == "$NEW" ]]; then say "SENTINEL $NEW is already installed; nothing to do."; exit 0; fi
    if [[ $newest == "$OLD" && $DOWNGRADE == 0 ]]; then die "installed $OLD is newer than $NEW; use --allow-downgrade to proceed"; fi
fi

# A file we may replace: absent, listed in our manifest with the recorded hash, or recorded by the v0.7.0 desktop installer.
owned_file() { # owned_file PATH LEGACY_KEY
    local p=$1 key=$2 want
    [[ -e $p || -L $p ]] || return 0
    [[ -f $p && ! -L $p ]] || return 1
    if [[ -f $MANIFEST ]]; then
        want=$(awk -v p="$p" '$1=="F" && $3==p {print $2}' "$MANIFEST")
        [[ -n $want && $want == "$(sha "$p")" ]] && return 0
    fi
    want=$(legacy_hash "$key")
    [[ -n $want && $want == "$(sha "$p")" ]]
}
declare -a DESTS=() ; MODIFIED=()
if ((${#GUI_FILES[@]})); then
    for pair in "$BIN/sentinel-desktop:binary" "$APPS:launcher" "$ICON:icon" "$META:meta"; do
        owned_file "${pair%%:*}" "${pair##*:}" || MODIFIED+=("${pair%%:*}")
    done
fi
if ((${#MODIFIED[@]})); then
    printf 'conflict: these files exist and are not recorded as installed by SENTINEL (or were modified):\n' >&2
    printf '  %s\n' "${MODIFIED[@]}" >&2
    ((YES)) || die "refusing; pass --yes only if you accept that they are backed up and replaced"
fi

# ---- plan --------------------------------------------------------------------------------------------------------
say "SENTINEL $NEW (x86_64) -> user-level install, mode: $MODE${OLD:+ (replacing $OLD)}"
say "  program   $LIB/sentinel, $LIB/sentinel.service  (links: $BIN/sentinel, $UNIT)"
((${#GUI_FILES[@]})) && say "  desktop   $BIN/sentinel-desktop, $APPS, $ICON, $META"
say "  data      $SHARE (examples, licenses, install manifest, upgrade backups)"
say "  untouched config, state ($STATE), baseline, quarantine, evidence, logs, existing drop-ins and ClamAV/firewalld settings"
say "  service   not enabled, not started$(collector_active && printf '; running collector keeps the old binary until restarted')"
[[ $MODE == upgrade ]] && say "  backup    program files and a verified archive of $STATE under $BACKUPS"
if ((DRY)); then say "(dry run: nothing changed)"; exit 0; fi
confirm "Proceed with the installation?" || die "cancelled; nothing was changed"

# ---- backup + journal --------------------------------------------------------------------------------------------
mkdir -p -m 700 -- "$SHARE" "$BACKUPS"
BK=$BACKUPS/$(date +%Y%m%d-%H%M%S)-$$
mkdir -m 700 -- "$BK"
: > "$BK/journal"
N=0
snapshot() {
    local p=$1
    if [[ -L $p ]]; then printf 'L|%s|%s\n' "$p" "$(readlink -- "$p")" >> "$BK/journal"
    elif [[ -e $p ]]; then N=$((N + 1)); cp -p -- "$p" "$BK/f$N"; printf 'F|%s|f%d\n' "$p" "$N" >> "$BK/journal"
    else printf 'N|%s\n' "$p" >> "$BK/journal"; fi
}
TARGETS=("$LIB/sentinel" "$LIB/sentinel.service" "$LIB/installed-by-sentinel" "$BIN/sentinel" "$UNIT" "$MANIFEST" "$SHARE/VERSION"
    "$SHARE/examples/trusted-apps.example.txt" "$SHARE/examples/clamd-scan.example.conf" "$SHARE/examples/sentinel.service.d-example.conf"
    "$SHARE/licenses/LICENSE" "$SHARE/licenses/THIRD_PARTY_LICENSES.txt")
if ((${#GUI_FILES[@]})); then TARGETS+=("$BIN/sentinel-desktop" "$APPS" "$ICON" "$META" "$LEGACY_GUI"); fi
for t in "${TARGETS[@]}"; do snapshot "$t"; done

if [[ $MODE == upgrade && -d $STATE ]]; then
    need=$(du -sk -- "$STATE" | cut -f1); free=$(df -Pk -- "$BACKUPS" | awk 'NR==2 {print $4}')
    ((free > need * 2 + 10240)) || { rm -rf -- "$BK"; die "not enough free space for a state backup (${need} KiB state, ${free} KiB free)"; }
    (umask 077; tar -C "$STATE_ROOT" --one-file-system -czf "$BK/state.tar.gz" sentinel)
    entries=$(tar -tzf "$BK/state.tar.gz" | wc -l)
    [[ $entries -ge 1 ]] || die "state backup verification failed"
    sha256sum -- "$BK/state.tar.gz" > "$BK/state.tar.gz.sha256"
    (cd "$BK" && sha256sum --quiet -c state.tar.gz.sha256) || die "state backup checksum failed"
    say "State backup verified: $BK/state.tar.gz ($entries entries)"
fi

# ---- apply (atomic per file; any failure restores the journal) ---------------------------------------------------
STEP=0
on_failure() {
    local rc=$?
    trap - ERR INT TERM
    warn "installation failed (exit $rc); restoring the previous files"
    restore_journal "$BK" && warn "previous installation restored; backup kept at $BK" || warn "restore failed; see $BK"
    exit 1
}
trap on_failure ERR INT TERM
step() { # test hook: SENTINEL_TEST_FAIL_AT=N simulates an interruption before step N
    STEP=$((STEP + 1))
    [[ ${SENTINEL_TEST_FAIL_AT:-} == "$STEP" ]] && { kill -TERM $$; sleep 1; }
    return 0
}
put() { # put SRC DEST MODE
    step
    mkdir -p -- "$(dirname -- "$2")"
    rm -f -- "$2.sentinel-new"
    install -m "$3" -- "$1" "$2.sentinel-new"
    mv -fT -- "$2.sentinel-new" "$2"
}
link() { step; mkdir -p -- "$(dirname -- "$2")"; ln -sfn -- "$1" "$2.sentinel-new"; mv -fT -- "$2.sentinel-new" "$2"; }

mkdir -p -m 700 -- "$LIB"
declare -a RECORD=()
put "$ROOT/bin/sentinel" "$LIB/sentinel" 755; RECORD+=("F $(sha "$ROOT/bin/sentinel") $LIB/sentinel")
put "$ROOT/share/sentinel/sentinel.service" "$LIB/sentinel.service" 644; RECORD+=("F $(sha "$ROOT/share/sentinel/sentinel.service") $LIB/sentinel.service")
printf 'SENTINEL user install\nversion=%s\n' "$NEW" > "$BK/marker"
put "$BK/marker" "$LIB/installed-by-sentinel" 644; RECORD+=("F $(sha "$BK/marker") $LIB/installed-by-sentinel")
link "$LIB/sentinel" "$BIN/sentinel"; RECORD+=("L $LIB/sentinel $BIN/sentinel")
link "$LIB/sentinel.service" "$UNIT"; RECORD+=("L $LIB/sentinel.service $UNIT")
if ((${#GUI_FILES[@]})); then
    put "$ROOT/bin/sentinel-desktop" "$BIN/sentinel-desktop" 755; RECORD+=("F $(sha "$ROOT/bin/sentinel-desktop") $BIN/sentinel-desktop")
    sed -e "s#^Exec=.*#Exec=$BIN/sentinel-desktop#" -e "s#^TryExec=.*#TryExec=$BIN/sentinel-desktop#" \
        "$ROOT/share/applications/sentinel-desktop.desktop" > "$BK/launcher"
    put "$BK/launcher" "$APPS" 644; RECORD+=("F $(sha "$BK/launcher") $APPS")
    put "$ROOT/share/icons/sentinel-desktop.png" "$ICON" 644; RECORD+=("F $(sha "$ROOT/share/icons/sentinel-desktop.png") $ICON")
    put "$ROOT/share/metainfo/io.github.bahut.sentinel.metainfo.xml" "$META" 644; RECORD+=("F $(sha "$ROOT/share/metainfo/io.github.bahut.sentinel.metainfo.xml") $META")
fi
for pair in "share/sentinel/examples/trusted-apps.example.txt:examples/trusted-apps.example.txt" \
            "share/sentinel/examples/clamd-scan.example.conf:examples/clamd-scan.example.conf" \
            "share/sentinel/examples/sentinel.service.d-example.conf:examples/sentinel.service.d-example.conf" \
            "share/licenses/sentinel/LICENSE:licenses/LICENSE" \
            "share/licenses/sentinel/THIRD_PARTY_LICENSES.txt:licenses/THIRD_PARTY_LICENSES.txt" "VERSION:VERSION"; do
    put "$ROOT/${pair%%:*}" "$SHARE/${pair##*:}" 644; RECORD+=("F $(sha "$ROOT/${pair%%:*}") $SHARE/${pair##*:}")
done
step
printf '%s\n' "${RECORD[@]}" > "$BK/manifest.new"
put "$BK/manifest.new" "$MANIFEST" 644
((${#GUI_FILES[@]})) && rm -f -- "$LEGACY_GUI"   # superseded by the manifest above; restored by rollback

# ---- verify ------------------------------------------------------------------------------------------------------
got=$(installed_version)
if [[ $got != "$NEW" ]]; then false; fi
while read -r kind a b; do
    if [[ $kind == F && $(sha "$b") != "$a" ]]; then false; fi
done < "$MANIFEST"
trap - ERR INT TERM
systemd_reload
say "Installed SENTINEL $NEW. Backup of the previous files: $BK"
if [[ $MODE == upgrade ]] && collector_active; then
    if ((RESTART)); then
        if "$SYSTEMCTL" --user restart sentinel.service && sleep 3 && collector_active; then say "Collector restarted on $NEW."
        else warn "collector did not come back; rolling back"; restore_journal "$BK"; systemd_reload; "$SYSTEMCTL" --user restart sentinel.service || true; exit 1; fi
    else say "The running collector still uses the old binary. Restart it when convenient: "$SYSTEMCTL" --user restart sentinel"; fi
fi
say "The service was not enabled or started by this installer. Baseline and state were not modified."
say "Undo: $ROOT/install.sh --rollback $(basename -- "$BK")"
