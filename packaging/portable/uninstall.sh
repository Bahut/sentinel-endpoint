#!/usr/bin/env bash
# SENTINEL portable uninstaller. By default removes only files this installer recorded, stops only the SENTINEL user
# service that belongs to this install, and keeps config, state, quarantine, evidence and backups.
set -Eeuo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=sentinel-lib.sh
source "$ROOT/sentinel-lib.sh"

usage() {
    cat <<'EOF'
Usage: uninstall.sh [--dry-run] [--yes] [--remove-user-data --confirm-delete-data "DELETE SENTINEL DATA"] [--remove-backups]
  default            remove program files, launcher, icon and unit link recorded at install time
  --remove-user-data also delete the state directory (baseline, quarantine, incidents, evidence, logs) and
                     ~/.config/sentinel; needs the exact confirmation phrase (typed, or via --confirm-delete-data)
  --remove-backups   also delete upgrade backups made by the installer
Never removes ClamAV, firewalld or any other security component and never changes SELinux.
EOF
}
DRY=0 YES=0 DATA_DEL=0 BK_DEL=0 PHRASE=
while (($#)); do
    case $1 in
        --dry-run) DRY=1 ;; --yes) YES=1 ;; --remove-user-data) DATA_DEL=1 ;; --remove-backups) BK_DEL=1 ;;
        --confirm-delete-data) PHRASE=${2:-}; shift ;;
        -h|--help) usage; exit 0 ;; *) usage >&2; exit 2 ;;
    esac
    shift
done
init_paths

[[ -d $LIB && ! -L $LIB && -O $LIB && -f $LIB/installed-by-sentinel && ! -L $LIB/installed-by-sentinel ]] \
    || die "no matching SENTINEL user installation found; nothing was changed"
[[ -L $BIN/sentinel && $(readlink -- "$BIN/sentinel") == "$LIB/sentinel" ]] || die "$BIN/sentinel does not match this install; leaving everything in place"
if [[ -e $UNIT || -L $UNIT ]]; then
    [[ -L $UNIT && $(readlink -- "$UNIT") == "$LIB/sentinel.service" ]] || die "$UNIT is not this install's unit link; leaving everything in place"
fi

declare -a REMOVE=() KEEP=() LINKS=()
if [[ -f $MANIFEST ]]; then
    while read -r kind a b; do
        case $kind in
            F) if [[ -f $b && ! -L $b ]]; then
                   if [[ $(sha "$b") == "$a" ]]; then REMOVE+=("$b"); else KEEP+=("$b (modified since install)"); fi
               fi ;;
            L) [[ -L $b && $(readlink -- "$b") == "$a" ]] && LINKS+=("$b") ;;
        esac
    done < "$MANIFEST"
else   # v0.7.0 layout without a manifest: exactly the files its installer created
    for f in "$LIB/sentinel" "$LIB/sentinel.service" "$LIB/installed-by-sentinel"; do [[ -f $f && ! -L $f ]] && REMOVE+=("$f"); done
    LINKS=("$BIN/sentinel"); [[ -L $UNIT ]] && LINKS+=("$UNIT")
    for pair in "$BIN/sentinel-desktop:binary" "$APPS:launcher" "$ICON:icon"; do
        p=${pair%%:*}; want=$(legacy_hash "${pair##*:}")
        if [[ -f $p && ! -L $p ]]; then
            if [[ -n $want && $want == "$(sha "$p")" ]]; then REMOVE+=("$p"); else KEEP+=("$p (not recorded or modified)"); fi
        fi
    done
    [[ -f $LEGACY_GUI ]] && REMOVE+=("$LEGACY_GUI")
fi

stop_service=0
if collector_active; then stop_service=1; fi
say "Uninstall plan (user-level):"
((${#REMOVE[@]})) && printf '  remove  %s\n' "${REMOVE[@]}"
((${#LINKS[@]})) && printf '  unlink  %s\n' "${LINKS[@]}"
((${#KEEP[@]})) && printf '  keep    %s\n' "${KEEP[@]}"
((stop_service)) && say "  stop    sentinel.service (this install's user collector; protection pauses until reinstalled)"
say "  keep    config, state ($STATE), quarantine, evidence, logs, backups ($BACKUPS)"
if ((DATA_DEL)); then say "  DELETE  $STATE and $CONFIG/sentinel (baseline, quarantine, incidents, cases, evidence, logs)"; fi
if ((BK_DEL)); then say "  DELETE  $BACKUPS"; fi
if ((DRY)); then say "(dry run: nothing changed)"; exit 0; fi

if ((DATA_DEL)); then
    if [[ -z $PHRASE ]]; then
        [[ -r /dev/tty && -w /dev/tty ]] || die "deleting data needs --confirm-delete-data \"DELETE SENTINEL DATA\""
        read -r -p 'Type DELETE SENTINEL DATA to confirm data deletion: ' PHRASE </dev/tty
    fi
    [[ $PHRASE == "DELETE SENTINEL DATA" ]] || die "confirmation phrase did not match; nothing was changed"
fi
confirm "Proceed with the uninstall?" || die "cancelled; nothing was changed"

if ((stop_service)); then
    "$SYSTEMCTL" --user stop sentinel.service || warn "could not stop sentinel.service"
fi
if have_systemd && "$SYSTEMCTL" --user is-enabled --quiet sentinel.service 2>/dev/null; then
    "$SYSTEMCTL" --user disable sentinel.service || warn "could not disable sentinel.service"
fi
for l in "${LINKS[@]}"; do rm -f -- "$l"; done
for f in "${REMOVE[@]}"; do rm -f -- "$f"; done
rmdir -- "$LIB" 2>/dev/null || say "note: $LIB still holds other files (for example rollback directories); left in place"
rmdir -- "$SHARE/examples" "$SHARE/licenses" 2>/dev/null || true
rm -f -- "$MANIFEST"
((BK_DEL)) && rm -rf -- "${BACKUPS:?}"
rmdir -- "$BACKUPS" "$SHARE" "$(dirname -- "$LEGACY_GUI")" 2>/dev/null || true
if ((DATA_DEL)); then
    for d in "$STATE" "$CONFIG/sentinel"; do
        [[ $d == */sentinel && ${#d} -gt 14 && -d $d && ! -L $d && -O $d ]] && rm -rf -- "$d"
    done
fi
systemd_reload
say "SENTINEL program files removed. $( ((DATA_DEL)) && echo 'User data deleted.' || echo "State, config, quarantine and backups kept." )"
