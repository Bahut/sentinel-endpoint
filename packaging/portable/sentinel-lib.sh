# shellcheck shell=bash
# Shared helpers for the SENTINEL portable installer and uninstaller (sourced, not executed).

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
sha() { sha256sum -- "$1" | cut -d' ' -f1; }

init_paths() {
    sandbox_guard
    [[ $EUID -ne 0 ]] || die "run as the desktop user, without sudo"
    [[ ${HOME:-} =~ ^/[A-Za-z0-9._/-]+$ ]] || die "HOME is unset or contains unsupported characters"
    DATA=${XDG_DATA_HOME:-$HOME/.local/share}
    CONFIG=${XDG_CONFIG_HOME:-$HOME/.config}
    STATE_ROOT=${XDG_STATE_HOME:-$HOME/.local/state}
    for p in "$DATA" "$CONFIG" "$STATE_ROOT"; do
        [[ $p =~ ^/[A-Za-z0-9._/-]+$ ]] || die "XDG directories must be absolute paths without special characters"
    done
    STATE=$STATE_ROOT/sentinel
    LIB=$HOME/.local/lib/sentinel
    BIN=$HOME/.local/bin
    UNIT=$CONFIG/systemd/user/sentinel.service
    APPS=$DATA/applications/sentinel-desktop.desktop
    ICON=$DATA/icons/hicolor/128x128/apps/sentinel-desktop.png
    META=$DATA/metainfo/io.github.bahut.sentinel.metainfo.xml
    SHARE=$DATA/sentinel
    MANIFEST=$SHARE/install.manifest
    LEGACY_GUI=$DATA/sentinel-desktop/install.json
    BACKUPS=$SHARE/upgrade-backups
}

confirm() { # confirm "question"; honours --yes, refuses without a terminal
    [[ ${YES:-0} == 1 ]] && return 0
    [[ -r /dev/tty && -w /dev/tty ]] || die "confirmation required; rerun with --yes (or --dry-run to preview)"
    local reply
    read -r -p "$1 [y/N] " reply </dev/tty
    [[ $reply == y || $reply == Y ]]
}

# Hash recorded for GUI file $1 (binary|launcher|icon) by the v0.7.0 desktop installer, if any.
legacy_hash() {
    [[ -f $LEGACY_GUI && ! -L $LEGACY_GUI ]] || return 0
    awk -v k="\"$1\":" '$1==k {f=1} f && /"sha256"/ {gsub(/[",]/, "", $2); print $2; exit}' "$LEGACY_GUI"
}

installed_version() {
    [[ -x $LIB/sentinel ]] || return 0
    "$LIB/sentinel" --version 2>/dev/null | awk '{print $2; exit}'
}

# Every service operation goes through $SYSTEMCTL (default: systemctl from PATH). Tests set SENTINEL_TEST_SANDBOX to
# their sandbox directory and SYSTEMCTL to a mock inside it; with a sandbox set, anything else aborts the script before
# it can reach a real user manager. SENTINEL_NO_SYSTEMD=1 additionally disables service handling.
SYSTEMCTL=${SYSTEMCTL:-systemctl}
sandbox_guard() {
    [[ -n ${SENTINEL_TEST_SANDBOX:-} ]] || return 0
    local sb=$SENTINEL_TEST_SANDBOX
    [[ $sb == /* && -d $sb ]] || die "test sandbox is not a directory; refusing to run"
    [[ $SYSTEMCTL == "$sb"/* && -x $SYSTEMCTL ]] || die "sandbox active but SYSTEMCTL is not a mock inside it; refusing to touch services"
    [[ $HOME == "$sb"/* && ${XDG_RUNTIME_DIR:-} == "$sb"/* ]] || die "sandbox active but HOME/XDG_RUNTIME_DIR are outside it; refusing"
    [[ -z ${DBUS_SESSION_BUS_ADDRESS:-} || $DBUS_SESSION_BUS_ADDRESS == *"$sb"* ]] || die "sandbox active but DBUS_SESSION_BUS_ADDRESS is not isolated; refusing"
}
have_systemd() {
    sandbox_guard
    [[ ${SENTINEL_NO_SYSTEMD:-0} != 1 ]] && command -v "$SYSTEMCTL" >/dev/null 2>&1 && "$SYSTEMCTL" --user show-environment >/dev/null 2>&1
}

collector_active() {
    have_systemd && "$SYSTEMCTL" --user is-active --quiet sentinel.service 2>/dev/null
}

systemd_reload() {
    if have_systemd; then
        "$SYSTEMCTL" --user daemon-reload || warn "systemctl --user daemon-reload failed"
    else
        say "(no systemd user manager reachable; skipped daemon-reload)"
    fi
}
