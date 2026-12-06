#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -eq 0 ]]; then
    printf 'Run as the desktop user.\n' >&2
    exit 1
fi

destination="$HOME/.local/lib/sentinel"
bin="$HOME/.local/bin/sentinel"
unit="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/sentinel.service"

if [[ ! -d "$destination" || -L "$destination" || ! -O "$destination" ||
      ! -f "$destination/installed-by-sentinel" || -L "$destination/installed-by-sentinel" ]]; then
    printf 'No matching SENTINEL user installation found.\n' >&2
    exit 1
fi

if [[ ! -L "$bin" || $(readlink -- "$bin") != "$destination/sentinel" ||
      ! -L "$unit" || $(readlink -- "$unit") != "$destination/sentinel.service" ]]; then
    printf 'Installed links do not match; leaving files in place.\n' >&2
    exit 1
fi

if systemctl --user is-active --quiet sentinel.service || systemctl --user is-enabled --quiet sentinel.service; then
    printf 'Stop and disable sentinel.service before uninstalling it.\n' >&2
    exit 1
fi
rm -- "$bin" "$unit" "$destination/sentinel" "$destination/sentinel.service" "$destination/installed-by-sentinel"
rmdir -- "$destination"
printf 'SENTINEL binary and unit removed; state and quarantine retained.\n'
