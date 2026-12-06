#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -eq 0 ]]; then
    printf 'Run as the desktop user.\n' >&2
    exit 1
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
destination="$HOME/.local/lib/sentinel"
bin="$HOME/.local/bin/sentinel"
unit="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/sentinel.service"

for path in "$destination" "$bin" "$unit"; do
    if [[ -e "$path" || -L "$path" ]]; then
        printf 'Refusing to overwrite %s\n' "$path" >&2
        exit 1
    fi
done

(cd -- "$root" && cargo build --release --locked --target-dir "$root/target")
mkdir -p -- "${destination%/*}" "${bin%/*}" "${unit%/*}"
mkdir -m 700 -- "$destination"
trap 'if [[ -L "$bin" && $(readlink -- "$bin") == "$destination/sentinel" ]]; then rm -- "$bin"; fi
      if [[ -L "$unit" && $(readlink -- "$unit") == "$destination/sentinel.service" ]]; then rm -- "$unit"; fi
      rm -f -- "$destination/sentinel" "$destination/sentinel.service" "$destination/installed-by-sentinel"
      rmdir -- "$destination"' EXIT
install -m 755 -- "$root/target/release/sentinel" "$destination/sentinel"
install -m 644 -- "$root/deploy/sentinel.service" "$destination/sentinel.service"
printf 'SENTINEL user install\n' > "$destination/installed-by-sentinel"
ln -sT -- "$destination/sentinel" "$bin"
ln -sT -- "$destination/sentinel.service" "$unit"
trap - EXIT
printf 'Installed SENTINEL at %s; service was not enabled or started.\n' "$bin"
