# Installation and uninstall

Tested on Fedora 44 only. Nothing here enables a service or changes system configuration unless you run the command yourself.

## Requirements

- Rust ≥ 1.94 (edition 2024) and a C toolchain.
- ClamAV for scanning: `clamav`, `clamav-data`, `clamav-freshclam`, `clamd`; optional `yara`.
- Desktop GUI build: Node.js ≥ 22.12, `gtk3-devel`, `webkit2gtk4.1-devel`, `dbus-devel`. Check the RPM transaction first, as dependency resolution may update system libraries.

`sentinel doctor` reports missing dependencies. The default `clamd` configuration is `/etc/clamd.d/scan.conf`; SENTINEL streams only to its local Unix socket (SELinux can block descriptor passing, so do not rely on it).

## Build

```bash
cargo build --release --locked
cd desktop && npm ci --ignore-scripts && npm run build
cd src-tauri && cargo build --release --locked      # sentinel-desktop
```

## User install (CLI and collector)

```bash
bash install.sh                       # refuses to overwrite existing files
systemctl --user daemon-reload
systemctl --user enable --now sentinel.service
sentinel status
```

`install.sh` places the binary under `~/.local/lib/sentinel`, symlinks `~/.local/bin/sentinel` and the unit, and does not start anything. Start-up at login depends on your session activating `graphical-session.target`; verify it on your desktop.

## Desktop GUI

```bash
python3 deploy/sentinel-desktop.py install      # launcher "SENTINEL"
python3 deploy/sentinel-desktop.py uninstall
```

## Optional: system diagnostics timer (needs `sudo`)

A read-only unit that writes one telemetry line per minute to the journal. Install the release binary root-owned in a non-user-writable directory, verify its SHA-256 first, and keep a copy for rollback:

```bash
sha256sum target/release/sentinel
sudo install -o root -g root -m 755 target/release/sentinel /usr/local/libexec/sentinel
sudo install -m 644 deploy/sentinel-system.service deploy/sentinel-system.timer /etc/systemd/system/
sudo restorecon -v /usr/local/libexec/sentinel /etc/systemd/system/sentinel-system.*
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-system.timer
```

Rollback: `sudo systemctl disable --now sentinel-system.timer`, then remove the two unit files and `/usr/local/libexec/sentinel`.

## First baseline

```bash
sentinel audit                  # review findings first
sentinel integrity baseline     # records the *observed* state; review before relying on it
sentinel integrity check
```

Replacing a baseline needs `sentinel integrity baseline --replace --confirm`; the old file is archived in `baseline-history/`.

## Uninstall

```bash
systemctl --user disable --now sentinel.service
bash uninstall.sh
python3 deploy/sentinel-desktop.py uninstall
systemctl --user daemon-reload
```

Uninstall keeps your local history and quarantine under `~/.local/state/sentinel`; delete that directory yourself if you want it gone.
