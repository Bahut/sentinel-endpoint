# Progress

Working directory: `~/sentinel`. Rustup stable is in `~/.cargo/bin`.

## Completed

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.
- Network: verified `ss` against a real loopback listener and created a live listener baseline. Peer watchlist and firewalld input validation tested with fixtures; no firewall rule was applied. SSH reads only the visible journal.
- Privacy: graph fixtures, live attribution of an opened `/dev/video0` descriptor without streaming, and a synthetic PipeWire audio source attributed to `pw-cat`. Confirmed PIDFD SIGTERM and audit logging on a disposable descriptor holder. Physical streaming and desktop notification delivery were not tested.
- Scanner/quarantine: tested verdict parsing, symlink rejection, hash verification, no-overwrite restore and deletion of a named copy. Verified clean scan, EICAR signature and quarantine copy, and YARA test marker in a network-isolated namespace using signature-verified Fedora RPMs (ClamAV 1.4.7/YARA 4.5.5). A separate temporary clamd instance verified EICAR via Unix FD passing. Originals are intentionally retained.
- Integrity: tested content drift and symlink reporting, then created and checked a fresh baseline under temporary XDG state on Fedora.
- Dashboard: rendered and quit successfully in a PTY. Includes diagnostic and management views; mutating actions use the CLI.
- Session collector: tested live inotify download event dispatch, bounded telemetry write, and graceful SIGTERM. Idle release build used 5,140 KiB RSS and 0.86% of one CPU over 20.2 s, including waited subprocess CPU. Scan-load and long-run behavior were not measured.
- Deployment: user installer/uninstaller tested in a temporary HOME. Unit passed `systemd-analyze --user verify` with the staged executable path. Service activation in the real session was not tested.
- Diagnostics: live persistent RSS sample and previous-boot journal check. Trend fixtures verify sustained growth detection and separation of reused PIDs and boots.

## In progress

- Authorized DNF transaction did not complete; tools were instead verified in a temporary namespace. No system unit was activated.

## Remaining

- Live desktop notification, removable-device test, `clamonacc`/`freshclam` activation and end-to-end service deployment.
- RPM change correlation, source containment and optional Tauri.
