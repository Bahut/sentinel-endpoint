# Progress

Working directory: `~/sentinel`. Rustup stable is in `~/.cargo/bin`.

## Completed

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.
- Network: verified `ss` against a real loopback listener. SSH reads only the visible journal; firewalld blocking is pending.
- Privacy: graph classification fixture, live attribution of an opened `/dev/video0` descriptor without streaming, and a live synthetic PipeWire audio source attributed to `pw-cat`. Physical sensor streaming, desktop notification delivery and process termination were not tested.
- Scanner/quarantine: tested verdict parsing, symlink rejection, hash verification, no-overwrite restore and deletion of a named copy. Missing-engine failure tested live. Real ClamAV/YARA and EICAR still require engines; originals are intentionally retained.
- Integrity: tested content drift and symlink reporting, then created and checked a fresh baseline under temporary XDG state on Fedora.
- Dashboard: rendered and quit successfully in a PTY. Includes diagnostic and management views; mutating actions use the CLI.
- Session collector: tested live inotify download event dispatch, bounded telemetry write, and graceful SIGTERM. A short idle debug-build sample used 7,660 KiB RSS and about 0.99% of one CPU core over 2 seconds, excluding child processes; not a long-run benchmark.
- Deployment: user installer/uninstaller tested in a temporary HOME. Unit passed `systemd-analyze --user verify` with the staged executable path. Service activation in the real session was not tested.

## In progress

- Advanced response and verification. Collectors currently run without an elevated service.

## Remaining

- Real ClamAV/YARA and safe live media tests; privileged dependencies and service activation require approval.
- Advanced detection and response, privileged service, source containment and optional Tauri.
