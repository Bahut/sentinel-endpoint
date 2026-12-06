# Progress

Working directory: `~/sentinel`. Rustup stable is in `~/.cargo/bin`.

## Completed

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.
- Network: verified `ss` against a real loopback listener. SSH reads only the visible journal; firewalld blocking is pending.
- Privacy: graph classification fixture and live PipeWire graph access. Active physical media, desktop notification delivery and process termination have not been verified.
- Scanner/quarantine: tested verdict parsing, symlink rejection, hash verification, no-overwrite restore and deletion of a named copy. Missing-engine failure tested live. Real ClamAV/YARA and EICAR still require engines; originals are intentionally retained.
- Integrity: tested content drift and symlink reporting, then created and checked a fresh baseline under temporary XDG state on Fedora.
- Dashboard: rendered and quit successfully in a PTY. Includes diagnostic and management views; mutating actions use the CLI.

## In progress

- Session collector and deployment verification.

## Remaining

- Session collector and deployment artifacts.
- Real ClamAV/YARA and safe live media tests; privileged dependencies and service activation require approval.
- Advanced detection and response, privileged service and optional Tauri.
