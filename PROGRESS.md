# Progress

Working directory: `~/sentinel`. Rustup stable is in `~/.cargo/bin`.

## Completed

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.
- Network: verified `ss` against a real loopback listener. SSH reads only the visible journal; firewalld blocking is pending.
- Privacy: graph classification fixture and live PipeWire graph access. Active physical media, desktop notification delivery and process termination have not been verified.

## In progress

- Scanner foundations and integrity are next.

## Remaining

- Integrity, scanner/quarantine, terminal dashboard, session collector, and deployment artifacts.
- Real ClamAV/YARA and safe live media tests; privileged dependencies and service activation require approval.
- Advanced detection and response, privileged service and optional Tauri.
