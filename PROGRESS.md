# Progress

Working directory: `~/sentinel`. Rustup stable is in `~/.cargo/bin`.

## Completed

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.

## In progress

- Network is next. Remaining collector source files are drafts until wired into the binary and verified.

## Remaining

- Network, privacy, integrity, scanner/quarantine, terminal dashboard, session collector, and deployment artifacts.
- Real ClamAV/YARA and safe live media tests; privileged dependencies and service activation require approval.
- Advanced detection and response, privileged service and optional Tauri.
