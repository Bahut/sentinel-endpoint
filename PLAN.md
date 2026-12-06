# SENTINEL

The [implementation plan and threat model](tasks/plan.md) define trust boundaries and host findings. [Progress](PROGRESS.md) is the handoff record. Build and verify in this order:

1. Health and freeze evidence from procfs, PSI, device tools and the kernel journal.
2. Read-only network evidence, then PipeWire and direct-device observations.
3. File integrity, then ClamAV/YARA scanning and quarantine controls.
4. Ratatui dashboard for the verified CLI modules.
5. Session collector, systemd deployment files, rollback and real resource measurements.
6. Separately authorized system integrations, additional detections and optional Tauri interface.

Use one Rust workspace with independently tested modules. Privileged actions require explicit authorization; all dashboard views must identify missing evidence.
