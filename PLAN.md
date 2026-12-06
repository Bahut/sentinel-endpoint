# SENTINEL

The [implementation plan and threat model](tasks/plan.md) define trust boundaries and host findings. [Progress](PROGRESS.md) is the handoff record. Build and verify in this order:

1. Health and freeze evidence from procfs, PSI, device tools and the kernel journal.
2. Read-only network evidence, then PipeWire and direct-device observations.
3. File integrity, then ClamAV/YARA scanning and quarantine controls.
4. Ratatui dashboard for the verified CLI modules.
5. Session collector, systemd deployment files, rollback and real resource measurements.
6. Separately authorized system integrations, additional detections and optional Tauri interface.

Use one Rust workspace with independently tested modules. Privileged actions require explicit authorization; all dashboard views must identify missing evidence.

## 0.2 — Active Endpoint Protection

1. Resolve RPM dependencies using Fedora repositories; separate permission for package installation, configuration and activation.
2. Quarantine: explicitly scoped desktop directories, durable verified copy first, atomic no-clobber rename into a private vault, inode/hash revalidation, rollback without overwrite. A failed rollback retains the original for manual recovery; no automatic deletion.
3. Watcher: handle removable mounts and changed files with bounded queues and scan resource limits. Report coverage and readiness separately from installation.
4. Improve capture attribution and boot/power diagnostics. Verify CLI, dashboard, units and scoped EICAR tests before the version bump. Tauri stays deferred.
