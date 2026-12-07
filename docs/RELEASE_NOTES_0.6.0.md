# SENTINEL 0.6.0 — Expanded Endpoint Protection and Privacy Monitoring

First public release. SENTINEL is a local-first observation and triage tool for Linux; it does not guarantee protection or detect every compromise. Developed and verified on one Fedora 44 / Hyprland workstation.

## Highlights
- **Security configuration audit** (`sentinel audit` and a GUI page): exposed ports, Docker published ports, unauthenticated local HTTP, world/group-writable files and libraries, `PATH` and `LD_LIBRARY_PATH` hijack risks, redundant startup, suspicious persistence patterns, missing service executables, credential-file permissions, privileged groups and baseline drift. Each finding has evidence, a risk level, detection limits and a recommendation. Nothing is fixed automatically and nothing is called malware without evidence.
- **Expanded integrity baseline**: executables in user and `/usr/local` bin directories, systemd units and referenced executables, startup scripts, Docker Compose files (hash/mode/owner only), symlink targets. Never auto-accepted; replacement is archived and needs `--replace --confirm`.
- **Extra watch directories** (copy-only quarantine), scheduled quick scans that yield under CPU load, privacy attribution confidence, NVMe SMART and Intel iGPU telemetry, and a Tauri 2 desktop GUI.
- Fixes: a quarantine restoration race (lock inherited by forked children) and collector CPU regression from subprocess socket reads.

## Verification
Rust: fmt, Clippy, 67 library tests, 3 host ClamAV integration tests + a CPU-saturation test. Frontend: typecheck, lint, 3 Playwright fixture tests. `cargo audit` and `npm audit` clean (one unmaintained-crate warning, `chrono`, not compiled on Linux). Collector CPU ≈0.7 % of one core, RSS ≈6 MiB.

## Known limitations
See [docs/KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). Notably: the native GUI Audit page was not exercised in an automated native test, CI has not yet run on GitHub, and no prebuilt binaries are published; build from source.

## Upgrade notes
Rebuild and re-install. Existing state under `~/.local/state/sentinel` is preserved. Create a new baseline with `sentinel integrity baseline --replace --confirm` after reviewing `sentinel audit`.
