# SENTINEL

A lightweight, local-first endpoint security, privacy monitoring, and system diagnostics suite for Linux, built with Rust and Tauri.

> **Status: 0.9.0 (release candidate), developed and verified on a single Fedora 44 / Hyprland (Wayland) workstation.**
> SENTINEL is an observation and triage tool. It does not provide complete protection, it cannot detect every compromise, and a clean result is not proof that a system is free of malware. See Known limitations and the threat model.

## What it does

| Area | Capability |
|---|---|
| Antivirus | On-demand and event-driven scanning through the system ClamAV (`clamd`) with optional YARA rules. Detections are isolated into a copy-first quarantine; restore never overwrites and never grants execute permission. |
| Directory monitoring | A collector watches `~/Downloads` and any directories you add, including their subdirectories (depth 3, bounded; hidden and build directories are skipped). With `clamd` it drains bursts of new files within seconds. Additional directories use **copy-only** quarantine: the original file is not moved or deleted. Automatic isolation applies only to directories you explicitly pass with `--isolate-dir`. |
| Privacy monitoring | Observes processes holding camera or audio devices and PipeWire links, with an attribution confidence level. Remote-desktop and screen-recorder indicators are metadata only and are **not** proof of active recording. No sensor content is ever read. |
| Behavioural indicators | Record-only observations of file-activity and executable-creation bursts in watched directories, with a confidence level (never above medium), an explanation and stated limits. They are **not** ransomware detection and never block, quarantine or kill anything. |
| Integrity baseline | SHA-256, mode, ownership and symlink targets for persistence locations, executables in user and `/usr/local` bin directories, systemd units, startup scripts and Docker Compose files (contents are never stored). A baseline is an *observed state*, never proof of a clean system. It is never replaced silently and never auto-accepts changes. |
| Security configuration audit | Read-only checks for exposed ports, Docker published ports, unauthenticated local HTTP, world-writable files and libraries, `PATH` and `LD_LIBRARY_PATH` hijack risks, redundant startup entries, suspicious persistence patterns, missing service executables, unsafe credential-file permissions and privileged group membership. Every finding carries evidence, a risk level, detection limits and a recommendation. Nothing is remediated automatically. |
| Incident investigation | Local, read-only investigation: events are normalized and correlated by deterministic rules into incidents with separate severity and confidence, a timeline, and an explanation for every link. Process, file, integrity and network context on demand; metadata-only evidence with a SHA-256 manifest; cases and redactable JSON/HTML reports. Nothing is deleted, accepted or acted on automatically. |
| Diagnostics | Evidence-based freeze/crash reports, CPU/RAM/disk/temperature/PSI telemetry, NVMe SMART (read-only through udisks2) and Intel iGPU telemetry. |
| Interfaces | A Rust CLI, a Ratatui terminal dashboard, and a Tauri 2 desktop GUI (React, TypeScript) that reuses the same Rust backend. |

## Design principles

- **Local first.** No cloud service, no telemetry upload, no account.
- **Read before write.** Collection is read-only. Anything that changes the host (quarantine restore/delete, process stop, firewall block) needs an explicit `--confirm` or a native confirmation dialog.
- **Evidence, not verdicts.** Heuristics are labelled as heuristics. Findings state their limits.
- **No privilege creep.** The collector runs as the desktop user. The optional system sampler is a read-only systemd unit with `DynamicUser`, no capabilities and no network.

## Quick start

```bash
cargo build --release --locked
target/release/sentinel doctor        # dependency and permission check
target/release/sentinel status
target/release/sentinel audit         # read-only security configuration audit
target/release/sentinel incidents list # investigation workflow (see docs/INVESTIGATION.md)
target/release/sentinel dashboard     # terminal UI
```

Packages (Fedora x86_64 only): an RPM (`sudo dnf install ./sentinel-VERSION-1.fcNN.x86_64.rpm`) and a user-level archive (`./check-deps.sh`, `./install.sh --dry-run`, `./install.sh`). Neither enables a service. `sentinel update check` compares with the latest official release and never installs anything; a published checksum only detects corruption and does not prove who published a file, because releases are not signed. Both install layouts must not be used at the same time; `sentinel doctor` reports which is present. Build the packages with `scripts/container-build.sh`.

Requirements, installation, the optional services and uninstall steps are in docs/INSTALL.md. Every command is listed in docs/CLI.md.

## Screenshots

Screenshots are rendered from the project's Playwright test fixtures (synthetic data) in a browser; they are **not** captures of a real host or of the native window. The GUI text is currently Indonesian. All pages are in [docs/screenshots](docs/screenshots).

![Audit page](docs/screenshots/audit.png)
![Investigation Center](docs/screenshots/investigasi.png)
![Antivirus page](docs/screenshots/antivirus.png)

## Documentation

The detailed documents named below (architecture, investigation design, data schemas, threat model, installation, CLI reference, benchmarks, known limitations, roadmap, changelog, security policy and contribution guide) are maintained in the project's development tree and are not part of this repository checkout.

- Architecture
- Incident investigation and data schemas
- Threat model
- Installation and uninstall
- CLI reference
- Benchmarks
- Known limitations
- Roadmap
- Operations notes (Fedora, partly Indonesian) and portability plan
- Changelog, Security policy, Contributing

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cd desktop && npm ci --ignore-scripts && npm run typecheck && npm run lint && npm test
```

`tests/security/` holds a harmless detection benchmark (EICAR variants, benign corpus, synthetic YARA) and a container failure-injection suite; `tests/perf/` holds a collector benchmark and a soak harness. Their results describe a test corpus, not malware detection rates.

Host integration tests that need a running ClamAV are marked `#[ignore]` and run with `cargo test --locked -- --ignored --test-threads=1`.

## License

MIT. See [LICENSE](LICENSE).
