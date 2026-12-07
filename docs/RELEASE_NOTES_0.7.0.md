# SENTINEL 0.7.0 — Incident Investigation & Forensics

Release candidate. SENTINEL remains an observation and triage tool: it does not guarantee protection, does not detect every compromise, and its investigation output is not a forensic certification. Developed and verified on one Fedora 44 / Hyprland (Wayland) workstation.

## What's new

- **Incident investigation.** Events SENTINEL already records are normalized and correlated into incidents. Severity (how serious) and confidence (how well supported) are separate, and correlation never raises severity. Every link states why events were joined and whether the link is direct or circumstantial.
- **Timeline.** Chronological, filterable and paginated, with the reason each event belongs to the incident.
- **Read-only investigation views.** Process facts (including PID-reuse detection), file state against the hash recorded at detection time, detailed integrity differences with package metadata, and a local listener inventory with change detection.
- **Evidence manager.** Metadata-only records with a SHA-256 manifest, private atomic storage, symlink and hard-link refusal, explicit limits and retention. File contents, command lines, environments and credentials are never collected.
- **Cases and reports.** Cases with notes and a full audit history. JSON and self-contained HTML reports (escaped, no scripts or external resources) with optional redaction of user name, home path, host name and IP addresses.
- **CLI and desktop.** `sentinel incidents|evidence|cases|report …` and a new Investigation Center page. `sentinel incidents` and `sentinel report --previous` behave as in 0.6.0.

Nothing in the collector, antivirus path, integrity baseline or system sampler changed.

## Verification

- Rust: formatting, Clippy with `-D warnings`, 128 library tests, 6 end-to-end CLI tests against the real binary (isolated state, synthetic fixtures), 1 network test, and the host ClamAV integration tests (`--ignored`).
- Desktop: Clippy, 4 Playwright fixture tests (fixture-based, **not** native Tauri), TypeScript and lint.
- Native (Fedora 44 / Hyprland, temporary state, synthetic fixtures; results checked against the files written): Audit page, Investigation Center, refresh, case creation, notes, the native confirmation dialog (cancel and confirm), evidence collection and verification, the native save dialog with redacted HTML and unredacted JSON export, no overwrite of existing files, and closing the GUI without affecting the collector. Stability: two native GUI soak runs of 25 and 29 minutes without a crash; a long-duration soak is not complete and is scheduled for v0.9.0.
- Dependencies: `cargo audit` reports no vulnerabilities (one unmaintained-crate warning, `chrono`, desktop lockfile only); `npm audit` reports none.
- Performance on this machine: collector CPU 0.69 % (0.7.0) vs 0.70 % (0.6.0) of one core over three alternating A/B rounds; investigation commands take 0.04–0.11 s on a real event log. See [BENCHMARKS.md](BENCHMARKS.md).

## Known limitations

See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). Notably: the on-screen error banner after a refused export and some secondary GUI actions were not verified natively; long-duration stability is not established; evidence and reports are not signed; correlation is bounded to the newest 4096 log lines; boots are inferred from telemetry; and the 0.6.0 gaps (five unreadable baseline entries, partial SMART data, no `nouveau` GPU telemetry, privacy indicator limits) are unchanged.

## Upgrade notes

Rebuild and reinstall. New files are created in the state directory on first use (`investigation-*.json*`, `evidence/`); existing state is untouched and is not migrated. Downgrading is safe: 0.6.0 ignores the new files.
