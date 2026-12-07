# Known limitations

These are the gaps recorded at the 0.6.0 release. Anything not listed as verified here should be treated as unverified.

## Verification gaps

- **Native GUI coverage is broad but not complete.** On Fedora 44 / Hyprland 0.56 (Wayland) the built `sentinel-desktop` was driven with real key and mouse events (Hyprland's `send_shortcut` and cursor dispatchers) against a temporary state directory with synthetic events, and every result was checked against the files SENTINEL wrote, not only by screenshot. Verified natively in 0.7.0: opening the **Audit page** and the **Investigation Center**; **refresh analysis**; **creating a case**; **adding a note** (typed text); **starting an investigation**, **adding an incident to a case**, **marking a false positive** and **archiving a case** (the last two through the confirmation dialog, with incidents kept); the **native confirmation dialog** (Escape cancels without changing anything, Enter applies the change and writes an audit entry); **collecting evidence** (manifest record, attachment to the incident, `evidence verify` passing and then failing after the record was altered); **the native save dialog** with **HTML export (redacted)** and **JSON export (not redacted)** (files 0600, redaction visible in the content, no overwrite of an existing file, cancel writes nothing); and **closing the GUI without affecting the running collector**. **Not verified natively:** the on-screen error banner after a refused export (it scrolls out of view and OCR could not read it; the refusal itself is verified by the file staying unchanged) and the remaining secondary buttons (for example reopening an incident or setting a case to investigating). Those paths are covered by Rust tests and Playwright fixtures. Playwright fixtures are not native Tauri tests, and the OCR checks are coarse.
- GTK directory-picker dialogs cannot be automated; the directory scan path is covered by Rust integration tests only.
- "Scan full home" was not run end to end.
- Live Wayland screen sharing and real remote-desktop software were not tested; those indicators are therefore unverified against real tools.
- The notification pop-up was not observed visually.
- **Long-duration stability is not established.** The GUI soak tests lasted 35 minutes (0.6.0) and 25 and 29 minutes (0.7.0, Investigation Center with reloads and navigation): no crash, PSS stabilised after a 10-minute warm-up. A planned 60-minute run was stopped at 29 minutes. This does not prove the absence of slow leaks. An extended multi-hour soak is scheduled for v0.9.0.
- The collector CPU overhead of 0.0–0.1 percentage point versus the previous build is within measurement noise (see [BENCHMARKS](BENCHMARKS.md)).

## Platform and hardware

- Developed and tested on one machine: Fedora 44, Hyprland, Intel iGPU, NVMe SSD, ClamAV 1.4.x. Other distributions, desktops and X11 sessions are untested.
- No Windows or macOS code. See [PORTABILITY](PORTABILITY.md).
- The discrete NVIDIA GPU running the `nouveau` driver exposes no telemetry. SMART data lacks the error log and wear details.
- Default monitored paths include the author's desktop dotfile layout (for example `~/.config/hypr`, `~/.config/ml4w`). Adjust `integrity.rs` roots if yours differ.

## Detection limits

- ClamAV/YARA are signature based. Unknown, fileless or obfuscated threats are not detected. A clean scan is not proof of safety.
- The integrity baseline records an **observed state**. It cannot tell whether that state was already compromised. Executables from third parties (for example AI CLIs and downloaded tools) are recorded but **not verified as authentic**.
- Five baseline entries were unreadable without root and are a **coverage gap**: `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, and two further entries that could not be identified without privileges. Changes to these are not detected.
- Unit files from RPM packages under `/usr/lib/systemd` are not part of the baseline; only `/etc/systemd`, user units, and referenced executables are.
- The configuration audit tests loopback HTTP with `GET /` and `GET /api/config` only. A 2xx reply is an indicator, not proof of a vulnerable API. Firewall reachability is not evaluated, so "exposed" means "listening beyond loopback".
- `sudoers` policy (NOPASSWD) is not readable unprivileged and is not evaluated.
- Docker publication is detected from `docker-proxy` arguments; ports forwarded purely by nftables rules are not seen.
- Pattern checks for persistence are heuristics (see the threat model).

## Dependencies

- RustSec reports no vulnerabilities. One warning remains: `chrono` is unmaintained (RUSTSEC-2026-0543) and appears only in the desktop lockfile's cross-platform tree; it is not compiled into the Linux build. `npm audit` reports no advisories at release time.
- The optional `tray` feature is not part of the release build.

## Operational

- The collector runs as the desktop user and relies on the user's `systemd --user` session.
- Quarantine of watched directories other than the isolate directory is copy-only by design: the original file remains and may still be executed.
- The system sampler must be installed by an administrator; SENTINEL never escalates privileges.

## Investigation (0.7.0)

- **Correlation is conservative and bounded.** It analyses the newest 4096 lines of the event log (plus 2048 observation lines) and at most 5000 events per run. Older history is not re-read; incidents already stored keep their own timeline copy (up to 60 events).
- **Boot identity is inferred.** Events carry no boot ID, so boots are derived from `boot_id` in `telemetry*.jsonl`. Where telemetry does not cover a timestamp, PID-based links are downgraded to circumstantial or refused.
- **No USB inventory source exists yet**, so `usb` events cannot be correlated. Unknown event categories are kept as `unsupported`.
- **Process investigation sees what the user may see.** Root-owned or other users' processes, kernel threads and exited processes yield partial data. Command lines and environments are deliberately not collected.
- **PID reuse detection depends on timestamps.** It compares the process start time with the observation time; clock changes can defeat it.
- **Evidence is not signed.** The manifest detects accidental or unsophisticated changes to a record. It does not defend against a same-user attacker who rewrites a record and its manifest entry, and it makes no claim of forensic admissibility.
- **Reports are not signed** and, unless `--redact` is used, contain local paths, user and host names. Redaction is pattern-based (known user, home, host name, IPv4/IPv6 literals) and cannot find every personal detail inside free text.
- **Network investigation is a local socket inventory.** It does not evaluate firewall reachability, and root-owned or `docker-proxy` listeners are unattributed.
- **The GUI shows the 150 newest/open incidents** and processes without hashing (to stay responsive); the CLI (`incidents list`, `incidents investigate`) provides the full view.
- **GUI text is Indonesian**; the CLI and documentation are English.

## Carried over unchanged from 0.6.0

These were **not** addressed in 0.7.0 and must not be assumed resolved: five baseline entries unreadable without root, partial NVMe SMART data (no error log or wear details), no telemetry from the `nouveau` discrete GPU, and the privacy / remote-desktop indicator limits (metadata only; not proof of recording; untested with real remote-desktop software and Wayland screen sharing).
