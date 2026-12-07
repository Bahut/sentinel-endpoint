# Known limitations

These are the gaps recorded at the 0.6.0 release. Anything not listed as verified here should be treated as unverified.

## Verification gaps

- **Native GUI coverage is partial.** The GUI was built and launched natively on Fedora 44 / Hyprland (Wayland), and earlier releases had all nine original pages opened with real data. For 0.6.0 the new **Audit page was only exercised in a browser with synthetic fixtures** (Playwright). Automated navigation of the native window was not possible on Hyprland 0.56. Playwright fixtures are not native Tauri tests.
- GTK directory-picker dialogs cannot be automated; the directory scan path is covered by Rust integration tests only.
- "Scan full home" was not run end to end.
- Live Wayland screen sharing and real remote-desktop software were not tested; those indicators are therefore unverified against real tools.
- The notification pop-up was not observed visually.
- The GUI soak test lasted 35 minutes; no monotonic growth was seen, which does not prove there are no long-term leaks.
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
