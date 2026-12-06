# SENTINEL

Local endpoint observation and diagnostics for Fedora/Wayland. The Rust CLI and Ratatui dashboard use live system data. See [verified behavior and open work](PROGRESS.md) and the [threat model](tasks/plan.md).

## Build and try it

```bash
cargo build --locked
target/debug/sentinel doctor
target/debug/sentinel dashboard
```

Use left/right to switch views, up/down to scroll, `r` to refresh and `q` to quit. Review findings in the dashboard; file actions are explicit CLI commands.

```bash
sentinel status
sentinel health
sentinel processes
sentinel privacy
sentinel network
sentinel diagnose --previous
sentinel scan ~/Downloads/example
sentinel scan --daemon ~/Downloads
sentinel scan --system --daemon
sentinel scan --yara-rules "$HOME/rules.yar" ~/Downloads/example
sentinel quarantine list
sentinel quarantine restore <id> <new-destination> --confirm
sentinel quarantine delete <id> --confirm
sentinel integrity baseline
sentinel integrity check
sentinel logs
sentinel monitor
```

Fedora packages: `clamav`, `clamav-data`, `clamav-freshclam`, `clamd`, and `yara`. `--daemon` uses `/etc/clamd.d/scan.conf` and Unix fd passing. See the [clamd configuration example](deploy/clamd-scan.example.conf). Fedora supplies `clamd@scan.service`, `clamav-freshclam.service` (or `clamav-freshclam-once.timer`), and `clamav-clamonacc.service`. Review socket access before granting it to a user; the desktop service needs only the socket, not root. Use either SENTINEL's download watcher or vendor on-access scanning on the same directory to avoid duplicate work. No engine, signature updater, or vendor unit is enabled by SENTINEL. Scan exit codes: `0` no match, `1` detection or YARA observation, `2` error or incomplete scan.

Non-heuristic ClamAV hits save a private non-executable copy plus SHA-256 and detection metadata. **The source remains in place**; the protected copy is for review and recovery. Heuristic, PUA and YARA matches are observations, with no automatic file changes. Restore never overwrites a destination and leaves the quarantine copy available. Permanent deletion affects only the identified stored copy and requires confirmation. Directory scanning skips links, mounted filesystems and kernel trees; system traversal runs as the caller and does not imply complete host coverage. Scan deep/large files manually with the vendor engine if the app's limits prevent coverage.

The session collector samples privacy every 15 seconds and health once per minute. It monitors top-level changes in `~/Downloads` (or `--watch <absolute-directory>`) and detected desktop mount directories under `/run/media/$USER` and `/media/$USER`. It does not backfill pre-existing files. Scans are serialized and rate-limited; queue overflow or restricted permissions can lose coverage. Prefer clamd for sustained work. Raw socket traffic, media contents, process arguments and credentials are not collected. PipeWire application attribution can point to a proxy, and Wayland capture outside the visible graph can go unobserved. SSH evidence is limited to the visible journal. The previously booted kernel's visible journal window is limited to 350 records.

`sentinel privacy-stop <PID> --exe <observed-path> --confirm` sends SIGTERM only to a revalidated same-user process currently holding a direct capture device. PipeWire-only and proxy observations do not authorize signaling. SENTINEL does not escalate to SIGKILL.

`sentinel network block <IP> --zone <zone> --seconds <30–3600> --confirm` requests a temporary inbound source-IP block through firewalld's own authorization. The runtime rule expires automatically. No firewall change is triggered by a detection.

`sentinel network baseline` saves currently visible non-loopback listeners and bound UDP endpoints. Later snapshots label new endpoints. Put one exact peer IP per line in `watch-ips.txt` (mode 0600) to flag configured peers. Socket snapshots do not establish which side initiated a connection.

State lives in `$XDG_STATE_HOME/sentinel` or `~/.local/state/sentinel`. Each JSONL stream keeps its current and previous segment, about 1 MiB per segment. Quarantine is capped by sample size and does not age out automatically. [Trusted-app settings](deploy/trusted-apps.example.txt) are opt-in. State belongs to the desktop user; it cannot provide tamper-proof audit history against another process running as that user.

## Optional user service

```bash
bash install.sh
systemctl --user daemon-reload
systemctl --user enable --now sentinel.service
```

The installer only places user files. Service startup on login depends on the desktop activating `graphical-session.target`; confirm that on your session before relying on it. The unit has no elevated privileges. It doesn't change SELinux, firewalld, kernel settings or groups. To roll back:

```bash
systemctl --user disable --now sentinel.service
bash uninstall.sh
systemctl --user daemon-reload
```

Optional system deployment: `deploy/sentinel-system.service` and `.timer` are separate read-only diagnostics units. An administrator must install the release binary as a root-owned, non-user-writable `/usr/local/libexec/sentinel` and install/enable the system units separately. The system sampler uses a dynamic user with journal read access, no Linux capabilities, and separate private state at `/var/lib/sentinel-system/sentinel`. It offers no privileged IPC and does not scan the desktop or change system settings. These units are not enabled by `install.sh`.

Recent RSS histories flag sustained growth in the largest processes as low-confidence evidence. A cache or normal workload can look like a leak, and a process outside the sampled top 12 is not covered.

Integrity checks annotate up to eight eligible changes per run when SHA-256, mode and ownership match installed RPM metadata. This does not prove when or why the change occurred. Other changes remain observations.

Uninstall preserves local history and quarantine. Privileged on-access blocking, source isolation and Tauri remain pending. Use `sentinel doctor` to check dependencies; the presence of a tool does not mean its corresponding protection is running.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# Only after ClamAV signatures and YARA are available:
cargo test --locked --test antivirus -- --ignored
```
