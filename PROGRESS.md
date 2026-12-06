# Progress

Working directory: `~/sentinel`. Rustup stable is in `~/.cargo/bin`.

## 0.2 — Active Endpoint Protection

- Fedora 44 repoquery found ClamAV 1.4.7 and YARA 4.5.5. Prior sudo invocation needed authentication and the old repository metadata fetch timed out. Retried via terminal with only official Fedora HTTPS mirrors, following package-install approval; service activation requires separate approval.
- The approved Fedora packages and vendor units are installed. FreshClam updated daily signatures from 28189 to 28203, tested the database and notified clamd. Local socket ACL grants the desktop user access without a group change.
- SELinux blocked `SCM_RIGHTS` descriptor passing. Switched desktop scanner and vendor fanotify service to local socket streaming; EICAR passed on the host with MAC enforcement active. Fanotify logged EICAR in Downloads in observation mode.
- Scoped isolation now keeps both a verified non-executable sample and the moved original inode. Unit and host clamd tests cover hash failure, duplicate samples, actual isolation, no-overwrite restoration, replacement preservation and confirmed deletion.
- Inotify now reports scanner failures and coverage gaps, checks mountinfo, queues a bounded initial removable inventory and respects path/SHA-256 exclusions. Mount inventory and exclusions have fixture tests; physical USB remains untested.
- Privacy separates playback monitors from hardware inputs and recognizes Hyprland portal video nodes using active links plus the source client executable. Tests include spoofed and matching portal identities; the live PipeWire graph remains readable. Physical screen sharing was not initiated.
- Diagnostics now persist PSI history, battery, AC/USB power, temperatures and NVIDIA runtime power state with durable writes and preserved security-log archives. Live BAT1/ACAD and suspended nouveau GPU readings verified. Repeated PSI samples are reported as evidence, not proof of a crash cause.

## Completed

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.
- Network: verified `ss` against a real loopback listener and created a live listener baseline. Peer watchlist and firewalld input validation tested with fixtures; no firewall rule was applied. SSH reads only the visible journal.
- Privacy: graph fixtures, live attribution of an opened `/dev/video0` descriptor without streaming, and a synthetic PipeWire audio source attributed to `pw-cat`. Confirmed PIDFD SIGTERM and audit logging on a disposable descriptor holder. A live synthetic privacy event was logged and `notify-send` returned success. Physical streaming and on-screen rendering were not checked.
- Scanner/quarantine: tested errors, symlink rejection, hash verification, no-overwrite restore and scoped deletion. Verified clean scan, EICAR signature and quarantine copy, and YARA test marker in a network-isolated namespace using signature-verified Fedora RPMs (ClamAV 1.4.7/YARA 4.5.5). Verified manual and inotify-triggered EICAR scans via Unix FD passing to a temporary clamd instance. `freshclam --version` succeeded against the extracted Fedora config; signature updating and `clamonacc` activation were not exercised. Originals are intentionally retained.
- Integrity: tested content drift and symlink reporting. Created a live baseline in temporary XDG state and verified installed RPM correlation using `/etc/ssh/ssh_config` with a modified test baseline only.
- Dashboard: rendered and quit successfully in a PTY. Includes diagnostic and management views; mutating actions use the CLI.
- Session collector: tested live inotify download event dispatch, bounded telemetry write, and graceful SIGTERM. Idle release build used 5,140 KiB RSS and 0.86% of one CPU over 20.2 s, including waited subprocess CPU. Scan-load and long-run behavior were not measured.
- Deployment: user installer/uninstaller tested in a temporary HOME. User unit and separate system sample service/timer passed `systemd-analyze verify` with staged executable paths. Two consecutive boot samples emitted exactly one previous-boot event. Services were not activated.
- Diagnostics: live persistent RSS sample and previous-boot journal check. Trend fixtures verify sustained growth detection and separation of reused PIDs and boots.

## In progress

- Authorized DNF transaction did not complete; tools were instead verified in a temporary namespace. No system unit was activated.

## Remaining

- Physical removable-device test, `clamonacc`/`freshclam` activation and end-to-end service deployment.
- Original-file containment and optional Tauri.
