# SENTINEL implementation plan and threat model

Single-user, local-first Fedora endpoint monitor. The collector reports evidence, the CLI and Ratatui present it, and any privileged capability is a separately authorized addition. Default to observation. Keep Tauri optional and after the terminal interface.

| Module | Responsibility | Depends on |
| --- | --- | --- |
| health | procfs/PSI, temperatures, GPU, processes, journal evidence, telemetry | Linux and systemd |
| privacy | PipeWire graph, device access, attribution, allowlist and alerts | desktop user session |
| network | ss and SSH journal, exposure and firewall response | Linux and firewalld |
| integrity | protected baseline, persistence paths, ownership and mode drift | Linux and RPM |
| scanner | ClamAV, YARA, downloads and removable media | local scanner tools |
| quarantine | evidence and controlled containment, review and recovery | scanner, private storage |
| dashboard | CLI and Ratatui, optional Tauri later | collectors and local state |
| services | bounded jobs and session services, privileged deployment separately | collectors, systemd |

Build order: read-only collectors and CLI → Ratatui → local file scanning and event monitoring → quarantine → services and diagnostics coverage → optional graphical client.

## Host evidence

Fedora Workstation 44, kernel 7.2.5, Hyprland on Wayland, Rust/Cargo 1.100.1, systemd 259, PipeWire 1.6.8 and WirePlumber 0.5.14. PipeWire graph and previous kernel journal were readable from the session. Service status (firewalld, auditd, sshd) and MAC policy (SELinux) are host-specific and not assumed by the plan. RTX 4050 on `nouveau`, no `nvidia-smi`; sysfs/DRM may lack metrics and absent values must stay absent. ClamAV and YARA may be absent on a target host. No privileged operations during development without explicit approval.

## Threat model

- **Assets:** file availability, quarantine recoverability, host configuration, local audit history and privacy. Never collect media content or transmit scanned data externally.
- **Adversaries:** malicious files/archives, a writable download or removable filesystem, spoofed PipeWire client metadata, event floods, PID reuse, untrusted journal text, and an ordinary local process. A compromised root/kernel/session user can defeat matching observation and modify data owned by that identity. Do not present user-owned logs as tamper-proof.
- **File trust boundary:** resolve paths without symlinks or magic links, check opened file type and size, stage exact bytes in a private directory and scan the stage. Never delete by arbitrary original path. Do not offer automatic source removal in shared directories without a safe atomic containment design. Separate signature evidence from heuristic alerts. Restoration must not overwrite existing files or restore executable permissions automatically.
- **Process boundary:** display kernel-confirmed process facts and identify their source. A PipeWire server credential can name a proxy. Do not action claimed names or PIDs; use pidfds and require explicit user authorization against a revalidated observed identity before a termination feature is enabled.
- **Privilege boundary:** session monitor runs as the desktop user. Privileged monitoring, fanotify and firewalld mutations are opt-in and separate. Do not expose root shell, arbitrary path reads, or writable root RPC. Authenticate a future Unix-socket client with kernel peer credentials and policy-check individual actions.
- **Resource boundary:** constrain subprocess lifetime and output, bound logs and queue depth, serialize scans, reject special files, do not rescan quarantine. Diagnostic heuristics cite observations, coverage and confidence; absence of evidence is not evidence of a clean host.

## Verification

Build with locked Cargo dependencies. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and live CLI checks. Exercise the dashboard in a PTY. Test network attribution against a loopback listener. Use metadata-only camera/mic tests when feasible. Run EICAR against a real scanner with a local database; never claim detection if the engine or database is missing. Verify service units without enabling them; activation and package installation require separate approval.
