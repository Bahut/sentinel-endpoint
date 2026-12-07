# Threat model

SENTINEL is a single-user desktop tool. This document states what it tries to help with and, just as importantly, what it does not.

## Assets

- Files in watched directories (by default `~/Downloads`) and files you ask it to scan.
- Visibility into persistence mechanisms (shell startup, systemd units, autostart, cron, SSH configuration, user bin directories).
- Camera, microphone and screen-capture access by other local processes.
- The integrity of SENTINEL's own state (events, quarantine, baseline).

## Assumed adversaries

| Adversary | In scope |
|---|---|
| Commodity malware delivered as a download, matched by ClamAV/YARA signatures | Yes, detection and copy-first isolation. |
| A user-level process that adds persistence (shell rc, user unit, autostart, `~/.local/bin`) | Yes, as *observed differences from a baseline you approved*. |
| Misconfiguration that widens exposure (open ports, Docker published on all interfaces, writable libraries, hijackable `PATH`/`LD_LIBRARY_PATH`) | Yes, through the read-only configuration audit. |
| An application using the camera, microphone or screen without you noticing | Partially: observation with a stated confidence level. |
| Unknown or targeted malware, zero-days, fileless attacks | **No.** Signature and heuristic tools do not reliably detect these. |
| Root-level attackers, kernel rootkits, firmware implants | **No.** A compromised root can alter SENTINEL, its state, and the kernel interfaces it reads. |
| Network attackers | **No.** SENTINEL does not inspect traffic. It lists listeners and can request a temporary firewalld block you confirm. |

## Trust boundaries

1. **User session ↔ system.** The collector and GUI run unprivileged. The system sampler is read-only, `DynamicUser`, without capabilities or network access. Installing it needs `sudo` from you and is never done by SENTINEL itself.
2. **SENTINEL ↔ ClamAV.** Scanning goes through the local `clamd` Unix socket. Signature quality and scanner bugs are ClamAV's.
3. **GUI frontend ↔ Rust backend.** Three IPC commands with strict, typed payloads (unknown fields rejected). Destructive actions require a native confirmation. No remote content is loaded.
4. **State directory.** Mode 0700, owned by the user. Anything running as the same user can read or tamper with it (see limits).

## Security properties SENTINEL aims to keep

- No automatic remediation. Quarantine of additional directories is copy-only; deletion, restore, process termination and firewall changes need explicit confirmation.
- No collection of camera, microphone or screen *content*; only metadata.
- No credentials or file contents in the baseline or in audit output. Compose files and credential files are checked by hash/mode only.
- No outbound network connections for analysis. (The configuration audit connects only to `127.0.0.1` listeners on this host to test for unauthenticated HTTP.)
- No silent baseline replacement; replacement archives the old baseline and needs `--replace --confirm`.

## Investigation data (0.7.0)

Incidents, cases, evidence records and reports are derived from events SENTINEL already recorded. They inherit the same trust boundary: a process running as the same user can edit these files. What the design adds:

- **Tamper evidence for evidence.** Each evidence record is hashed in a manifest; `evidence verify` reports modified, missing and unlisted records. The manifest itself is not signed, so someone who can rewrite both a record and its manifest entry can go undetected.
- **Untrusted text.** Event contents (paths, signature names, process findings) can be attacker-influenced. They are stripped of control characters and length-bounded at normalization, HTML-escaped in reports, and rendered as text in the GUI. Reports declare a content-security policy that forbids scripts and network access.
- **No credential collection.** Process investigation never reads command lines, environments or memory. File evidence is metadata; files whose names look like credentials are not even hashed.
- **No unintended actions.** Investigation never terminates processes, edits baselines, quarantines files, or changes firewall rules. Closing an incident or case from the GUI needs a native confirmation.
- **Resource bounds.** Analysis, storage, evidence and notes have fixed limits, so a flood of events cannot exhaust memory or disk through this feature.

Correlation is deliberately conservative. A missed link is preferred to a false one, because a false link can mislead an investigation.

## Residual risks and non-goals

- **Same-user tampering.** A process running as you can edit state files, the user binary, and user units. The integrity baseline can reveal changes to monitored paths, but only if the check itself still runs unmodified.
- **Baseline trust.** A baseline taken on an already-compromised system records the compromise as normal.
- **Heuristic false positives and negatives.** Pattern checks (`curl | sh`, reverse-shell strings, temporary-directory execution) match legitimate installers and miss obfuscation.
- **Attribution gaps.** Process attribution depends on permissions to read `/proc` and PipeWire state.
- **Not a firewall, EDR, or sandbox.** SENTINEL does not block execution, network traffic or system calls.
