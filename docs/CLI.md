# CLI reference

`sentinel <command>`. Commands are read-only unless stated otherwise. `--help` is available on every command.

| Command | Purpose | Changes the host? |
|---|---|---|
| `status` | Collector heartbeat, scanner, ClamAV and service health. | No |
| `doctor` | Dependency and permission check. | No |
| `dashboard` | Ratatui terminal UI (←/→ views, ↑/↓ scroll, `r` refresh, `q` quit). | No |
| `health` / `processes` | Resource and process snapshot. | No |
| `network` | Listeners, bound UDP endpoints, attribution. | No |
| `network baseline` | Save currently visible non-loopback listeners; later runs label new ones. | Writes state only |
| `network block <IP> --zone <zone> --seconds <30–3600> --confirm` | Temporary firewalld source block through firewalld's own authorisation. | Yes (runtime rule that expires) |
| `privacy [--watch]` | Camera/audio/screen-capture observations with confidence. | No |
| `privacy-stop <PID> --exe <path> --confirm` | SIGTERM to a revalidated same-user process that directly holds a capture device. | Yes |
| `scan <path>` / `scan --system` | Scan with `clamscan`; add `--daemon` to use `clamd`, `--yara-rules <file>` for YARA. Regular scans keep the source in place. | Writes quarantine only for confirmed hits in isolate directories |
| `monitor [--watch <dir>] [--isolate-dir <dir>] [--exclude <path>] [--daemon]` | Collector. Automatic isolation only inside `--isolate-dir`. | Quarantine copies/moves as described |
| `quarantine list` | List isolated items. | No |
| `quarantine restore <id> <new-destination> --confirm` | Restore a non-executable copy; never overwrites. | Creates one file |
| `quarantine delete <id> --confirm` | Permanently remove a quarantine entry. | Yes |
| `integrity baseline [--replace --confirm]` | Create the baseline; replacement archives the old one. | Writes state only |
| `integrity check` | Differences from the baseline (observations, not verdicts). | No |
| `audit` | Security configuration audit with evidence, risk, detection limits and recommendation. | No |
| `report [--previous]` / `diagnose [--previous]` | Evidence-based freeze/crash report for the current or previous boot. | No |
| `incidents` | Confirmed, correlated and single-signal evidence. | No |
| `logs` | Recent events. | No |
| `sample [--emit] [--boot-report]` | One telemetry sample (used by the system timer). | No |
| `config [watch <Documents\|Desktop\|/abs/path>] [exclude <path>] [quick <hours\|off>]` | View or edit `monitor.conf` (mode 0600). Extra directories are copy-only quarantine. System directories and symlinks are refused. | Writes config only |

## `sentinel audit` output

```
[HIGH|MEDIUM|LOW|INFO] <title> (<id>)
  evidence: ...
  detection limit: ...
  recommendation: ...
```

(The CLI prints the labels in Indonesian: TINGGI, SEDANG, RENDAH, INFO.) Checks: `open_port_tcp`, `open_port_udp`, `docker_published`, `unauthenticated_http`, `world_writable`, `group_writable`, `path_hijack`, `ld_library_path`, `redundant_startup`, `suspicious_persistence`, `missing_executable`, `secret_permissions`, `privileged_groups`, `integrity_drift`, `no_baseline`.

A finding is a configuration observation. It is not a claim that malware is present, and no finding triggers an automatic fix.
