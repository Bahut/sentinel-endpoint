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
| `incidents` | v0.6.0 evidence report: confirmed, correlated and single-signal evidence (unchanged). | No |
| `logs` | Recent events. | No |
| `sample [--emit] [--boot-report]` | One telemetry sample (used by the system timer). | No |
| `config [watch <Documents\|Desktop\|/abs/path>] [exclude <path>] [quick <hours\|off>]` | View or edit `monitor.conf` (mode 0600). Extra directories are copy-only quarantine. System directories and symlinks are refused. | Writes config only |

## Investigation commands (0.7.0)

Analysis is local and read-only. Commands that record a decision (status, note, case, evidence) write only to SENTINEL's own state and append to `investigation-audit.jsonl`. Timestamps are shown in UTC.

| Command | Purpose |
|---|---|
| `incidents list [--status S] [--severity MIN] [--source SRC] [--query TEXT] [--since 7d\|EPOCH] [--until …] [--all] [--limit N] [--offset N]` | Refresh and list incidents, newest first. Closed incidents are hidden unless `--all` or `--status` is given. |
| `incidents show ID` | Summary, severity and confidence, why events are linked, limitations, recommended actions, notes. |
| `incidents timeline ID [--source SRC] [--severity MIN] [--since …] [--until …] [--limit N] [--offset N]` | Chronological events with the reason each was linked. |
| `incidents investigate ID` | Read-only deep dive: process facts, file state against the hash at detection time, integrity differences, network context. |
| `incidents status ID new\|investigating\|resolved\|false-positive\|archived [--note T]` | Change status. |
| `incidents resolve ID --note T [--false-positive]` | Close an incident; events are untouched. |
| `incidents note ID TEXT` | Add an investigation note. |
| `incidents refresh [--audit]` | Re-derive incidents; `--audit` also records the configuration audit findings so repeats can be recognised. |
| `incidents network [--record]` | Listener inventory with scope and attribution; `--record` stores a snapshot for change detection. |
| `evidence list` / `evidence show ID` | List records / print one record. |
| `evidence collect file PATH [--incident ID]` | Metadata, SHA-256 (not for credential-looking paths) and baseline comparison. Contents are never copied. |
| `evidence collect process PID [--incident ID]` | Read-only process facts (no command line, no environment). |
| `evidence collect incident ID` | Snapshot of an incident's timeline and explanations. |
| `evidence verify [ID]` | Recompute record hashes against the manifest; exits non-zero on any problem. |
| `evidence prune [--older-than-days N] --confirm` | Delete old records that no open case or incident references. |
| `cases list` / `cases show ID` | Browse cases. |
| `cases create TITLE` · `cases add CASE INCIDENT` · `cases evidence CASE EVIDENCE` · `cases note CASE TEXT` | Build a case. |
| `cases status CASE STATUS [--note T]` · `cases resolve CASE --note T` · `cases archive CASE` | Close a case. Incidents and evidence are kept. |
| `report generate CASE` | Plain-text summary. |
| `report export CASE [--format json\|html] [--redact] [--output FILE]` | Write a report. `--redact` replaces the user name, home path, host name and IP addresses. Existing files are never overwritten; files are created with mode 0600. Without `--output` the report goes to stdout. |

`sentinel report --previous` keeps its v0.6.0 meaning (boot diagnostics). Details: [INVESTIGATION.md](INVESTIGATION.md), [EVIDENCE_SCHEMA.md](EVIDENCE_SCHEMA.md).

## `sentinel audit` output

```
[HIGH|MEDIUM|LOW|INFO] <title> (<id>)
  evidence: ...
  detection limit: ...
  recommendation: ...
```

(The CLI prints the labels in Indonesian: TINGGI, SEDANG, RENDAH, INFO.) Checks: `open_port_tcp`, `open_port_udp`, `docker_published`, `unauthenticated_http`, `world_writable`, `group_writable`, `path_hijack`, `ld_library_path`, `redundant_startup`, `suspicious_persistence`, `missing_executable`, `secret_permissions`, `privileged_groups`, `integrity_drift`, `no_baseline`.

A finding is a configuration observation. It is not a claim that malware is present, and no finding triggers an automatic fix.
