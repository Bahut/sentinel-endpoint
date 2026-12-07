# Incident investigation (v0.7.0)

SENTINEL 0.7.0 adds a local investigation workflow on top of the observations the collector already records. It helps you decide whether something needs attention. It is not an EDR, it does not certify forensic findings, and it never acts on the system by itself.

## Principles

- **Read-only analysis.** Investigation reads SENTINEL's own event log, `/proc`, and file metadata. It does not attach to processes, read process memory, collect command lines or environments, scan remote hosts, or capture traffic.
- **Severity and confidence are separate.** Severity says how serious an observation could be. Confidence says how well the evidence supports it. Correlation can raise confidence; it never raises severity.
- **Every link is explained.** A correlation is either *direct* (events share an identifier that names the same object) or *circumstantial* (plausibly related, not proven). Each carries a human-readable reason.
- **Time proximity alone never links events.**
- **Nothing is deleted or accepted automatically.** Resolving an incident, archiving a case or exporting a report keeps the original events and evidence. Baselines are never replaced.
- **Everything stays local.** No uploads. Reports are written only where you tell them to be written.

## Data flow

```
events.jsonl ─┐
investigation-observations.jsonl (audit findings, on request) ─┤
                                                               ▼
                              normalize  →  NormEvent (stable ID, source, severity,
                                            confidence, entities, flags)
                                                               ▼
                              correlate  →  incident drafts + explanations
                                                               ▼
                    investigation-incidents.json (schema v1, atomic, 0600)
                                                               ▼
  CLI (sentinel incidents / evidence / cases / report)  ·  Investigation Center (Tauri)
```

Analysis runs on demand (`sentinel incidents refresh`, the GUI "Perbarui analisis" button, or implicitly by `incidents list`). The collector is unchanged, so idle collector CPU and memory are not affected by this feature.

## Event normalization

Every record becomes a `NormEvent`:

| Field | Meaning |
|---|---|
| `id` | `ev-` + 12 hex digits of the SHA-256 of the raw line; identical lines collapse into one event |
| `ts` | epoch seconds, or none when the timestamp is missing or implausible (before 2001 or more than a day in the future) |
| `source` | `filesystem`, `antivirus`, `quarantine`, `integrity`, `network`, `audit`, `privacy`, `usb`, `health`, `kernel`, `process`, `service`, `unsupported` |
| `severity`, `confidence` | see below |
| `entities` | paths, SHA-256, `(device, inode)`, executable, PID, quarantine ID, peer, configuration finding ID |
| `flags` | for example `timestamp_untrusted`, `package_metadata_match`, `unsupported_category` |

Malformed, oversized (> 64 KiB), or category-less records are counted and skipped. Unknown categories are kept as `unsupported` with `info` severity instead of being dropped. There is no USB inventory event in SENTINEL yet, so the `usb` source is reserved.

### Default severity and confidence by event

| Event | Severity | Confidence |
|---|---|---|
| antivirus signature match | high | confirmed (the signature matched this file) |
| quarantine restore | low | confirmed |
| integrity difference | medium; low when every changed path matches installed RPM metadata | signal |
| process finding "suspicious" | medium | circumstantial |
| privacy device access | low | signal |
| performance incident | by score (low / medium / high) | circumstantial |
| configuration audit observation | by audit risk | signal |

## Correlation rules

| Rule | Kind | Condition |
|---|---|---|
| `quarantine_id` | direct | same quarantine ID |
| `same_sha256` | direct | same SHA-256 within 24 h |
| `same_file_identity` | direct | same `(device, inode)` within 24 h |
| `same_path` | direct | same exact path within 24 h |
| `same_process` | direct | same PID **and** same executable, both events in the same known boot, within 1 h |
| `same_process_unverified_boot` | circumstantial | same PID and executable within 10 min, boot unknown (a PID reuse cannot be excluded) |
| `same_executable` | circumstantial | different PIDs, same executable path, within 1 h |
| `integrity_near_detection` | circumstantial | an integrity difference within 1 h of an antivirus detection (nearest one only) |
| `repeated_configuration_finding` | direct | the same audit finding observed at least three times |

Guards that prevent false links: a PID seen with a different executable is treated as reused and refused; events from different boots are never linked by PID (boots are derived from `boot_id` in `telemetry*.jsonl`); events without a trusted timestamp are excluded from every time-based rule; duplicate events collapse; at most 5000 events are analysed per run (the newest are kept).

An incident is created for a connected group only if at least one member is *worthy*: severity of medium or higher (high for resource-usage events), any antivirus detection, or a configuration finding repeated three times.

Incident severity is the maximum of its members. Confidence is the strongest member confidence when the group is connected by direct links alone, raised to at least *corroborated* when two independent sources are directly linked, and fixed at *circumstantial* when any circumstantial link is needed to connect the group.

## Incident lifecycle

States: `new`, `investigating`, `resolved`, `false_positive`, `archived`. Refreshing preserves user decisions (status, notes, resolution, attached evidence). A `resolved` incident reopens as `new` when new related events appear; `false_positive` and `archived` stay as they are. Closed incidents are the only ones that may be dropped when the store reaches its limit (400); open incidents are never discarded, and the refresh fails with an explanation instead.

Every state change is appended to `investigation-audit.jsonl`.

## Investigation views

- **Process** (`incidents investigate`): PID, parent chain (up to five), start time, executable path, owner and mode, SHA-256 of the executable (up to 256 MiB), RPM package, and recorded observations. An observation that predates the process start is excluded and reported as PID reuse. Inaccessible or exited processes produce limitations, not errors.
- **Files**: presence, size, SHA-256 (not for credential-looking paths) and comparison with the hash recorded at detection time.
- **Integrity** (`integrity::investigate`): baseline vs current value, which attributes changed (hash, permissions, ownership, symlink target, file type, missing executable), package metadata verdict, and earlier sightings. The baseline is never modified.
- **Network** (`incidents network`): listener inventory with scope (`loopback`, `exposed`, `docker-published`), process attribution where the user may read it, change since the last recorded snapshot and listeners that repeatedly appear and disappear. No external connection is made.

## Evidence

See [EVIDENCE_SCHEMA.md](EVIDENCE_SCHEMA.md). Evidence is metadata only, with a SHA-256 manifest. Hashes show that a stored record has not changed since it was written; they do not prove the source was authentic or that the record is legally admissible.

## Cases and reports

A case groups incidents, evidence and notes. Reports are generated per case as JSON or self-contained HTML (no scripts, fonts, images or network access; the page declares `default-src 'none'`), with optional redaction of user name, home path, host name and IP addresses. Report files are created with mode 0600 and never overwrite an existing file.

## Limits

Bounded by design: 400 incidents, 60 timeline events per incident, 100 notes per incident, 200 cases, 500 evidence records (configurable 10–5000), 64 KiB per evidence record, 5000 events per analysis run, 2 MiB of log read per segment.
