# Architecture

SENTINEL is one Rust library crate plus a CLI binary, and a separate Tauri desktop shell that links the same library. There is no daemon API and no network listener.

```
                        ┌────────────────────────────┐
  sentinel (CLI/TUI) ──►│  crates/sentinel (library) │◄── sentinel-desktop (Tauri 2)
                        │  scan · quarantine · privacy│       React/TypeScript UI
                        │  integrity · audit · health │       typed IPC, 3 commands
                        │  diagnosis · incidents      │
                        └──────────────┬─────────────┘
                                       │ files only
        ┌──────────────────────────────┼──────────────────────────────┐
        ▼                              ▼                              ▼
 ~/.local/state/sentinel       clamd (system, Unix socket)     systemd journal
 events, telemetry, baseline   signature scanning              SENTINEL_TELEMETRY
 quarantine, config            fanotify/clamonacc (optional)   (system sampler)
```

## Components

| Component | Runs as | Purpose |
|---|---|---|
| `sentinel monitor --daemon` (user unit `sentinel.service`) | desktop user | Session collector: inotify watches, scan queue, privacy sampling every 15 s, health sampling every 60 s, integrity check every 5 min, incident correlation, heartbeat. |
| `sentinel sample` (system unit `sentinel-system.service`, timer 1 min) | transient `DynamicUser` | Read-only system diagnostics line (`SENTINEL_TELEMETRY`) to the journal. No network, no capabilities, CPU/memory limited, W^X. |
| `sentinel` CLI / dashboard | desktop user | Same library, on demand. |
| `sentinel-desktop` | desktop user | Separate process. Closing it never affects the collector. Production build serves only bundled assets; remote navigation and new windows are denied; IPC is limited to `read_view`, `perform_action`, `scan_target`. |

## State

State lives in `$XDG_STATE_HOME/sentinel` (default `~/.local/state/sentinel`), directory mode 0700:

- `events.jsonl` security events (rotated into `events-archive/`, never deleted),
- `telemetry.jsonl` bounded telemetry segments,
- `baseline.json` integrity baseline (mode 0600; history archived on replacement),
- `quarantine/` isolated copies with SHA-256 and origin metadata,
- `monitor.conf`, `trusted-apps.txt`, `collector-status.json`.

The GUI never writes these files directly except through the same library actions the CLI uses.

## Module map (`crates/sentinel/src`)

`scan` (ClamAV/YARA, safe file opening), `service` (collector loop), `config` (extra watch directories and exclusions), `privacy`, `network`, `health` and `diagnosis` (telemetry and reports), `incidents` (evidence classification), `integrity` (baseline), `audit` (configuration audit), `desktop` (read models for the GUI), `host` (locking, journaling, helpers).

## Safety mechanisms

- Files are opened relative to resolved descriptors with symlink checks and size limits; hashing verifies the file did not change while being read.
- Collector locks use `flock` with a bounded retry; a regression test covers concurrent process spawns.
- Quarantine restore creates a new non-executable copy and refuses to overwrite.
- Baselines record only path, mode, owner, group, SHA-256 or symlink target. Docker Compose files are hashed, never parsed or stored.
- The integrity check caches the hash per `(size, inode, ctime)` so periodic checks stay cheap. A caller with root who forges `ctime` could evade the cache; this is documented as a limit.
