# Investigation data schemas (v1)

All files live in the SENTINEL state directory (`$XDG_STATE_HOME/sentinel`, default `~/.local/state/sentinel`, mode 0700). Every file is owned by the user with mode 0600, has a single hard link, and is replaced atomically (temporary file in the same directory, `fsync`, `rename`, `fsync` of the directory). Files that are symlinks, hard-linked, or readable by others are refused.

Each store carries `schema_version`. A file from a **newer** schema is never read or modified. Older files are migrated on load (schema 0 → 1: `state` becomes `status`, missing `confidence` and `severity` receive safe defaults); unknown fields are ignored.

## `investigation-incidents.json`

```json
{
  "schema_version": 1,
  "incidents": [{
    "id": "inc-01ff678879",
    "created": 1796656000, "updated": 1796656000,
    "first_observed": 1796547937, "last_observed": 1796656400,
    "category": "signature_detection",
    "severity": "high",
    "confidence": "confirmed",
    "status": "new",
    "summary": "Signature … matched … (+2 related event(s))",
    "event_ids": ["ev-6a1c0f2b9d11"],
    "events_total": 3,
    "timeline": [{"id": "ev-…", "ts": 1796547937, "source": "antivirus", "category": "antivirus_signature",
                  "severity": "high", "confidence": "confirmed", "summary": "…", "flags": [], "why": "Same quarantine ID q-…"}],
    "evidence_refs": ["evd-4f2a9c10"],
    "explanations": [{"rule": "quarantine_id", "kind": "direct", "text": "Same quarantine ID q-…", "events": ["ev-…"]}],
    "limitations": ["…"], "recommended": ["…"],
    "notes": [{"at": 1796656100, "text": "…"}],
    "resolution": {"at": 1796656200, "status": "resolved", "text": "…"}
  }]
}
```

Enumerations: `severity` = `info | low | medium | high | critical`; `confidence` = `signal | circumstantial | corroborated | confirmed`; `status` = `new | investigating | resolved | false_positive | archived`; explanation `kind` = `direct | circumstantial`.

`timeline` holds at most 60 events (highest severity first when trimmed) so it survives rotation of `events.jsonl`. Timestamps are UTC epoch seconds.

## `investigation-cases.json`

```json
{"schema_version": 1, "cases": [{
  "id": "case-87cb9d", "created": 0, "updated": 0, "title": "…", "status": "new",
  "incident_ids": ["inc-…"], "evidence_refs": ["evd-…"],
  "notes": [{"at": 0, "text": "…"}], "resolution": null}]}
```

## `evidence/manifest.json` and `evidence/evd-XXXXXXXX.json`

Record (pretty-printed JSON, at most 64 KiB):

```json
{
  "schema_version": 1, "id": "evd-4f2a9c10", "created": 1796656000,
  "source": "file | process | incident",
  "subject": "/path or pid 123 /usr/bin/x or inc-…",
  "collector": "sentinel 0.7.0",
  "data": { "…": "source-specific metadata" },
  "limitations": ["Only metadata is recorded; file contents are never copied into evidence."]
}
```

`data` for `file`: `path`, `type` (`file | symlink | directory | other`), `size`, `uid`, `gid`, `owner`, `mode`, `links`, `inode`, `device`, `mtime`, `ctime`, `link_target` (symlinks, not followed), `sha256` (null for symlinks, directories, oversized files and credential-looking paths), `package`, `integrity` (baseline comparison), `existing_detections` (event IDs of earlier antivirus records for the same path or hash).

`data` for `process`: the read-only process facts described in [INVESTIGATION.md](INVESTIGATION.md). The command line and environment are never recorded.

Manifest:

```json
{"schema_version": 1, "entries": [{
  "id": "evd-4f2a9c10", "file": "evd-4f2a9c10.json", "sha256": "…64 hex…", "bytes": 1089,
  "created": 1796656000, "source": "file", "subject": "…", "incident": "inc-…"}]}
```

`sentinel evidence verify` recomputes each record's SHA-256 and reports `ok`, `modified`, `missing`, or `unlisted` (a record file the manifest does not list).

## `investigation-audit.jsonl`

One JSON object per line, rotated by size like other SENTINEL logs:

```json
{"category": "investigation_audit", "action": "incident_status_changed", "target": "inc-…", "detail": "new -> resolved", "timestamp_epoch": 0}
```

Actions: `incident_status_changed`, `incident_note_added`, `incident_merged`, `incident_reopened`, `incident_dropped`, `evidence_attached`, `evidence_collected`, `evidence_pruned`, `case_created`, `case_incident_added`, `case_evidence_added`, `case_note_added`, `case_status_changed`, `report_exported`. Detail text is sanitised and limited to 300 characters; note text itself is not copied into the audit log.

## `investigation-observations.jsonl`

Dated configuration-audit findings recorded by `incidents refresh --audit`: `{"category": "audit_observation", "id": "<finding id>", "risk": "high|medium|low", "timestamp_epoch": 0}`. Only the finding ID and risk are stored, not the evidence lines.

## `investigation-listeners.jsonl`

Snapshots recorded by `incidents network --record`: `{"category": "listener_snapshot", "keys": ["tcp/5432/loopback/postgres"], "timestamp_epoch": 0}`.

## `investigation.conf` (optional, mode 0600)

```
evidence-max 500             # 10–5000 records
evidence-retention-days 90   # 1–3650; applied only by `sentinel evidence prune --confirm`
```

Invalid or out-of-range values fall back to the defaults.

## Report JSON (`sentinel report export CASE --format json`)

`schema_version`, `generated`, `case`, `executive_summary`, `risk_assessment` (`highest_severity`, `highest_confidence`), `incidents[]` (the incident objects above), `evidence[]` (id, source, subject, sha256, bytes, created, verification result), `system` (SENTINEL version, OS, kernel, host name), `recommended_actions[]`, `limitations[]`. With `--redact`, every string value has the user name, home directory, host name and IP addresses replaced by `<user>`, `~`, `<host>`, `<ip>`.
