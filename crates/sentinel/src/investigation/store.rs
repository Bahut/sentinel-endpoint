//! Persistence for incidents: atomic, private, bounded, and audited.
use super::correlate::{self, BootMap};
use super::model::{
    self, Confidence, Incident, IncidentStore, Note, Resolution, Severity, Source, Status,
    TimelineEvent,
};
use super::normalize;
use crate::{host, scan};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub const INCIDENTS_FILE: &str = "investigation-incidents.json";
pub const OBSERVATIONS_FILE: &str = "investigation-observations.jsonl";
pub const AUDIT_FILE: &str = "investigation-audit.jsonl";
pub const MAX_INCIDENTS: usize = 400;
pub const MAX_NOTES: usize = 100;
pub const MAX_NOTE_CHARS: usize = 2000;
const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;

/// Read a private state file without following symlinks. `Ok(None)` when absent.
pub fn read_state(state: &Path, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let path = state.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => (),
    }
    let mut file = scan::open_regular(&path, limit).with_context(|| format!("reading {name}"))?;
    let meta = file.metadata()?;
    if meta.uid() != host::uid() || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        bail!("{name} has unsafe ownership, permissions or links; refusing to use it");
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// Write a private state file atomically (temp file in the same directory, fsync, rename, fsync dir).
pub fn write_state(state: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut temp = tempfile::Builder::new()
        .prefix(".inv-")
        .tempfile_in(state)?; // created 0600
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(state.join(name)).map_err(|e| e.error)?;
    fs::File::open(state)?.sync_all()?;
    Ok(())
}

/// Serialise investigation updates. The guard keeps the lock for as long as it is alive.
pub fn lock(state: &Path) -> Result<fs::File> {
    let gate = host::private_file(&state.join("investigation.lock"))?;
    host::lock(&gate, false)?;
    Ok(gate)
}

pub fn audit_log(state: &Path, action: &str, target: &str, detail: &str) -> Result<()> {
    host::record(
        state,
        AUDIT_FILE,
        json!({"category": "investigation_audit", "action": action, "target": target, "detail": host::safe(detail).chars().take(300).collect::<String>(), "timestamp_epoch": host::now()}),
    )
}

pub fn load(state: &Path) -> Result<IncidentStore> {
    match read_state(state, INCIDENTS_FILE, MAX_STORE_BYTES)? {
        None => Ok(IncidentStore {
            schema_version: model::SCHEMA_VERSION,
            incidents: Vec::new(),
        }),
        Some(bytes) => model::migrate_incidents(
            serde_json::from_slice(&bytes).context("incident store is not valid JSON")?,
        ),
    }
}

pub fn save(state: &Path, store: &IncidentStore) -> Result<()> {
    write_state(state, INCIDENTS_FILE, &serde_json::to_vec(store)?)
}

/// Record the current audit findings as dated observations so repeats can be recognised later.
pub fn record_audit_observations(
    state: &Path,
    report: &crate::audit::Report,
    now: u64,
) -> Result<usize> {
    let mut written = 0;
    for finding in report.findings.iter().filter(|f| f.risk != "info") {
        host::record(
            state,
            OBSERVATIONS_FILE,
            json!({"category": "audit_observation", "id": finding.id, "risk": finding.risk, "timestamp_epoch": now}),
        )?;
        written += 1;
    }
    Ok(written)
}

#[derive(Debug, Default, Serialize)]
pub struct RefreshReport {
    pub created: usize,
    pub updated: usize,
    pub total: usize,
    pub events_read: usize,
    pub rejected: usize,
    pub duplicates: usize,
    pub pid_reuse_refused: usize,
    pub boot_change_refused: usize,
    pub untrusted_time_skipped: usize,
    pub reopened: Vec<String>,
}

fn clip_note(text: &str) -> String {
    host::safe(text).chars().take(MAX_NOTE_CHARS).collect()
}

fn merge_timeline(old: &[TimelineEvent], new: &[TimelineEvent]) -> Vec<TimelineEvent> {
    let mut by_id: std::collections::BTreeMap<String, TimelineEvent> =
        old.iter().map(|e| (e.id.clone(), e.clone())).collect();
    for event in new {
        by_id.insert(event.id.clone(), event.clone());
    }
    let mut all: Vec<TimelineEvent> = by_id.into_values().collect();
    all.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ts.cmp(&b.ts)));
    all.truncate(correlate::MAX_TIMELINE);
    all.sort_by(|a, b| (a.ts.is_none(), a.ts, &a.id).cmp(&(b.ts.is_none(), b.ts, &b.id)));
    all
}

/// Merge freshly derived incidents into the store, preserving everything the user decided.
fn upsert(
    store: &mut IncidentStore,
    drafts: Vec<Incident>,
    now: u64,
    report: &mut RefreshReport,
    journal: &mut Vec<(String, String, String)>,
) {
    for draft in drafts {
        let wanted: HashSet<&str> = draft.event_ids.iter().map(String::as_str).collect();
        let mut hits: Vec<usize> = store
            .incidents
            .iter()
            .enumerate()
            .filter(|(_, i)| {
                i.id == draft.id || i.event_ids.iter().any(|e| wanted.contains(e.as_str()))
            })
            .map(|(k, _)| k)
            .collect();
        if hits.is_empty() {
            store.incidents.push(draft);
            report.created += 1;
            continue;
        }
        hits.sort_by_key(|&k| (store.incidents[k].created, store.incidents[k].id.clone()));
        let base_id = store.incidents[hits[0]].id.clone();
        let others: Vec<String> = hits[1..]
            .iter()
            .map(|&k| store.incidents[k].id.clone())
            .collect();
        for other in others {
            let pos = store
                .incidents
                .iter()
                .position(|i| i.id == other)
                .expect("hit exists");
            let absorbed = store.incidents.remove(pos);
            let kept = store
                .incidents
                .iter_mut()
                .find(|i| i.id == base_id)
                .expect("base exists");
            journal.push((
                "incident_merged".into(),
                kept.id.clone(),
                format!("absorbed {}", absorbed.id),
            ));
            kept.notes.extend(absorbed.notes);
            kept.evidence_refs.extend(absorbed.evidence_refs);
            kept.event_ids.extend(absorbed.event_ids);
            kept.timeline = merge_timeline(&kept.timeline, &absorbed.timeline);
        }
        let base = store
            .incidents
            .iter()
            .position(|i| i.id == base_id)
            .expect("base exists");
        let current = &mut store.incidents[base];
        let known: BTreeSet<String> = current.event_ids.iter().cloned().collect();
        let grew = draft.event_ids.iter().any(|e| !known.contains(e));
        let ids: BTreeSet<String> = known
            .into_iter()
            .chain(draft.event_ids.iter().cloned())
            .collect();
        current.first_observed = [current.first_observed, draft.first_observed]
            .into_iter()
            .flatten()
            .min();
        current.last_observed = [current.last_observed, draft.last_observed]
            .into_iter()
            .flatten()
            .max();
        current.category = draft.category;
        current.severity = current.severity.max(draft.severity);
        current.confidence = current.confidence.max(draft.confidence);
        current.summary = draft.summary;
        current.events_total = ids.len() as u32;
        current.event_ids = ids.into_iter().collect();
        current.timeline = merge_timeline(&current.timeline, &draft.timeline);
        current.explanations = draft.explanations;
        current.limitations = draft.limitations;
        current.recommended = draft.recommended;
        if grew {
            current.updated = now;
            report.updated += 1;
            if current.status == Status::Resolved {
                current.status = Status::New;
                report.reopened.push(current.id.clone());
                journal.push((
                    "incident_reopened".into(),
                    current.id.clone(),
                    "new related events after resolution".into(),
                ));
            }
        }
    }
}

/// Re-derive incidents from the event history. Idempotent; bounded; never deletes user data.
pub fn refresh(state: &Path, now: u64) -> Result<RefreshReport> {
    let _gate = lock(state)?;
    let mut lines = host::history_tail(state, "events.jsonl", 4096)?;
    lines.extend(host::history_tail(state, OBSERVATIONS_FILE, 2048)?);
    let telemetry = {
        let mut t = host::history_tail(state, "telemetry.jsonl", 4096).unwrap_or_default();
        t.extend(host::history_tail(state, "telemetry.previous.jsonl", 4096).unwrap_or_default());
        t
    };
    let mut report = RefreshReport::default();
    let mut events = Vec::new();
    for line in &lines {
        match normalize::normalize(line, now) {
            Ok(event) => events.push(event),
            Err(_) => report.rejected += 1,
        }
    }
    report.events_read = events.len();
    let output = correlate::correlate(events, &BootMap::from_telemetry(&telemetry));
    report.duplicates = output.stats.duplicates;
    report.pid_reuse_refused = output.stats.pid_reuse_refused;
    report.boot_change_refused = output.stats.boot_change_refused;
    report.untrusted_time_skipped = output.stats.untrusted_time_skipped;
    let drafts: Vec<Incident> = output
        .drafts
        .iter()
        .map(|d| correlate::build_incident(&output, d, now))
        .collect();
    let mut store = load(state)?;
    let mut journal = Vec::new();
    upsert(&mut store, drafts, now, &mut report, &mut journal);
    store
        .incidents
        .sort_by(|a, b| b.last_observed.cmp(&a.last_observed).then(a.id.cmp(&b.id)));
    if store.incidents.len() > MAX_INCIDENTS {
        // Only closed incidents may be dropped; open ones are never discarded silently.
        let mut excess = store.incidents.len() - MAX_INCIDENTS;
        let mut keep = Vec::new();
        for incident in store.incidents.drain(..).rev() {
            if excess > 0 && incident.status.is_closed() {
                excess -= 1;
                journal.push((
                    "incident_dropped".into(),
                    incident.id,
                    "store limit reached; closed incident removed".into(),
                ));
            } else {
                keep.push(incident);
            }
        }
        keep.reverse();
        store.incidents = keep;
        if excess > 0 {
            bail!(
                "incident store is full of open incidents; resolve or archive some before refreshing again"
            );
        }
    }
    report.total = store.incidents.len();
    save(state, &store)?;
    for (action, target, detail) in journal {
        audit_log(state, &action, &target, &detail)?;
    }
    Ok(report)
}

fn find_mut<'a>(store: &'a mut IncidentStore, id: &str) -> Result<&'a mut Incident> {
    store
        .incidents
        .iter_mut()
        .find(|i| i.id == id)
        .with_context(|| format!("no incident {id}; run `sentinel incidents list`"))
}

pub fn set_status(
    state: &Path,
    id: &str,
    status: Status,
    note: Option<&str>,
    now: u64,
) -> Result<()> {
    let _gate = lock(state)?;
    let mut store = load(state)?;
    let incident = find_mut(&mut store, id)?;
    let before = incident.status;
    incident.status = status;
    incident.updated = now;
    if status.is_closed() && status != Status::Archived {
        incident.resolution = Some(Resolution {
            at: now,
            status,
            text: note.map(clip_note).unwrap_or_default(),
        });
    } else if !status.is_closed() {
        incident.resolution = None;
    }
    save(state, &store)?;
    audit_log(
        state,
        "incident_status_changed",
        id,
        &format!("{} -> {}", before.as_str(), status.as_str()),
    )
}

pub fn add_note(state: &Path, id: &str, text: &str, now: u64) -> Result<()> {
    if text.trim().is_empty() {
        bail!("a note cannot be empty");
    }
    let _gate = lock(state)?;
    let mut store = load(state)?;
    let incident = find_mut(&mut store, id)?;
    if incident.notes.len() >= MAX_NOTES {
        bail!("incident {id} already has {MAX_NOTES} notes");
    }
    incident.notes.push(Note {
        at: now,
        text: clip_note(text),
    });
    incident.updated = now;
    save(state, &store)?;
    audit_log(state, "incident_note_added", id, "note added")
}

pub fn attach_evidence(state: &Path, id: &str, evidence_id: &str, now: u64) -> Result<()> {
    let _gate = lock(state)?;
    let mut store = load(state)?;
    let incident = find_mut(&mut store, id)?;
    if !incident.evidence_refs.iter().any(|e| e == evidence_id) {
        incident.evidence_refs.push(evidence_id.to_owned());
        incident.updated = now;
        save(state, &store)?;
        audit_log(state, "evidence_attached", id, evidence_id)?;
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct IncidentFilter {
    pub status: Option<Status>,
    pub min_severity: Option<Severity>,
    pub source: Option<Source>,
    pub from: Option<u64>,
    pub until: Option<u64>,
    pub query: Option<String>,
    /// Hide closed incidents unless a status was requested.
    pub open_only: bool,
}

/// Newest first, filtered, paginated. Returns the page and the total number of matches.
pub fn list<'a>(
    store: &'a IncidentStore,
    filter: &IncidentFilter,
    offset: usize,
    limit: usize,
) -> (Vec<&'a Incident>, usize) {
    let query = filter.query.as_ref().map(|q| q.to_lowercase());
    let matches: Vec<&Incident> = store
        .incidents
        .iter()
        .filter(|i| filter.status.is_none_or(|s| i.status == s))
        .filter(|i| !filter.open_only || filter.status.is_some() || !i.status.is_closed())
        .filter(|i| filter.min_severity.is_none_or(|s| i.severity >= s))
        .filter(|i| {
            filter
                .source
                .is_none_or(|s| i.timeline.iter().any(|e| e.source == s))
        })
        .filter(|i| {
            filter
                .from
                .is_none_or(|f| i.last_observed.is_some_and(|t| t >= f))
        })
        .filter(|i| {
            filter
                .until
                .is_none_or(|u| i.first_observed.is_some_and(|t| t <= u))
        })
        .filter(|i| {
            query.as_ref().is_none_or(|q| {
                i.summary.to_lowercase().contains(q)
                    || i.id.contains(q.as_str())
                    || i.category.contains(q.as_str())
            })
        })
        .collect();
    let total = matches.len();
    (
        matches
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 500))
            .collect(),
        total,
    )
}

#[derive(Clone, Debug, Default)]
pub struct TimelineFilter {
    pub from: Option<u64>,
    pub until: Option<u64>,
    pub source: Option<Source>,
    pub min_severity: Option<Severity>,
}

/// Chronological, filtered, paginated timeline of one incident.
pub fn timeline<'a>(
    incident: &'a Incident,
    filter: &TimelineFilter,
    offset: usize,
    limit: usize,
) -> (Vec<&'a TimelineEvent>, usize) {
    let matches: Vec<&TimelineEvent> = incident
        .timeline
        .iter()
        .filter(|e| filter.source.is_none_or(|s| e.source == s))
        .filter(|e| filter.min_severity.is_none_or(|s| e.severity >= s))
        .filter(|e| match e.ts {
            Some(t) => filter.from.is_none_or(|f| t >= f) && filter.until.is_none_or(|u| t <= u),
            None => filter.from.is_none() && filter.until.is_none(), // undated events only when not filtering by time
        })
        .collect();
    let total = matches.len();
    (
        matches
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 500))
            .collect(),
        total,
    )
}

pub fn parse_source(text: &str) -> Option<Source> {
    serde_json::from_value(Value::from(text)).ok()
}

pub fn parse_severity(text: &str) -> Option<Severity> {
    serde_json::from_value(Value::from(text)).ok()
}

pub fn confidence_label(c: Confidence) -> &'static str {
    match c {
        Confidence::Signal => "signal",
        Confidence::Circumstantial => "circumstantial",
        Confidence::Corroborated => "corroborated",
        Confidence::Confirmed => "confirmed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NOW: u64 = 1_800_000_000;
    fn state() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    fn av_line(q: &str, ts: u64) -> Value {
        json!({"category":"antivirus_signature","isolated":true,"quarantine_copy":q,"evidence":{"signature":"Eicar-Test-Signature","sha256":"a".repeat(64),"source_display":"/home/u/Downloads/eicar.txt","timestamp_epoch":ts,"original":{"device":1,"inode":2}}})
    }
    fn feed(dir: &Path, values: &[Value]) {
        for v in values {
            host::record(dir, "events.jsonl", v.clone()).unwrap();
        }
    }

    #[test]
    fn refresh_creates_incidents_idempotently_and_preserves_user_decisions() {
        let dir = state();
        feed(
            dir.path(),
            &[
                av_line("q-aaa", NOW - 100),
                json!({"category":"quarantine_restored","id":"q-aaa","timestamp_epoch":NOW - 50}),
                json!({"category":"quick_scan","timestamp_epoch":NOW - 10}),
            ],
        );
        let first = refresh(dir.path(), NOW).unwrap();
        assert_eq!((first.created, first.total, first.events_read), (1, 1, 3));
        let second = refresh(dir.path(), NOW + 5).unwrap();
        assert_eq!(
            (second.created, second.updated, second.total),
            (0, 0, 1),
            "a second refresh changes nothing"
        );
        let id = load(dir.path()).unwrap().incidents[0].id.clone();
        set_status(dir.path(), &id, Status::Investigating, None, NOW + 6).unwrap();
        add_note(dir.path(), &id, "checked the download source", NOW + 7).unwrap();
        feed(
            dir.path(),
            &[json!({"category":"quarantine_deleted","id":"q-aaa","timestamp_epoch":NOW - 5})],
        );
        let third = refresh(dir.path(), NOW + 8).unwrap();
        assert_eq!((third.created, third.updated), (0, 1));
        let incident = &load(dir.path()).unwrap().incidents[0];
        assert_eq!(
            (incident.status, incident.notes.len(), incident.events_total),
            (Status::Investigating, 1, 3)
        );
        let audit = host::history(dir.path(), AUDIT_FILE).unwrap().join("\n");
        assert!(audit.contains("incident_status_changed") && audit.contains("incident_note_added"));
    }

    #[test]
    fn resolved_incidents_reopen_on_new_related_events_but_false_positives_stay_closed() {
        let dir = state();
        feed(dir.path(), &[av_line("q-bbb", NOW - 100)]);
        refresh(dir.path(), NOW).unwrap();
        let id = load(dir.path()).unwrap().incidents[0].id.clone();
        set_status(
            dir.path(),
            &id,
            Status::Resolved,
            Some("benign test file"),
            NOW + 1,
        )
        .unwrap();
        assert_eq!(
            load(dir.path()).unwrap().incidents[0]
                .resolution
                .as_ref()
                .unwrap()
                .text,
            "benign test file"
        );
        feed(
            dir.path(),
            &[json!({"category":"quarantine_restored","id":"q-bbb","timestamp_epoch":NOW - 20})],
        );
        let report = refresh(dir.path(), NOW + 2).unwrap();
        assert_eq!(report.reopened, vec![id.clone()]);
        set_status(
            dir.path(),
            &id,
            Status::FalsePositive,
            Some("test"),
            NOW + 3,
        )
        .unwrap();
        feed(
            dir.path(),
            &[json!({"category":"quarantine_deleted","id":"q-bbb","timestamp_epoch":NOW - 10})],
        );
        refresh(dir.path(), NOW + 4).unwrap();
        assert_eq!(
            load(dir.path()).unwrap().incidents[0].status,
            Status::FalsePositive
        );
    }

    #[test]
    fn malformed_and_unsupported_records_are_counted_not_fatal() {
        let dir = state();
        let path = dir.path().join("events.jsonl");
        fs::write(
            &path,
            "not json\n{\"timestamp_epoch\":1}\n{\"category\":\"mystery\"}\n",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let report = refresh(dir.path(), NOW).unwrap();
        assert_eq!(
            (report.rejected, report.events_read, report.total),
            (2, 1, 0)
        );
    }

    #[test]
    fn state_files_are_private_atomic_and_unsafe_files_are_refused() {
        let dir = state();
        feed(dir.path(), &[av_line("q-ccc", NOW - 10)]);
        refresh(dir.path(), NOW).unwrap();
        let path = dir.path().join(INCIDENTS_FILE);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(
            !fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(".inv-")),
            "no temp files left behind"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(dir.path()).unwrap_err().to_string().contains("unsafe"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, dir.path().join("alias")).unwrap();
        assert!(load(dir.path()).is_err(), "hard-linked state is refused");
        fs::remove_file(dir.path().join("alias")).unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
        assert!(load(dir.path()).is_err(), "symlinked state is refused");
    }

    #[test]
    fn newer_schema_is_never_overwritten() {
        let dir = state();
        write_state(
            dir.path(),
            INCIDENTS_FILE,
            br#"{"schema_version":99,"incidents":[]}"#,
        )
        .unwrap();
        feed(dir.path(), &[av_line("q-ddd", NOW - 10)]);
        assert!(
            refresh(dir.path(), NOW)
                .unwrap_err()
                .to_string()
                .contains("newer")
        );
        assert!(
            fs::read_to_string(dir.path().join(INCIDENTS_FILE))
                .unwrap()
                .contains("99")
        );
    }

    #[test]
    fn notes_are_sanitised_bounded_and_validated() {
        let dir = state();
        feed(dir.path(), &[av_line("q-eee", NOW - 10)]);
        refresh(dir.path(), NOW).unwrap();
        let id = load(dir.path()).unwrap().incidents[0].id.clone();
        add_note(
            dir.path(),
            &id,
            &format!("x\u{1b}[31m{}", "y".repeat(5000)),
            NOW,
        )
        .unwrap();
        let note = &load(dir.path()).unwrap().incidents[0].notes[0].text;
        assert!(!note.contains('\u{1b}') && note.chars().count() <= MAX_NOTE_CHARS);
        assert!(add_note(dir.path(), &id, "  ", NOW).is_err());
        assert!(
            add_note(dir.path(), "inc-missing", "x", NOW)
                .unwrap_err()
                .to_string()
                .contains("no incident")
        );
        assert!(set_status(dir.path(), "inc-missing", Status::Resolved, None, NOW).is_err());
    }

    #[test]
    fn listing_filters_and_paginates_without_losing_totals() {
        let dir = state();
        for k in 0..5 {
            host::record(dir.path(), "events.jsonl", json!({"category":"antivirus_signature","isolated":true,"quarantine_copy":format!("q-f{k}"),"evidence":{"signature":"S","sha256":format!("{:064x}", k + 100),"source_display":format!("/e/{k}"),"timestamp_epoch":NOW - 1000 + k * 10,"original":{"device":8,"inode":k}}})).unwrap();
            host::record(dir.path(), "events.jsonl", json!({"category":"antivirus_signature","isolated":false,"evidence":{"signature":"S","sha256":format!("{k:064}"),"source_display":format!("/d/{k}"),"timestamp_epoch":NOW - 900 + k * 7,"original":{"device":9,"inode":k}}})).unwrap();
        }
        refresh(dir.path(), NOW).unwrap();
        let store = load(dir.path()).unwrap();
        let (page, total) = list(&store, &IncidentFilter::default(), 0, 4);
        assert_eq!((page.len(), total), (4, 10));
        let (rest, _) = list(&store, &IncidentFilter::default(), 8, 4);
        assert_eq!(rest.len(), 2);
        let (none, n) = list(
            &store,
            &IncidentFilter {
                query: Some("nomatch".into()),
                ..Default::default()
            },
            0,
            10,
        );
        assert!(none.is_empty() && n == 0);
        let (sev, _) = list(
            &store,
            &IncidentFilter {
                min_severity: Some(Severity::Critical),
                ..Default::default()
            },
            0,
            10,
        );
        assert!(sev.is_empty());
        let (t, tt) = timeline(
            &store.incidents[0],
            &TimelineFilter {
                from: Some(NOW + 1),
                ..Default::default()
            },
            0,
            10,
        );
        assert!(t.is_empty() && tt == 0);
    }

    #[test]
    fn audit_observations_repeat_into_a_single_configuration_incident() {
        let dir = state();
        for k in 0..3 {
            host::record(dir.path(), OBSERVATIONS_FILE, json!({"category":"audit_observation","id":"ld_library_path","risk":"high","timestamp_epoch":NOW - 300 + k * 100})).unwrap();
        }
        let report = refresh(dir.path(), NOW).unwrap();
        assert_eq!(report.total, 1);
        let incident = &load(dir.path()).unwrap().incidents[0];
        assert_eq!(incident.category, "configuration_risk");
        assert_eq!(incident.severity, Severity::High);
    }

    fn bare(id: usize, status: Status) -> Incident {
        Incident {
            id: format!("inc-{id:08x}"),
            created: NOW,
            updated: NOW,
            first_observed: Some(NOW - id as u64),
            last_observed: Some(NOW - id as u64),
            category: "other".into(),
            severity: Severity::Low,
            confidence: Confidence::Signal,
            status,
            summary: "s".into(),
            event_ids: vec![format!("ev-{id}")],
            events_total: 1,
            timeline: vec![],
            evidence_refs: vec![],
            explanations: vec![],
            limitations: vec![],
            recommended: vec![],
            notes: vec![],
            resolution: None,
        }
    }

    #[test]
    fn the_store_is_bounded_by_dropping_only_closed_incidents_and_never_open_ones() {
        let dir = state();
        let closed = IncidentStore {
            schema_version: model::SCHEMA_VERSION,
            incidents: (0..MAX_INCIDENTS + 5)
                .map(|i| bare(i, Status::Resolved))
                .collect(),
        };
        save(dir.path(), &closed).unwrap();
        let report = refresh(dir.path(), NOW).unwrap();
        assert_eq!(report.total, MAX_INCIDENTS);
        let audit = host::history(dir.path(), AUDIT_FILE).unwrap().join("\n");
        assert_eq!(
            audit.matches("incident_dropped").count(),
            5,
            "every removal is audited"
        );
        let open = IncidentStore {
            schema_version: model::SCHEMA_VERSION,
            incidents: (0..MAX_INCIDENTS + 1)
                .map(|i| bare(i, Status::New))
                .collect(),
        };
        save(dir.path(), &open).unwrap();
        let error = refresh(dir.path(), NOW).unwrap_err().to_string();
        assert!(error.contains("resolve or archive"), "{error}");
        assert_eq!(
            load(dir.path()).unwrap().incidents.len(),
            MAX_INCIDENTS + 1,
            "open incidents are never discarded"
        );
    }
}
