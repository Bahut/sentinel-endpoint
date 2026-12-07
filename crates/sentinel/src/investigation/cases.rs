//! Local investigation cases. Archiving or resolving a case never deletes incidents or evidence.
use super::{
    evidence,
    model::{self, Case, CaseStore, Note, Resolution, Status},
    store,
};
use crate::host;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::path::Path;

const CASES_FILE: &str = "investigation-cases.json";
pub const MAX_CASES: usize = 200;
const MAX_INCIDENTS_PER_CASE: usize = 100;
const MAX_NOTES: usize = 200;
const MAX_TITLE: usize = 120;

pub fn load(state: &Path) -> Result<CaseStore> {
    match store::read_state(state, CASES_FILE, 8 * 1024 * 1024)? {
        None => Ok(CaseStore {
            schema_version: model::SCHEMA_VERSION,
            cases: Vec::new(),
        }),
        Some(bytes) => model::migrate_cases(
            serde_json::from_slice(&bytes).context("case store is not valid JSON")?,
        ),
    }
}

fn save(state: &Path, cases: &CaseStore) -> Result<()> {
    store::write_state(state, CASES_FILE, &serde_json::to_vec(cases)?)
}

fn find<'a>(cases: &'a mut CaseStore, id: &str) -> Result<&'a mut Case> {
    cases
        .cases
        .iter_mut()
        .find(|c| c.id == id)
        .with_context(|| format!("no case {id}; run `sentinel cases list`"))
}

pub fn create(state: &Path, title: &str, now: u64) -> Result<String> {
    let title: String = host::safe(title.trim()).chars().take(MAX_TITLE).collect();
    if title.is_empty() {
        bail!("a case needs a title");
    }
    let _gate = store::lock(state)?;
    let mut cases = load(state)?;
    if cases.cases.len() >= MAX_CASES {
        bail!(
            "case limit reached ({MAX_CASES}); archive nothing is deleted, but new cases need the limit raised in a future version"
        );
    }
    let id = (0u32..)
        .map(|n| {
            format!(
                "case-{}",
                Sha256::digest(format!("{title}|{now}|{n}").as_bytes())
                    .iter()
                    .take(3)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        })
        .find(|id| !cases.cases.iter().any(|c| &c.id == id))
        .expect("unbounded search");
    cases.cases.push(Case {
        id: id.clone(),
        created: now,
        updated: now,
        title,
        status: Status::New,
        incident_ids: Vec::new(),
        evidence_refs: Vec::new(),
        notes: Vec::new(),
        resolution: None,
    });
    save(state, &cases)?;
    store::audit_log(state, "case_created", &id, "case created")?;
    Ok(id)
}

pub fn add_incident(state: &Path, case_id: &str, incident_id: &str, now: u64) -> Result<()> {
    let _gate = store::lock(state)?;
    if !store::load(state)?
        .incidents
        .iter()
        .any(|i| i.id == incident_id)
    {
        bail!("no incident {incident_id}; run `sentinel incidents list`");
    }
    let mut cases = load(state)?;
    let case = find(&mut cases, case_id)?;
    if case.incident_ids.iter().any(|i| i == incident_id) {
        return Ok(());
    }
    if case.incident_ids.len() >= MAX_INCIDENTS_PER_CASE {
        bail!("case {case_id} already has {MAX_INCIDENTS_PER_CASE} incidents");
    }
    case.incident_ids.push(incident_id.to_owned());
    case.updated = now;
    save(state, &cases)?;
    store::audit_log(state, "case_incident_added", case_id, incident_id)
}

pub fn add_evidence(state: &Path, case_id: &str, evidence_id: &str, now: u64) -> Result<()> {
    let _gate = store::lock(state)?;
    if !evidence::list(state)?.iter().any(|e| e.id == evidence_id) {
        bail!("no evidence record {evidence_id}; run `sentinel evidence list`");
    }
    let mut cases = load(state)?;
    let case = find(&mut cases, case_id)?;
    if !case.evidence_refs.iter().any(|e| e == evidence_id) {
        case.evidence_refs.push(evidence_id.to_owned());
        case.updated = now;
        save(state, &cases)?;
        store::audit_log(state, "case_evidence_added", case_id, evidence_id)?;
    }
    Ok(())
}

pub fn add_note(state: &Path, case_id: &str, text: &str, now: u64) -> Result<()> {
    if text.trim().is_empty() {
        bail!("a note cannot be empty");
    }
    let _gate = store::lock(state)?;
    let mut cases = load(state)?;
    let case = find(&mut cases, case_id)?;
    if case.notes.len() >= MAX_NOTES {
        bail!("case {case_id} already has {MAX_NOTES} notes");
    }
    case.notes.push(Note {
        at: now,
        text: host::safe(text)
            .chars()
            .take(store::MAX_NOTE_CHARS)
            .collect(),
    });
    case.updated = now;
    save(state, &cases)?;
    store::audit_log(state, "case_note_added", case_id, "note added")
}

pub fn set_status(
    state: &Path,
    case_id: &str,
    status: Status,
    note: Option<&str>,
    now: u64,
) -> Result<()> {
    let _gate = store::lock(state)?;
    let mut cases = load(state)?;
    let case = find(&mut cases, case_id)?;
    let before = case.status;
    case.status = status;
    case.updated = now;
    case.resolution = (status.is_closed() && status != Status::Archived).then(|| Resolution {
        at: now,
        status,
        text: note
            .map(|n| host::safe(n).chars().take(store::MAX_NOTE_CHARS).collect())
            .unwrap_or_default(),
    });
    save(state, &cases)?;
    store::audit_log(
        state,
        "case_status_changed",
        case_id,
        &format!("{} -> {}", before.as_str(), status.as_str()),
    )
}

/// IDs of evidence referenced by an open case or incident (protected from pruning).
pub fn referenced_evidence(state: &Path) -> Result<std::collections::HashSet<String>> {
    let mut out = std::collections::HashSet::new();
    for case in load(state)?.cases.iter().filter(|c| !c.status.is_closed()) {
        out.extend(case.evidence_refs.iter().cloned());
    }
    for incident in store::load(state)?
        .incidents
        .iter()
        .filter(|i| !i.status.is_closed())
    {
        out.extend(incident.evidence_refs.iter().cloned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{fs, os::unix::fs::PermissionsExt};

    const NOW: u64 = 1_800_000_000;
    fn state_with_incident() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        host::record(dir.path(), "events.jsonl", json!({"category":"antivirus_signature","isolated":true,"quarantine_copy":"q-zzz","evidence":{"signature":"S","sha256":"b".repeat(64),"source_display":"/d/x","timestamp_epoch":NOW - 10,"original":{"device":1,"inode":1}}})).unwrap();
        store::refresh(dir.path(), NOW).unwrap();
        let id = store::load(dir.path()).unwrap().incidents[0].id.clone();
        (dir, id)
    }

    #[test]
    fn case_lifecycle_records_every_change_and_never_deletes_incidents() {
        let (dir, inc) = state_with_incident();
        let case = create(dir.path(), "  Suspicious download  ", NOW).unwrap();
        add_incident(dir.path(), &case, &inc, NOW + 1).unwrap();
        add_incident(dir.path(), &case, &inc, NOW + 2).unwrap(); // idempotent
        add_note(dir.path(), &case, "looked at the download source", NOW + 3).unwrap();
        set_status(dir.path(), &case, Status::Investigating, None, NOW + 4).unwrap();
        set_status(
            dir.path(),
            &case,
            Status::Resolved,
            Some("benign test file"),
            NOW + 5,
        )
        .unwrap();
        set_status(dir.path(), &case, Status::Archived, None, NOW + 6).unwrap();
        let loaded = load(dir.path()).unwrap();
        let c = &loaded.cases[0];
        assert_eq!(
            (
                c.title.as_str(),
                c.incident_ids.len(),
                c.notes.len(),
                c.status
            ),
            ("Suspicious download", 1, 1, Status::Archived)
        );
        assert_eq!(
            store::load(dir.path()).unwrap().incidents.len(),
            1,
            "archiving a case keeps the incident"
        );
        let audit = host::history(dir.path(), store::AUDIT_FILE)
            .unwrap()
            .join("\n");
        for action in [
            "case_created",
            "case_incident_added",
            "case_note_added",
            "case_status_changed",
        ] {
            assert!(
                audit.contains(action),
                "{action} missing from the audit history"
            );
        }
    }

    #[test]
    fn invalid_references_and_input_are_rejected_without_changes() {
        let (dir, inc) = state_with_incident();
        assert!(create(dir.path(), "   ", NOW).is_err());
        let case = create(dir.path(), "t", NOW).unwrap();
        assert!(
            add_incident(dir.path(), &case, "inc-nope", NOW)
                .unwrap_err()
                .to_string()
                .contains("no incident")
        );
        assert!(
            add_incident(dir.path(), "case-nope", &inc, NOW)
                .unwrap_err()
                .to_string()
                .contains("no case")
        );
        assert!(add_evidence(dir.path(), &case, "evd-nope", NOW).is_err());
        assert!(add_note(dir.path(), &case, "", NOW).is_err());
        assert!(load(dir.path()).unwrap().cases[0].incident_ids.is_empty());
    }

    #[test]
    fn open_cases_protect_their_evidence_from_pruning_but_archived_ones_do_not() {
        let (dir, _) = state_with_incident();
        let work = tempfile::tempdir().unwrap();
        let f = work.path().join("f");
        fs::write(&f, "x").unwrap();
        let ev = evidence::collect_file(dir.path(), &f, None, NOW).unwrap();
        let case = create(dir.path(), "c", NOW).unwrap();
        add_evidence(dir.path(), &case, &ev.id, NOW).unwrap();
        assert!(referenced_evidence(dir.path()).unwrap().contains(&ev.id));
        set_status(dir.path(), &case, Status::Archived, None, NOW).unwrap();
        assert!(!referenced_evidence(dir.path()).unwrap().contains(&ev.id));
    }
}
