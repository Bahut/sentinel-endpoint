//! Local evidence manager: metadata records with a SHA-256 manifest.
//!
//! Evidence is *metadata about* files, processes and observations, never their contents. Hashes
//! detect later modification of the record; they do not prove authenticity or legal admissibility.
use super::{model::TimelineEvent, normalize, process, store};
use crate::{host, integrity, scan};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub const SCHEMA: u32 = 1;
pub const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;
const MANIFEST: &str = "manifest.json";
const CONFIG: &str = "investigation.conf";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub max_records: usize,
    pub retention_days: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_records: 500,
            retention_days: 90,
        }
    }
}

/// `investigation.conf` (mode 0600): `evidence-max N` and `evidence-retention-days N`. Invalid or
/// out-of-range values fall back to safe defaults. Retention is only applied by `evidence prune`.
pub fn parse_config(text: &str) -> Config {
    let mut config = Config::default();
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let mut parts = line.split_whitespace();
        match (
            parts.next(),
            parts.next().and_then(|v| v.parse::<u32>().ok()),
        ) {
            (Some("evidence-max"), Some(n)) if (10..=5000).contains(&n) => {
                config.max_records = n as usize
            }
            (Some("evidence-retention-days"), Some(n)) if (1..=3650).contains(&n) => {
                config.retention_days = n
            }
            _ => (),
        }
    }
    config
}

pub fn config(state: &Path) -> Config {
    store::read_state(state, CONFIG, 8192)
        .ok()
        .flatten()
        .map(|b| parse_config(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub file: String,
    pub sha256: String,
    pub bytes: u64,
    pub created: u64,
    pub source: String,
    pub subject: String,
    pub incident: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

fn dir(state: &Path) -> Result<PathBuf> {
    let path = state.join("evidence");
    host::private_dir(&path)?;
    Ok(path)
}

fn load_manifest(dir: &Path) -> Result<Manifest> {
    match store::read_state(dir, MANIFEST, 4 * 1024 * 1024)? {
        None => Ok(Manifest {
            schema_version: SCHEMA,
            entries: Vec::new(),
        }),
        Some(bytes) => {
            let manifest: Manifest =
                serde_json::from_slice(&bytes).context("evidence manifest is not valid JSON")?;
            if manifest.schema_version > SCHEMA {
                bail!("evidence manifest was written by a newer SENTINEL; refusing to modify it");
            }
            Ok(manifest)
        }
    }
}

pub fn list(state: &Path) -> Result<Vec<Entry>> {
    let mut entries = load_manifest(&dir(state)?)?.entries;
    entries.sort_by(|a, b| b.created.cmp(&a.created).then(a.id.cmp(&b.id)));
    Ok(entries)
}

/// Path components and names that commonly hold credentials. Metadata is collected for them but
/// their content is never hashed.
pub fn is_sensitive(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let in_secret_dir = path.components().any(|c| {
        matches!(
            c.as_os_str().to_string_lossy().as_ref(),
            ".ssh" | ".gnupg" | ".aws" | ".kube" | ".docker" | ".password-store"
        )
    });
    in_secret_dir
        || name.starts_with(".env")
        || matches!(
            name.as_str(),
            "shadow"
                | "gshadow"
                | "sudoers"
                | "auth.json"
                | "credentials"
                | ".netrc"
                | ".pgpass"
                | "id_rsa"
                | "id_ed25519"
        )
        || [".pem", ".key", ".p12", ".pfx", ".kdbx"]
            .iter()
            .any(|ext| name.ends_with(ext))
}

fn owner_name(uid: u32) -> Option<String> {
    fs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.get(2)? == &uid.to_string()).then(|| f[0].to_owned())
        })
}

fn new_id(subject: &str, now: u64, taken: &HashSet<String>) -> String {
    for n in 0u32.. {
        let digest = Sha256::digest(format!("{subject}|{now}|{n}").as_bytes());
        let id = format!(
            "evd-{}",
            digest
                .iter()
                .take(4)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        if !taken.contains(&id) {
            return id;
        }
    }
    unreachable!()
}

/// Write one record and register it. `data` must already be free of secrets.
fn commit(
    state: &Path,
    source: &str,
    subject: &str,
    data: Value,
    limitations: Vec<String>,
    incident: Option<&str>,
    now: u64,
) -> Result<Entry> {
    let _gate = store::lock(state)?;
    let dir = dir(state)?;
    let mut manifest = load_manifest(&dir)?;
    let cap = config(state);
    if manifest.entries.len() >= cap.max_records {
        bail!(
            "evidence limit reached ({} records); run `sentinel evidence prune --older-than-days N --confirm` or raise evidence-max in {CONFIG}",
            cap.max_records
        );
    }
    let taken: HashSet<String> = manifest.entries.iter().map(|e| e.id.clone()).collect();
    let id = new_id(subject, now, &taken);
    let record = json!({"schema_version": SCHEMA, "id": id, "created": now, "source": source, "subject": subject, "collector": format!("sentinel {}", env!("CARGO_PKG_VERSION")), "data": data, "limitations": limitations});
    let bytes = serde_json::to_vec_pretty(&record)?;
    if bytes.len() > MAX_RECORD_BYTES {
        bail!(
            "evidence record would be {} bytes (limit {MAX_RECORD_BYTES}); nothing was stored",
            bytes.len()
        );
    }
    let file = format!("{id}.json");
    store::write_state(&dir, &file, &bytes)?;
    let entry = Entry {
        id,
        file,
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
        created: now,
        source: source.to_owned(),
        subject: host::safe(subject),
        incident: incident.map(str::to_owned),
    };
    manifest.schema_version = SCHEMA;
    manifest.entries.push(entry.clone());
    store::write_state(&dir, MANIFEST, &serde_json::to_vec_pretty(&manifest)?)?;
    store::audit_log(
        state,
        "evidence_collected",
        &entry.id,
        &format!("{source}: {}", entry.subject),
    )?;
    Ok(entry)
}

/// Metadata about a file. The file is never copied; its content is only hashed when that is safe.
pub fn collect_file(state: &Path, path: &Path, incident: Option<&str>, now: u64) -> Result<Entry> {
    if !path.is_absolute() {
        bail!("evidence paths must be absolute (got {})", path.display());
    }
    let parent = fs::canonicalize(path.parent().context("path has no parent")?)
        .with_context(|| format!("cannot resolve the directory of {}", path.display()))?;
    let target = parent.join(path.file_name().context("path has no file name")?);
    let meta = fs::symlink_metadata(&target)
        .with_context(|| format!("{} does not exist or is not accessible", target.display()))?;
    let kind = if meta.is_symlink() {
        "symlink"
    } else if meta.is_file() {
        "file"
    } else if meta.is_dir() {
        "directory"
    } else {
        "other"
    };
    let mut limitations =
        vec!["Only metadata is recorded; file contents are never copied into evidence.".to_owned()];
    let mut data = json!({
        "path": host::safe(&target.to_string_lossy()), "type": kind, "size": meta.len(),
        "uid": meta.uid(), "gid": meta.gid(), "owner": owner_name(meta.uid()), "mode": format!("{:o}", meta.mode() & 0o7777),
        "links": meta.nlink(), "inode": meta.ino(), "device": meta.dev(), "mtime": meta.mtime(), "ctime": meta.ctime(),
    });
    if kind == "file" && meta.nlink() > 1 {
        limitations.push(format!(
            "The file has {} hard links; another path names the same data.",
            meta.nlink()
        ));
    }
    if kind == "symlink" {
        data["link_target"] = json!(host::safe(
            &fs::read_link(&target)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        limitations.push("The symlink was not followed.".to_owned());
    }
    let mut sha = None;
    if kind == "file" {
        if is_sensitive(&target) {
            limitations.push("Hash skipped: the path looks like it holds credentials.".to_owned());
        } else if meta.len() > MAX_HASH_BYTES {
            limitations.push("Hash skipped: file exceeds the size limit.".to_owned());
        } else {
            match scan::open_regular(&target, MAX_HASH_BYTES) {
                Ok(file) => {
                    let before = file.metadata()?;
                    let digest = scan::hash(&mut std::io::Read::take(&file, MAX_HASH_BYTES + 1))?;
                    let after = file.metadata()?;
                    if (before.ino(), before.ctime(), before.ctime_nsec())
                        == (after.ino(), after.ctime(), after.ctime_nsec())
                        && before.ino() == meta.ino()
                    {
                        sha = Some(digest);
                    } else {
                        limitations.push(
                            "The file changed while it was being hashed; no hash recorded."
                                .to_owned(),
                        );
                    }
                }
                Err(error) => limitations.push(format!("Hash unavailable: {error}")),
            }
        }
    }
    data["sha256"] = json!(sha);
    if let Ok(text) = host::text(
        "/usr/bin/rpm",
        &[
            "-qf",
            "--queryformat",
            "%{NAME}-%{VERSION}-%{RELEASE}\n",
            "--",
            &target.to_string_lossy(),
        ],
        2,
    ) {
        data["package"] = json!(text.lines().next().map(host::safe));
    }
    match integrity::compare_path(state, &target) {
        Ok(Some((before, after, changes))) => {
            data["integrity"] =
                json!({"in_baseline": true, "before": before, "after": after, "changes": changes})
        }
        Ok(None) => data["integrity"] = json!({"in_baseline": false}),
        Err(error) => limitations.push(format!("Baseline comparison unavailable: {error}")),
    }
    let shown = host::safe(&target.to_string_lossy());
    let detections: Vec<String> = host::history_tail(state, "events.jsonl", 2048)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok().map(|v| (l, v)))
        .filter(|(_, v)| {
            v["category"] == "antivirus_signature"
                && (v["evidence"]["source_display"].as_str() == Some(shown.as_str())
                    || (sha.is_some() && v["evidence"]["sha256"].as_str() == sha.as_deref()))
        })
        .map(|(l, _)| normalize::event_id(l))
        .take(20)
        .collect();
    data["existing_detections"] = json!(detections);
    commit(state, "file", &shown, data, limitations, incident, now)
}

pub fn collect_process(
    state: &Path,
    pid: u32,
    incident: Option<&str>,
    observed_at: Option<u64>,
    now: u64,
) -> Result<Entry> {
    let events: Vec<normalize::NormEvent> = host::history_tail(state, "events.jsonl", 2048)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| normalize::normalize(l, now).ok())
        .collect();
    let info = process::investigate(pid, observed_at, &events);
    let limitations = info.limitations.clone();
    let subject = format!("pid {pid} {}", info.exe.clone().unwrap_or_default());
    commit(
        state,
        "process",
        &subject,
        serde_json::to_value(&info)?,
        limitations,
        incident,
        now,
    )
}

pub fn collect_timeline(state: &Path, incident_id: &str, now: u64) -> Result<Entry> {
    let incidents = store::load(state)?;
    let incident = incidents
        .incidents
        .iter()
        .find(|i| i.id == incident_id)
        .with_context(|| format!("no incident {incident_id}"))?;
    let events: &Vec<TimelineEvent> = &incident.timeline;
    commit(
        state,
        "incident",
        incident_id,
        json!({"summary": incident.summary, "severity": incident.severity, "confidence": incident.confidence, "events": events, "explanations": incident.explanations}),
        incident.limitations.clone(),
        Some(incident_id),
        now,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Verification {
    pub id: String,
    /// `ok`, `modified`, `missing`, or `unlisted` (a record file the manifest does not know).
    pub status: &'static str,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

pub fn verify(state: &Path, id: Option<&str>) -> Result<Vec<Verification>> {
    let dir = dir(state)?;
    let manifest = load_manifest(&dir)?;
    let mut out = Vec::new();
    for entry in manifest
        .entries
        .iter()
        .filter(|e| id.is_none_or(|i| e.id == i))
    {
        let actual = store::read_state(&dir, &entry.file, MAX_RECORD_BYTES as u64 * 2)
            .ok()
            .flatten()
            .map(|b| format!("{:x}", Sha256::digest(&b)));
        let status = match &actual {
            None => "missing",
            Some(a) if *a == entry.sha256 => "ok",
            Some(_) => "modified",
        };
        out.push(Verification {
            id: entry.id.clone(),
            status,
            expected: Some(entry.sha256.clone()),
            actual,
        });
    }
    if let Some(wanted) = id {
        if out.is_empty() {
            bail!("no evidence record {wanted}; run `sentinel evidence list`");
        }
    } else {
        let known: HashSet<&str> = manifest.entries.iter().map(|e| e.file.as_str()).collect();
        for item in fs::read_dir(&dir)?.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if name.starts_with("evd-") && name.ends_with(".json") && !known.contains(name.as_str())
            {
                out.push(Verification {
                    id: name.trim_end_matches(".json").to_owned(),
                    status: "unlisted",
                    expected: None,
                    actual: None,
                });
            }
        }
    }
    Ok(out)
}

pub fn read_record(state: &Path, id: &str) -> Result<Value> {
    let dir = dir(state)?;
    let entry = load_manifest(&dir)?
        .entries
        .into_iter()
        .find(|e| e.id == id)
        .with_context(|| format!("no evidence record {id}"))?;
    let bytes = store::read_state(&dir, &entry.file, MAX_RECORD_BYTES as u64 * 2)?
        .with_context(|| format!("record file for {id} is missing"))?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Remove records older than `days` that no open incident or case references. Explicit only.
pub fn prune(
    state: &Path,
    days: u32,
    referenced: &HashSet<String>,
    now: u64,
) -> Result<Vec<String>> {
    let _gate = store::lock(state)?;
    let dir = dir(state)?;
    let mut manifest = load_manifest(&dir)?;
    let cutoff = now.saturating_sub(u64::from(days) * 86_400);
    let (drop, keep): (Vec<Entry>, Vec<Entry>) = manifest
        .entries
        .into_iter()
        .partition(|e| e.created < cutoff && !referenced.contains(&e.id));
    manifest.entries = keep;
    store::write_state(&dir, MANIFEST, &serde_json::to_vec_pretty(&manifest)?)?;
    for entry in &drop {
        let _ = fs::remove_file(dir.join(&entry.file));
        store::audit_log(
            state,
            "evidence_pruned",
            &entry.id,
            &format!("older than {days} days"),
        )?;
    }
    Ok(drop.into_iter().map(|e| e.id).collect())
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

    #[test]
    fn file_evidence_records_metadata_and_hash_but_never_content() {
        let (s, work) = (state(), tempfile::tempdir().unwrap());
        let file = work.path().join("sample.bin");
        fs::write(&file, "TOP-SECRET-CONTENT").unwrap();
        let entry = collect_file(s.path(), &file, Some("inc-1"), NOW).unwrap();
        let record = fs::read_to_string(s.path().join("evidence").join(&entry.file)).unwrap();
        assert!(
            !record.contains("TOP-SECRET"),
            "content must never be stored"
        );
        let value: Value = serde_json::from_str(&record).unwrap();
        assert_eq!(
            value["data"]["sha256"],
            format!("{:x}", Sha256::digest(b"TOP-SECRET-CONTENT"))
        );
        assert_eq!(value["data"]["type"], "file");
        assert_eq!(
            fs::metadata(s.path().join("evidence").join(&entry.file))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(list(s.path()).unwrap().len(), 1);
    }

    #[test]
    fn verification_detects_modification_deletion_and_unlisted_records() {
        let (s, work) = (state(), tempfile::tempdir().unwrap());
        let file = work.path().join("a");
        fs::write(&file, "x").unwrap();
        let a = collect_file(s.path(), &file, None, NOW).unwrap();
        let b = collect_file(s.path(), &file, None, NOW + 1).unwrap();
        assert!(
            verify(s.path(), None)
                .unwrap()
                .iter()
                .all(|v| v.status == "ok")
        );
        let dir = s.path().join("evidence");
        let mut text = fs::read_to_string(dir.join(&a.file)).unwrap();
        text = text.replace("\"file\"", "\"fiLe\"");
        fs::write(dir.join(&a.file), text).unwrap();
        fs::remove_file(dir.join(&b.file)).unwrap();
        fs::write(dir.join("evd-feedbeef.json"), "{}").unwrap();
        fs::set_permissions(
            dir.join("evd-feedbeef.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let status: std::collections::BTreeMap<String, &str> = verify(s.path(), None)
            .unwrap()
            .into_iter()
            .map(|v| (v.id, v.status))
            .collect();
        assert_eq!(
            (status[&a.id], status[&b.id], status["evd-feedbeef"]),
            ("modified", "missing", "unlisted")
        );
        assert!(verify(s.path(), Some("evd-nope")).is_err());
    }

    #[test]
    fn credential_looking_files_get_metadata_but_no_hash() {
        let (s, work) = (state(), tempfile::tempdir().unwrap());
        fs::create_dir(work.path().join(".ssh")).unwrap();
        let key = work.path().join(".ssh/id_ed25519");
        fs::write(&key, "PRIVATE").unwrap();
        let entry = collect_file(s.path(), &key, None, NOW).unwrap();
        let record = read_record(s.path(), &entry.id).unwrap();
        assert!(record["data"]["sha256"].is_null());
        assert!(record["limitations"].to_string().contains("credentials"));
        assert!(
            is_sensitive(Path::new("/home/u/.env.local"))
                && is_sensitive(Path::new("/x/server.pem"))
                && !is_sensitive(Path::new("/usr/bin/ls"))
        );
    }

    #[test]
    fn symlinks_are_described_not_followed_and_hardlinks_are_flagged() {
        let (s, work) = (state(), tempfile::tempdir().unwrap());
        let target = work.path().join("real");
        fs::write(&target, "data").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", work.path().join("link")).unwrap();
        fs::hard_link(&target, work.path().join("alias")).unwrap();
        let link = read_record(
            s.path(),
            &collect_file(s.path(), &work.path().join("link"), None, NOW)
                .unwrap()
                .id,
        )
        .unwrap();
        assert_eq!(
            (
                link["data"]["type"].as_str(),
                link["data"]["link_target"].as_str()
            ),
            (Some("symlink"), Some("/etc/passwd"))
        );
        assert!(link["data"]["sha256"].is_null());
        let hard = read_record(
            s.path(),
            &collect_file(s.path(), &target, None, NOW + 1).unwrap().id,
        )
        .unwrap();
        assert!(hard["limitations"].to_string().contains("hard links"));
    }

    #[test]
    fn invalid_inputs_fail_with_clear_errors_and_store_nothing() {
        let s = state();
        assert!(
            collect_file(s.path(), Path::new("relative/path"), None, NOW)
                .unwrap_err()
                .to_string()
                .contains("absolute")
        );
        assert!(collect_file(s.path(), Path::new("/nonexistent-dir/x"), None, NOW).is_err());
        assert!(list(s.path()).unwrap().is_empty());
    }

    #[test]
    fn storage_is_bounded_and_prune_spares_referenced_records() {
        let (s, work) = (state(), tempfile::tempdir().unwrap());
        store::write_state(
            s.path(),
            CONFIG,
            b"evidence-max 10\nevidence-retention-days 30\n",
        )
        .unwrap();
        assert_eq!(
            config(s.path()),
            Config {
                max_records: 10,
                retention_days: 30
            }
        );
        let file = work.path().join("f");
        fs::write(&file, "x").unwrap();
        let mut ids = Vec::new();
        for n in 0..10 {
            ids.push(
                collect_file(s.path(), &file, None, NOW - 100 * 86_400 + n)
                    .unwrap()
                    .id,
            );
        }
        assert!(
            collect_file(s.path(), &file, None, NOW)
                .unwrap_err()
                .to_string()
                .contains("limit reached")
        );
        let keep: HashSet<String> = [ids[0].clone()].into_iter().collect();
        let removed = prune(s.path(), 30, &keep, NOW).unwrap();
        assert_eq!(removed.len(), 9);
        assert_eq!(list(s.path()).unwrap().len(), 1);
        assert!(
            s.path()
                .join("evidence")
                .join(format!("{}.json", ids[0]))
                .exists()
        );
    }

    #[test]
    fn config_rejects_out_of_range_values() {
        assert_eq!(
            parse_config(
                "evidence-max 1\nevidence-retention-days 99999\nbogus 5\n# evidence-max 20"
            ),
            Config::default()
        );
    }

    #[test]
    fn symlinked_or_loose_evidence_directories_are_refused() {
        let s = state();
        std::os::unix::fs::symlink("/tmp", s.path().join("evidence")).unwrap();
        assert!(list(s.path()).is_err());
    }

    #[test]
    fn current_process_evidence_contains_no_command_line() {
        let s = state();
        let entry = collect_process(s.path(), std::process::id(), None, None, NOW).unwrap();
        let text = fs::read_to_string(s.path().join("evidence").join(entry.file)).unwrap();
        assert!(text.contains("\"found\": true") && !text.contains("cmdline"));
    }
}
