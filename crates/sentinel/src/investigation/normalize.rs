//! Normalization of existing SENTINEL event records into one shared representation.
//!
//! The original meaning of every record is preserved: normalization only adds a stable ID, a
//! source, severity/confidence, and the identifiers needed for correlation. Records that cannot be
//! understood are rejected with a reason or kept as `Source::Unsupported`; they never panic.
use super::model::{Confidence, Severity, Source};
use crate::host;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Longest accepted record. Anything bigger is treated as untrusted and rejected.
pub const MAX_LINE: usize = 64 * 1024;
const MIN_EPOCH: u64 = 1_000_000_000; // 2001-09-09
const FUTURE_SLACK: u64 = 86_400;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entities {
    pub paths: Vec<String>,
    pub sha256: Option<String>,
    /// `(device, inode)` of the file at detection time.
    pub file_identity: Option<(u64, u64)>,
    pub exe: Option<String>,
    pub pid: Option<u32>,
    pub qid: Option<String>,
    pub peer: Option<String>,
    pub config_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormEvent {
    pub id: String,
    /// `None` when the record had no usable timestamp (see `flags`).
    pub ts: Option<u64>,
    pub source: Source,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub summary: String,
    pub entities: Entities,
    pub flags: Vec<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    MissingCategory,
    TooLarge,
}

impl Reject {
    pub fn describe(&self) -> &'static str {
        match self {
            Self::Malformed => "not valid JSON",
            Self::MissingCategory => "no category field",
            Self::TooLarge => "record exceeds the size limit",
        }
    }
}

fn clip(text: &str, limit: usize) -> String {
    let safe = host::safe(text);
    if safe.chars().count() <= limit {
        safe
    } else {
        format!("{}…", safe.chars().take(limit).collect::<String>())
    }
}

pub fn event_id(line: &str) -> String {
    let digest = Sha256::digest(line.trim().as_bytes());
    let hex = digest
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("ev-{hex}")
}

fn valid_time(value: Option<u64>, now: u64, flags: &mut Vec<&'static str>) -> Option<u64> {
    match value {
        None => {
            flags.push("timestamp_missing");
            None
        }
        Some(t) if t < MIN_EPOCH || t > now.saturating_add(FUTURE_SLACK) => {
            flags.push("timestamp_untrusted");
            None
        }
        Some(t) => Some(t),
    }
}

fn qid_of(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    let token = text.rsplit('/').next()?;
    (token.starts_with("q-")
        && token.len() <= 24
        && token[2..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then(|| token.to_owned())
}

fn strip_deleted(path: &str) -> String {
    path.strip_suffix(" (deleted)").unwrap_or(path).to_owned()
}

/// Normalize one JSONL record. `now` is injected so tests are deterministic.
pub fn normalize(line: &str, now: u64) -> Result<NormEvent, Reject> {
    if line.len() > MAX_LINE {
        return Err(Reject::TooLarge);
    }
    let raw: Value = serde_json::from_str(line).map_err(|_| Reject::Malformed)?;
    let category = raw["category"]
        .as_str()
        .filter(|c| !c.is_empty())
        .ok_or(Reject::MissingCategory)?;
    let category = clip(category, 64);
    let mut flags = Vec::new();
    let mut entities = Entities::default();
    let evidence = &raw["evidence"];
    let stamp = raw["timestamp_epoch"]
        .as_u64()
        .or_else(|| evidence["timestamp_epoch"].as_u64());
    let ts = valid_time(stamp, now, &mut flags);

    let (source, severity, confidence, summary) = match category.as_str() {
        "antivirus_signature" => {
            let signature = evidence["signature"]
                .as_str()
                .unwrap_or("unknown signature");
            let path = evidence["source_display"].as_str().unwrap_or("");
            entities.sha256 = evidence["sha256"]
                .as_str()
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_owned);
            if let (Some(d), Some(i)) = (
                evidence["original"]["device"].as_u64(),
                evidence["original"]["inode"].as_u64(),
            ) {
                entities.file_identity = Some((d, i));
            }
            if !path.is_empty() {
                entities.paths.push(clip(path, 300));
            }
            entities.qid = qid_of(&raw["quarantine_copy"]);
            let state = if raw["isolated"].as_bool() == Some(true) {
                "isolated"
            } else if raw["allowlisted"].as_bool() == Some(true) {
                "allowlisted"
            } else {
                "not isolated"
            };
            (
                Source::Antivirus,
                Severity::High,
                Confidence::Confirmed,
                format!(
                    "Signature {} matched {} ({state})",
                    clip(signature, 80),
                    clip(path, 160)
                ),
            )
        }
        "isolation_requested"
        | "quarantine_restored"
        | "quarantine_delete_requested"
        | "quarantine_deleted" => {
            entities.qid = qid_of(&raw["id"]);
            let severity = if category == "quarantine_restored" {
                Severity::Low
            } else {
                Severity::Info
            };
            (
                Source::Quarantine,
                severity,
                Confidence::Confirmed,
                format!(
                    "{} {}",
                    category.replace('_', " "),
                    clip(raw["id"].as_str().unwrap_or("?"), 24)
                ),
            )
        }
        "integrity_baseline_created" => (
            Source::Integrity,
            Severity::Info,
            Confidence::Confirmed,
            format!(
                "Integrity baseline created with {} entries",
                raw["entries"].as_u64().unwrap_or(0)
            ),
        ),
        "integrity_check" => {
            let lines: Vec<&str> = evidence
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let count = lines
                .first()
                .and_then(|l| l.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok());
            if count.is_none() {
                flags.push("integrity_summary_unreadable");
            }
            let changes: Vec<&str> = lines.iter().skip(1).copied().collect();
            entities.paths = changes
                .iter()
                .filter_map(|l| l.split(" | ").nth(1))
                .take(50)
                .map(|p| clip(p, 300))
                .collect();
            let explained = !changes.is_empty()
                && changes
                    .iter()
                    .all(|l| l.contains("match installed RPM metadata"));
            let severity = match count {
                Some(0) => Severity::Info,
                _ if explained => Severity::Low,
                _ => Severity::Medium,
            };
            if explained {
                flags.push("package_metadata_match");
            }
            (
                Source::Integrity,
                severity,
                Confidence::Signal,
                format!(
                    "Integrity check reported {} difference(s)",
                    count.map_or_else(|| "an unknown number of".to_owned(), |n| n.to_string())
                ),
            )
        }
        "incident" => {
            let key = raw["finding"]["key"].as_str().unwrap_or("");
            let detail = raw["finding"]["detail"].as_str().unwrap_or("");
            let level = raw["finding"]["confidence"].as_str().unwrap_or("");
            let mut parts = key.splitn(3, ':');
            let (kind, a, b) = (parts.next().unwrap_or(""), parts.next(), parts.next());
            let source = match kind {
                "process" => {
                    entities.pid = a.and_then(|p| p.parse().ok());
                    entities.exe = b.map(|p| clip(&strip_deleted(p), 300));
                    Source::Process
                }
                "ssh" | "ssh-failures" | "peer" => {
                    entities.peer = a.map(|p| clip(p, 64));
                    Source::Network
                }
                "integrity" => Source::Integrity,
                _ => Source::Service,
            };
            let (severity, confidence) = match level {
                "confirmed" => (Severity::High, Confidence::Confirmed),
                "suspicious" => (Severity::Medium, Confidence::Circumstantial),
                _ => (Severity::Low, Confidence::Signal),
            };
            (source, severity, confidence, clip(detail, 240))
        }
        "privacy_observation" => {
            entities.pid = raw["access"]["pid"]
                .as_u64()
                .and_then(|p| u32::try_from(p).ok());
            entities.exe = raw["access"]["executable"].as_str().map(|p| clip(p, 300));
            let kind = raw["access"]["kind"].as_str().unwrap_or("capture device");
            (
                Source::Privacy,
                Severity::Low,
                Confidence::Signal,
                format!(
                    "{} access observed: {}",
                    clip(kind, 40),
                    clip(raw["access"]["source"].as_str().unwrap_or("?"), 120)
                ),
            )
        }
        "performance_incident" => {
            let score = raw["score"].as_u64().unwrap_or(0);
            let severity = if score >= 8 {
                Severity::High
            } else if score >= 5 {
                Severity::Medium
            } else {
                Severity::Low
            };
            (
                Source::Health,
                severity,
                Confidence::Circumstantial,
                format!(
                    "Performance incident: {}",
                    clip(raw["cause"].as_str().unwrap_or("unknown cause"), 120)
                ),
            )
        }
        "previous_boot_report" => (
            Source::Kernel,
            Severity::Info,
            Confidence::Signal,
            "Previous boot diagnostic report".to_owned(),
        ),
        "quick_scan" => (
            Source::Filesystem,
            Severity::Info,
            Confidence::Confirmed,
            "Scheduled quick scan queued".to_owned(),
        ),
        "behavior_indicator" => {
            for entry in raw["directories"].as_array().into_iter().flatten().take(3) {
                if let Some(dir) = entry.as_str() {
                    entities
                        .paths
                        .push(clip(dir.rsplit_once(" (").map_or(dir, |(d, _)| d), 300));
                }
            }
            // A behavioural pattern is never a confirmed finding: info/low severity, lowest confidence.
            let severity = if raw["confidence"].as_str() == Some("medium") {
                Severity::Low
            } else {
                Severity::Info
            };
            (
                Source::Filesystem,
                severity,
                Confidence::Signal,
                format!(
                    "Behaviour indicator {}: {} files in {} s (observation, not a verdict)",
                    clip(raw["kind"].as_str().unwrap_or("?"), 48),
                    raw["count"].as_u64().unwrap_or(0),
                    raw["window_secs"].as_u64().unwrap_or(0)
                ),
            )
        }
        "audit_observation" => {
            entities.config_id = raw["id"].as_str().map(|s| clip(s, 48));
            let severity = match raw["risk"].as_str() {
                Some("high") => Severity::High,
                Some("medium") => Severity::Medium,
                Some("low") => Severity::Low,
                _ => Severity::Info,
            };
            (
                Source::Audit,
                severity,
                Confidence::Signal,
                format!(
                    "Configuration audit finding {}",
                    clip(raw["id"].as_str().unwrap_or("?"), 48)
                ),
            )
        }
        _ => {
            flags.push("unsupported_category");
            (
                Source::Unsupported,
                Severity::Info,
                Confidence::Signal,
                format!("Unsupported event category {category}"),
            )
        }
    };
    Ok(NormEvent {
        id: event_id(line),
        ts,
        source,
        category,
        severity,
        confidence,
        summary,
        entities,
        flags,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sha256_field_must_be_64_hex_digits_so_later_slicing_cannot_split_a_character() {
        let multibyte = format!("{}€{}", "a".repeat(30), "b".repeat(31)); // 64 bytes, not hex
        assert_eq!(multibyte.len(), 64);
        let line = format!(
            r#"{{"category":"antivirus_signature","timestamp_epoch":1800000000,"evidence":{{"signature":"s","source_display":"/x","sha256":"{multibyte}"}}}}"#
        );
        let event = normalize(&line, 1_800_000_100).unwrap();
        assert!(event.entities.sha256.is_none());
    }

    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;
    fn norm(value: Value) -> NormEvent {
        normalize(&value.to_string(), NOW).unwrap()
    }

    #[test]
    fn antivirus_events_keep_direct_identifiers_and_use_the_nested_timestamp() {
        let event = norm(
            json!({"category":"antivirus_signature","isolated":true,"quarantine_copy":"q-abc123",
            "evidence":{"signature":"Eicar-Test-Signature","sha256":"a".repeat(64),"source_display":"/home/u/Downloads/x",
            "timestamp_epoch":1_799_999_000u64,"original":{"device":53,"inode":99}}}),
        );
        assert_eq!(
            (event.source, event.severity, event.confidence),
            (Source::Antivirus, Severity::High, Confidence::Confirmed)
        );
        assert_eq!(event.ts, Some(1_799_999_000));
        assert_eq!(event.entities.qid.as_deref(), Some("q-abc123"));
        assert_eq!(event.entities.file_identity, Some((53, 99)));
        assert!(event.summary.contains("isolated") && event.flags.is_empty());
    }

    #[test]
    fn quarantine_lifecycle_events_share_the_quarantine_id() {
        let a = norm(
            json!({"category":"quarantine_restored","id":"q-abc123","timestamp_epoch":1_799_999_100u64}),
        );
        assert_eq!(
            (a.source, a.entities.qid.as_deref(), a.severity),
            (Source::Quarantine, Some("q-abc123"), Severity::Low)
        );
        let bad = norm(
            json!({"category":"quarantine_deleted","id":"../../etc/passwd","timestamp_epoch":1_799_999_100u64}),
        );
        assert_eq!(
            bad.entities.qid, None,
            "path-like ids must never become identifiers"
        );
    }

    #[test]
    fn integrity_checks_separate_clean_explained_and_unexplained_results() {
        let clean = norm(
            json!({"category":"integrity_check","timestamp_epoch":1_799_999_000u64,"evidence":["0 differences; 5 unavailable"]}),
        );
        assert_eq!(clean.severity, Severity::Info);
        let drift = norm(
            json!({"category":"integrity_check","timestamp_epoch":1_799_999_000u64,"evidence":["2 differences","changed | /etc/x","new | /etc/y"]}),
        );
        assert_eq!(
            (drift.severity, drift.entities.paths.len()),
            (Severity::Medium, 2)
        );
        let pkg = norm(
            json!({"category":"integrity_check","timestamp_epoch":1_799_999_000u64,"evidence":["1 differences","changed | /usr/bin/z | SHA-256, mode and ownership match installed RPM metadata"]}),
        );
        assert_eq!(pkg.severity, Severity::Low);
        assert!(pkg.flags.contains(&"package_metadata_match"));
    }

    #[test]
    fn process_findings_extract_pid_and_executable_and_never_become_confirmed_by_suspicion() {
        let event = norm(
            json!({"category":"incident","timestamp_epoch":1_799_999_000u64,
            "finding":{"confidence":"suspicious","key":"process:123:/tmp/tool (deleted)","detail":"PID 123 runs a temporary executable"}}),
        );
        assert_eq!(
            (event.entities.pid, event.entities.exe.as_deref()),
            (Some(123), Some("/tmp/tool"))
        );
        assert_eq!(
            (event.source, event.severity, event.confidence),
            (
                Source::Process,
                Severity::Medium,
                Confidence::Circumstantial
            )
        );
    }

    #[test]
    fn malformed_missing_oversized_and_unknown_records_are_handled_safely() {
        assert_eq!(normalize("{not json", NOW).unwrap_err(), Reject::Malformed);
        assert_eq!(
            normalize("{\"timestamp_epoch\":1}", NOW).unwrap_err(),
            Reject::MissingCategory
        );
        assert_eq!(
            normalize("{\"category\":\"\"}", NOW).unwrap_err(),
            Reject::MissingCategory
        );
        assert_eq!(
            normalize(
                &format!("{{\"category\":\"{}\"}}", "a".repeat(MAX_LINE)),
                NOW
            )
            .unwrap_err(),
            Reject::TooLarge
        );
        let unknown = norm(json!({"category":"future_thing","timestamp_epoch":1_799_999_000u64}));
        assert_eq!(
            (unknown.source, unknown.severity),
            (Source::Unsupported, Severity::Info)
        );
        assert!(unknown.flags.contains(&"unsupported_category"));
        let wrong_types = norm(
            json!({"category":"privacy_observation","access":{"pid":"x","executable":5},"timestamp_epoch":"soon"}),
        );
        assert_eq!((wrong_types.entities.pid, wrong_types.ts), (None, None));
    }

    #[test]
    fn invalid_timestamps_are_flagged_and_removed_rather_than_trusted() {
        let future = norm(json!({"category":"quick_scan","timestamp_epoch":NOW + 10 * 86_400}));
        let ancient = norm(json!({"category":"quick_scan","timestamp_epoch":5}));
        let missing = norm(json!({"category":"quick_scan"}));
        assert_eq!((future.ts, ancient.ts, missing.ts), (None, None, None));
        assert!(
            future.flags.contains(&"timestamp_untrusted")
                && missing.flags.contains(&"timestamp_missing")
        );
    }

    #[test]
    fn ids_are_stable_for_identical_records_and_differ_otherwise() {
        let a = r#"{"category":"quick_scan","timestamp_epoch":1799999000}"#;
        assert_eq!(event_id(a), event_id(&format!("{a}\n")));
        assert_ne!(
            event_id(a),
            event_id(r#"{"category":"quick_scan","timestamp_epoch":1799999001}"#)
        );
    }

    #[test]
    fn untrusted_text_is_stripped_of_control_characters_and_bounded() {
        let event = norm(
            json!({"category":"antivirus_signature","timestamp_epoch":1_799_999_000u64,
            "evidence":{"signature":"x\u{1b}[31mred","source_display":format!("/a/{}", "b".repeat(5000))}}),
        );
        assert!(!event.summary.contains('\u{1b}') && event.summary.chars().count() < 400);
    }
}
