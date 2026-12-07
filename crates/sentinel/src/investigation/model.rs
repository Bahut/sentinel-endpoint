//! Versioned incident and case data model with backward-compatible migration.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_VERSION: u32 = 1;

/// How much harm an observation could indicate. Never raised by correlation alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// How well the evidence supports the claim. Independent of severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A single observation, or a heuristic.
    Signal,
    /// Several observations linked only by indirect evidence.
    Circumstantial,
    /// Independent sources linked by direct evidence.
    Corroborated,
    /// A direct, specific match (for example a signature hit on the same file).
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    New,
    Investigating,
    Resolved,
    FalsePositive,
    Archived,
}

impl Status {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "new" => Self::New,
            "investigating" => Self::Investigating,
            "resolved" => Self::Resolved,
            "false-positive" | "false_positive" => Self::FalsePositive,
            "archived" => Self::Archived,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Investigating => "investigating",
            Self::Resolved => "resolved",
            Self::FalsePositive => "false_positive",
            Self::Archived => "archived",
        }
    }
    pub fn is_closed(self) -> bool {
        matches!(self, Self::Resolved | Self::FalsePositive | Self::Archived)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Filesystem,
    Antivirus,
    Quarantine,
    Integrity,
    Network,
    Audit,
    Privacy,
    Usb,
    Health,
    Kernel,
    Process,
    Service,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// The events share an identifier that names the same object.
    Direct,
    /// The events are plausibly related, but nothing proves it.
    Circumstantial,
}

/// Why a set of events were linked. Every correlation carries one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    pub rule: String,
    pub kind: LinkKind,
    pub text: String,
    pub events: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub at: u64,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub at: u64,
    pub status: Status,
    pub text: String,
}

/// One event as shown on an incident timeline. A copy is stored so the timeline survives log rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub id: String,
    pub ts: Option<u64>,
    pub source: Source,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub summary: String,
    #[serde(default)]
    pub flags: Vec<String>,
    /// Why this event is part of the incident (empty for the seed event).
    #[serde(default)]
    pub why: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    pub first_observed: Option<u64>,
    pub last_observed: Option<u64>,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: Status,
    pub summary: String,
    #[serde(default)]
    pub event_ids: Vec<String>,
    /// Total events seen; `timeline` is capped.
    #[serde(default)]
    pub events_total: u32,
    #[serde(default)]
    pub timeline: Vec<TimelineEvent>,
    /// Evidence manager record IDs attached to this incident.
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub explanations: Vec<Explanation>,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default)]
    pub recommended: Vec<String>,
    #[serde(default)]
    pub notes: Vec<Note>,
    #[serde(default)]
    pub resolution: Option<Resolution>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
    pub title: String,
    pub status: Status,
    #[serde(default)]
    pub incident_ids: Vec<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub notes: Vec<Note>,
    #[serde(default)]
    pub resolution: Option<Resolution>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct IncidentStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub incidents: Vec<Incident>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct CaseStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub cases: Vec<Case>,
}

fn version_of(value: &Value) -> Result<u32> {
    let version = value["schema_version"].as_u64().unwrap_or(0);
    if version > u64::from(SCHEMA_VERSION) {
        bail!(
            "state was written by a newer SENTINEL (schema {version}); refusing to read or modify it"
        );
    }
    Ok(version as u32)
}

/// Upgrade any supported on-disk incident store to the current schema.
///
/// Schema 0 (pre-release prototypes) used `state` instead of `status` (`open`/`closed`) and had no
/// `confidence`. A file from a *newer* schema is rejected so it is never silently downgraded.
pub fn migrate_incidents(mut value: Value) -> Result<IncidentStore> {
    if version_of(&value)? == 0 {
        for incident in value["incidents"].as_array_mut().into_iter().flatten() {
            if let Some(object) = incident.as_object_mut() {
                if let Some(state) = object.remove("state") {
                    let status = match state.as_str() {
                        Some("closed") => "resolved",
                        _ => "new",
                    };
                    object.entry("status").or_insert(Value::from(status));
                }
                object.entry("confidence").or_insert(Value::from("signal"));
                object.entry("severity").or_insert(Value::from("info"));
            }
        }
    }
    let mut store: IncidentStore = serde_json::from_value(value)?;
    store.schema_version = SCHEMA_VERSION;
    Ok(store)
}

pub fn migrate_cases(value: Value) -> Result<CaseStore> {
    version_of(&value)?;
    let mut store: CaseStore = serde_json::from_value(value)?;
    store.schema_version = SCHEMA_VERSION;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn severity_and_confidence_are_independent_and_ordered() {
        assert!(Severity::Critical > Severity::High && Severity::Info < Severity::Low);
        assert!(
            Confidence::Confirmed > Confidence::Corroborated
                && Confidence::Signal < Confidence::Circumstantial
        );
        let incident = json!({"id":"inc-1","created":1,"first_observed":null,"last_observed":null,
            "category":"x","severity":"info","confidence":"confirmed","status":"new","summary":"s"});
        let parsed: Incident = serde_json::from_value(incident).unwrap();
        assert_eq!(
            (parsed.severity, parsed.confidence),
            (Severity::Info, Confidence::Confirmed)
        );
    }

    #[test]
    fn status_round_trips_and_rejects_unknown_values() {
        for status in [
            Status::New,
            Status::Investigating,
            Status::Resolved,
            Status::FalsePositive,
            Status::Archived,
        ] {
            assert_eq!(Status::parse(status.as_str()), Some(status));
        }
        assert_eq!(Status::parse("false-positive"), Some(Status::FalsePositive));
        assert_eq!(Status::parse("deleted"), None);
        assert!(Status::Archived.is_closed() && !Status::Investigating.is_closed());
    }

    #[test]
    fn schema_zero_is_migrated_and_unknown_fields_are_ignored() {
        let old = json!({"incidents":[{"id":"inc-old","created":5,"state":"closed","category":"c",
            "summary":"old","first_observed":null,"last_observed":null,"extra":"ignored"}]});
        let store = migrate_incidents(old).unwrap();
        assert_eq!(store.schema_version, SCHEMA_VERSION);
        let incident = &store.incidents[0];
        assert_eq!(
            (incident.status, incident.confidence, incident.severity),
            (Status::Resolved, Confidence::Signal, Severity::Info)
        );
        assert!(incident.event_ids.is_empty() && incident.notes.is_empty());
    }

    #[test]
    fn newer_schema_is_refused_instead_of_downgraded() {
        let future = json!({"schema_version": SCHEMA_VERSION + 1, "incidents": []});
        assert!(
            migrate_incidents(future.clone())
                .unwrap_err()
                .to_string()
                .contains("newer")
        );
        assert!(migrate_cases(future).is_err());
        assert_eq!(
            migrate_cases(json!({})).unwrap().schema_version,
            SCHEMA_VERSION
        );
    }
}
