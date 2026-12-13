//! Read models for the local desktop. No new collection service or data store.
use crate::{diagnosis, health, host, privacy, service, status};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

pub fn require_desktop_user() -> Result<()> {
    if host::uid() == 0 || unsafe { libc::geteuid() } != host::uid() {
        bail!("Jalankan GUI sebagai pengguna desktop, tanpa sudo.");
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Watching,
    CoverageGap,
    ScannerUnavailable,
    NoWatches,
    Stale,
    Offline,
    Unknown,
}

#[derive(Serialize)]
pub struct Protection {
    pub state: CollectorState,
    pub heartbeat: Option<service::Heartbeat>,
    pub age_seconds: Option<u64>,
    pub error: Option<String>,
    pub database_version: Option<u32>,
    pub database_built: Option<u64>,
    pub fanotify_mode: &'static str,
    pub fanotify_state: Option<String>,
    /// Reasons protection is weaker than the collector heartbeat alone suggests (empty = none found).
    pub degraded: Vec<String>,
}

fn collector_state(beat: &service::Heartbeat, age: u64) -> CollectorState {
    match beat {
        _ if age > 90 => CollectorState::Stale,
        _ if beat.watched == 0 => CollectorState::NoWatches,
        _ if beat.engine_error.is_some() => CollectorState::ScannerUnavailable,
        _ if beat.coverage_loss > 0 || beat.last_scan_error.is_some() => {
            CollectorState::CoverageGap
        }
        _ => CollectorState::Watching,
    }
}

/// Signature databases older than this are reported as degraded protection.
pub const STALE_DATABASE_HOURS: u64 = 72;

/// Independent weaknesses the collector heartbeat cannot show: unknown or stale signatures and an inactive on-access
/// scanner. A healthy collector with any of these must not be presented as fully protective.
pub fn degradation(database_built: Option<u64>, now: u64, onaccess: Option<&str>) -> Vec<String> {
    let mut reasons = Vec::new();
    match database_built {
        None => reasons.push(
            "Database signature ClamAV tidak dapat dibaca; kesegaran signature tidak diketahui."
                .to_owned(),
        ),
        Some(built) => {
            let hours = now.saturating_sub(built) / 3600;
            if hours >= STALE_DATABASE_HOURS {
                reasons.push(format!(
                    "Database signature berumur {hours} jam (batas {STALE_DATABASE_HOURS} jam); deteksi ancaman baru berkurang."
                ));
            }
        }
    }
    match onaccess {
        Some("active") => {}
        Some(other) => reasons.push(format!(
            "clamonacc tidak aktif (status: {other}); akses file tidak dipindai saat dibuka."
        )),
        None => reasons.push("Status clamonacc tidak dapat dibaca.".to_owned()),
    }
    reasons
}

pub fn protection(state: &Path) -> Protection {
    let database = ["daily.cld", "daily.cvd"]
        .iter()
        .filter_map(|name| status::daily_header(&Path::new("/var/lib/clamav").join(name)))
        .max_by_key(|(version, _)| *version);
    let mut view = Protection {
        state: CollectorState::Offline,
        heartbeat: None,
        age_seconds: None,
        error: None,
        database_version: database.map(|(version, _)| version),
        database_built: database
            .map(|(_, built)| built)
            .filter(|built| *built <= host::now()),
        fanotify_mode: status::fanotify_mode(),
        degraded: Vec::new(),
        fanotify_state: host::text(
            "/usr/bin/systemctl",
            &[
                "show",
                "--value",
                "--property=ActiveState",
                "clamav-clamonacc.service",
            ],
            4,
        )
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty()),
    };
    view.degraded = degradation(
        view.database_built,
        host::now(),
        view.fanotify_state.as_deref(),
    );
    match service::read_heartbeat(state) {
        Ok(Some(beat)) => {
            let age = host::now().checked_sub(beat.timestamp);
            view.state = age.map_or(CollectorState::Unknown, |age| collector_state(&beat, age));
            view.age_seconds = age;
            view.heartbeat = Some(beat);
        }
        Ok(None) => {}
        Err(error) => {
            view.state = CollectorState::Unknown;
            view.error = Some(error.to_string());
        }
    }
    view
}

#[derive(Serialize)]
pub struct Point {
    pub timestamp: u64,
    pub cpu: Option<f64>,
    pub ram: Option<f64>,
    pub swap: Option<f64>,
    pub disk_busy: Option<f64>,
    pub disk_mbps: Option<f64>,
    pub temperature: Option<f64>,
    pub cpu_temperature: Option<f64>,
    pub nvme_temperature: Option<f64>,
    pub gpu_busy: Option<f64>,
    pub gpu_mhz: Option<u64>,
}

#[derive(Serialize)]
pub struct Performance {
    pub points: Vec<Point>,
    pub battery: Option<diagnosis::Battery>,
    pub ac_online: Option<bool>,
    pub gpu_runtime: Option<String>,
    pub rss: Vec<(String, u64)>,
    pub source: &'static str,
    pub limitation: Option<String>,
    pub smart: Vec<health::NvmeSmart>,
    pub smart_error: Option<String>,
}

pub fn performance(state: &Path) -> Result<Performance> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = boot.trim().replace('-', "");
    let mut limitation = None;
    let mut samples = match host::history_tail(state, "telemetry.jsonl", 240) {
        Ok(lines) => diagnosis::merge(
            lines
                .iter()
                .filter_map(|line| diagnosis::parse_sample(line))
                .collect(),
            &boot,
        ),
        Err(error) => {
            limitation = Some(format!("Telemetri sesi tidak terbaca: {error}"));
            Vec::new()
        }
    };
    let mut source = "kolektor sesi";
    if samples
        .last()
        .is_none_or(|sample| host::now().saturating_sub(sample.ts) > 180)
    {
        match diagnosis::journal_samples_limited("0", 360) {
            Ok(system) => {
                let system = diagnosis::merge(system, &boot);
                if !system.is_empty() {
                    source = if samples.is_empty() {
                        "timer sistem"
                    } else {
                        "sesi dan timer sistem"
                    };
                    samples.extend(system);
                    samples = diagnosis::merge(samples, &boot);
                }
            }
            Err(error) => limitation = Some(format!("Telemetri timer tidak terbaca: {error}")),
        }
    }
    let latest = samples.last();
    let (smart, smart_error) = match health::nvme_smart() {
        Ok(list) => (list, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    Ok(Performance {
        smart,
        smart_error,
        points: points(&samples[samples.len().saturating_sub(120)..]),
        battery: latest.and_then(|sample| sample.battery.clone()),
        ac_online: latest.and_then(|sample| sample.ac_online),
        gpu_runtime: latest.and_then(|sample| sample.gpu_runtime.clone()),
        rss: latest.map_or_else(Vec::new, |s| s.rss.iter().take(8).cloned().collect()),
        source,
        limitation,
    })
}

fn points(samples: &[diagnosis::Sample]) -> Vec<Point> {
    let degrees = |value: Option<i64>| value.map(|mc| mc as f64 / 1000.0);
    samples
        .iter()
        .enumerate()
        .map(|(i, sample)| {
            let rates = i
                .checked_sub(1)
                .and_then(|p| diagnosis::rates(&samples[p], sample))
                .unwrap_or_default();
            Point {
                timestamp: sample.ts,
                cpu: rates.cpu,
                ram: diagnosis::used_percent(sample.memory),
                swap: diagnosis::used_percent(sample.swap),
                disk_busy: rates.disk_busy,
                disk_mbps: rates.disk_mbps,
                temperature: degrees(sample.temp_mc),
                cpu_temperature: degrees(sample.cpu_package_mc),
                nvme_temperature: degrees(sample.nvme_composite_mc),
                gpu_busy: rates.gpu_busy,
                gpu_mhz: sample.gpu_mhz,
            }
        })
        .collect()
}

#[derive(Serialize)]
pub struct Privacy {
    pub snapshot: privacy::Snapshot,
    pub trusted: Vec<String>,
    pub history: Vec<Event>,
}

pub fn privacy(state: &Path) -> Result<Privacy> {
    Ok(Privacy {
        snapshot: privacy::snapshot(),
        trusted: privacy::allowlist(state)?
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        history: events(state)?
            .into_iter()
            .filter(|event| event.category == "privacy_observation")
            .collect(),
    })
}

#[derive(Serialize)]
pub struct Event {
    pub timestamp: Option<u64>,
    pub category: String,
    pub severity: &'static str,
    pub evidence: Value,
}

pub fn events(state: &Path) -> Result<Vec<Event>> {
    Ok(host::history_tail(state, "events.jsonl", 500)?
        .iter()
        .rev()
        .filter_map(|line| {
            let evidence: Value = serde_json::from_str(line).ok()?;
            let category = evidence["category"].as_str()?.to_owned();
            let severity = match category.as_str() {
                "antivirus_signature" if evidence["quarantine_copy"].is_string() => "critical",
                "antivirus_signature"
                | "privacy_observation"
                | "performance_incident"
                | "incident" => "warning",
                _ => "info",
            };
            Some(Event {
                timestamp: evidence["timestamp_epoch"].as_u64(),
                category,
                severity,
                evidence,
            })
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventFilter {
    pub query: String,
    pub category: String,
    pub severity: String,
    pub from: Option<u64>,
    pub until: Option<u64>,
}

impl EventFilter {
    pub fn validate(&self) -> Result<()> {
        if self.query.len() > 256
            || self.category.len() > 64
            || !matches!(self.severity.as_str(), "" | "critical" | "warning" | "info")
            || self.from.zip(self.until).is_some_and(|(a, b)| a > b)
        {
            bail!("Filter ekspor tidak valid.");
        }
        Ok(())
    }

    fn select(&self, events: Vec<Event>) -> impl Iterator<Item = Event> + '_ {
        let query = self.query.trim().to_lowercase();
        events.into_iter().filter(move |event| {
            (self.category.is_empty() || self.category == event.category)
                && (self.severity.is_empty() || self.severity == event.severity)
                && self
                    .from
                    .is_none_or(|from| event.timestamp.is_some_and(|t| t >= from))
                && self
                    .until
                    .is_none_or(|until| event.timestamp.is_some_and(|t| t <= until))
                && (query.is_empty() || event.evidence.to_string().to_lowercase().contains(&query))
        })
    }
}

pub fn export_events(state: &Path, destination: &Path, filter: &EventFilter) -> Result<usize> {
    filter.validate()?;
    if !destination.is_absolute() || destination.extension().is_none_or(|ext| ext != "jsonl") {
        bail!("Pilih nama file .jsonl absolut.");
    }
    let dir = host::open_at(
        libc::AT_FDCWD,
        destination
            .parent()
            .context("Direktori tujuan tidak tersedia.")?,
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?;
    let descriptor = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let metadata = dir.metadata()?;
    if metadata.uid() != host::uid()
        || metadata.mode() & 0o022 != 0
        || fs::read_link(&descriptor)?.starts_with(fs::canonicalize(state)?)
    {
        bail!("Pilih direktori pribadi di luar state SENTINEL.");
    }
    let name = destination
        .file_name()
        .context("Nama laporan tidak tersedia.")?;
    let mut staged = tempfile::NamedTempFile::new_in(&descriptor)?;
    let mut count = 0;
    for event in filter.select(events(state)?) {
        serde_json::to_writer(&mut staged, &event)?;
        writeln!(staged)?;
        count += 1;
    }
    staged.as_file().sync_all()?;
    staged.persist_noclobber(descriptor.join(name))?;
    dir.sync_all()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    #[test]
    fn degradation_reports_stale_missing_and_inactive_protection() {
        use super::degradation;
        let now = 1_000_000_000;
        assert!(degradation(Some(now - 3600), now, Some("active")).is_empty());
        assert_eq!(
            degradation(Some(now - 72 * 3600), now, Some("active")).len(),
            1
        );
        assert!(degradation(Some(now - 71 * 3600 - 3599), now, Some("active")).is_empty());
        assert!(degradation(None, now, Some("active"))[0].contains("tidak dapat dibaca"));
        assert!(degradation(Some(now), now, Some("failed"))[0].contains("clamonacc tidak aktif"));
        assert!(degradation(Some(now), now, None)[0].contains("clamonacc"));
        // a build time in the future never counts as stale and never underflows
        assert!(degradation(Some(now + 5000), now, Some("active")).is_empty());
        assert_eq!(degradation(None, now, None).len(), 2);
    }

    use super::*;

    #[test]
    fn filtered_export_keeps_original_and_refuses_to_overwrite() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        host::private_dir(&state).unwrap();
        host::record(
            &state,
            "events.jsonl",
            serde_json::json!({
                "category": "privacy_observation", "timestamp_epoch": 100, "source": "camera"
            }),
        )
        .unwrap();
        let filter = EventFilter {
            query: "CAMERA".into(),
            category: String::new(),
            severity: "warning".into(),
            from: Some(100),
            until: Some(100),
        };
        let output = root.path().join("report.jsonl");
        assert_eq!(export_events(&state, &output, &filter).unwrap(), 1);
        assert!(export_events(&state, &output, &filter).is_err());
        assert_eq!(events(&state).unwrap().len(), 1);
        assert!(export_events(&state, &state.join("in-state.jsonl"), &filter).is_err());
    }

    #[test]
    fn labels_disconnected_collector_and_retains_missing_metrics() {
        let state = tempfile::tempdir().unwrap();
        assert!(matches!(
            protection(state.path()).state,
            CollectorState::Offline
        ));
        let samples = [
            diagnosis::Sample {
                ts: 60,
                boot: "boot".into(),
                total: 100,
                busy: 20,
                ..Default::default()
            },
            diagnosis::Sample {
                ts: 120,
                boot: "boot".into(),
                total: 200,
                busy: 60,
                memory: Some((100, 25)),
                ..Default::default()
            },
            diagnosis::Sample {
                ts: 400,
                boot: "boot".into(),
                total: 250,
                busy: 70,
                ..Default::default()
            },
        ];
        let points = points(&samples);
        assert!(points[0].cpu.is_none());
        assert_eq!(points[1].cpu, Some(40.0));
        assert_eq!(points[1].ram, Some(75.0));
        assert!(points[2].cpu.is_none());
        assert!(points.iter().all(|point| point.disk_busy.is_none()));
    }
}

// ---------------------------------------------------------------------------------------------
// Investigation Center read model. Built from the stored incident/case/evidence state; the heavy
// analysis (`incidents refresh`) only runs on request, so opening the page stays cheap.
// ---------------------------------------------------------------------------------------------

#[derive(Serialize)]
pub struct IncidentEntities {
    pub pids: Vec<u32>,
    pub executables: Vec<String>,
    pub paths: Vec<String>,
}

#[derive(Serialize)]
pub struct IncidentView {
    #[serde(flatten)]
    pub incident: crate::investigation::model::Incident,
    pub entities: IncidentEntities,
}

#[derive(Serialize)]
pub struct EvidenceRow {
    #[serde(flatten)]
    pub entry: crate::investigation::evidence::Entry,
    pub integrity: &'static str,
}

#[derive(Serialize)]
pub struct IntegrityRow {
    pub differences: Vec<crate::integrity::Difference>,
    pub total: usize,
    pub unavailable: usize,
}

#[derive(Serialize)]
pub struct InvestigationData {
    pub generated: u64,
    pub incident_total: usize,
    pub incidents: Vec<IncidentView>,
    pub severity: std::collections::BTreeMap<String, usize>,
    pub confidence: std::collections::BTreeMap<String, usize>,
    pub status: std::collections::BTreeMap<String, usize>,
    pub cases: Vec<crate::investigation::model::Case>,
    pub evidence: Vec<EvidenceRow>,
    pub processes: Vec<crate::investigation::process::ProcessInfo>,
    pub network: Option<crate::investigation::netinv::NetworkReport>,
    pub integrity: Option<IntegrityRow>,
    pub notes: Vec<String>,
}

const MAX_VIEW_INCIDENTS: usize = 150;

pub fn investigation(state: &Path) -> Result<InvestigationData> {
    use crate::investigation::{cases, evidence, netinv, normalize, process, store};
    let now = host::now();
    let mut notes = Vec::new();
    if !state.join(store::INCIDENTS_FILE).exists() {
        store::refresh(state, now)?; // first use only
        notes.push("Initial analysis was run because no incident store existed yet.".to_owned());
    }
    let incidents = store::load(state)?;
    let events: Vec<normalize::NormEvent> = host::history_tail(state, "events.jsonl", 4096)
        .unwrap_or_default()
        .iter()
        .filter_map(|line| normalize::normalize(line, now).ok())
        .collect();
    let mut ordered: Vec<&crate::investigation::model::Incident> =
        incidents.incidents.iter().collect();
    ordered.sort_by(|a, b| {
        a.status
            .is_closed()
            .cmp(&b.status.is_closed())
            .then(b.last_observed.cmp(&a.last_observed))
            .then(a.id.cmp(&b.id))
    });
    let count = |f: &dyn Fn(&crate::investigation::model::Incident) -> String| {
        let mut map = std::collections::BTreeMap::new();
        for incident in &incidents.incidents {
            *map.entry(f(incident)).or_insert(0usize) += 1;
        }
        map
    };
    let severity = count(&|i| crate::investigation::report::severity_label(i.severity).to_owned());
    let confidence = count(&|i| store::confidence_label(i.confidence).to_owned());
    let status = count(&|i| i.status.as_str().to_owned());
    let by_id: std::collections::HashMap<&str, &normalize::NormEvent> =
        events.iter().map(|e| (e.id.as_str(), e)).collect();
    let mut shown = Vec::new();
    let mut pids: Vec<(u32, Option<u64>)> = Vec::new();
    for incident in ordered.into_iter().take(MAX_VIEW_INCIDENTS) {
        let members: Vec<&&normalize::NormEvent> = incident
            .event_ids
            .iter()
            .filter_map(|id| by_id.get(id.as_str()))
            .collect();
        let mut entities = IncidentEntities {
            pids: Vec::new(),
            executables: Vec::new(),
            paths: Vec::new(),
        };
        for e in members {
            if let Some(pid) = e.entities.pid {
                if !entities.pids.contains(&pid) {
                    entities.pids.push(pid);
                }
                if !incident.status.is_closed()
                    && pids.len() < 12
                    && !pids.iter().any(|(p, _)| *p == pid)
                {
                    pids.push((pid, e.ts));
                }
            }
            for item in e.entities.exe.iter().take(3) {
                if !entities.executables.contains(item) {
                    entities.executables.push(item.clone());
                }
            }
            for item in e.entities.paths.iter().take(5) {
                if !entities.paths.contains(item) {
                    entities.paths.push(item.clone());
                }
            }
        }
        entities.pids.truncate(10);
        entities.executables.truncate(5);
        entities.paths.truncate(8);
        shown.push(IncidentView {
            incident: incident.clone(),
            entities,
        });
    }
    let processes = pids
        .iter()
        .map(|(pid, seen)| process::investigate_with(*pid, *seen, &events, false))
        .collect();
    let checks = evidence::verify(state, None).unwrap_or_default();
    let rows: Vec<EvidenceRow> = evidence::list(state)?
        .into_iter()
        .take(100)
        .map(|entry| {
            let integrity = checks
                .iter()
                .find(|c| c.id == entry.id)
                .map_or("unknown", |c| c.status);
            EvidenceRow { entry, integrity }
        })
        .collect();
    let network = match netinv::investigate(state, false, now) {
        Ok(report) => Some(report),
        Err(error) => {
            notes.push(format!("Network inventory unavailable: {error}"));
            None
        }
    };
    let integrity = match crate::integrity::investigate(state) {
        Ok(i) => Some(IntegrityRow {
            differences: i.differences.into_iter().take(50).collect(),
            total: i.total,
            unavailable: i.unavailable,
        }),
        Err(_) => {
            notes.push("No integrity baseline is available for comparison.".to_owned());
            None
        }
    };
    Ok(InvestigationData {
        generated: now,
        incident_total: incidents.incidents.len(),
        incidents: shown,
        severity,
        confidence,
        status,
        cases: cases::load(state)?.cases,
        evidence: rows,
        processes,
        network,
        integrity,
        notes,
    })
}
