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
