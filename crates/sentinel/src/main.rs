use anyhow::Result;
use clap::{Parser, Subcommand};
use sentinel::{
    audit, config, dashboard, diagnosis, health, host, incidents, integrity, investigation,
    network, privacy, scan, service, status, update,
};

#[derive(Parser)]
#[command(version, about = "SENTINEL local endpoint security")]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Check the official GitHub Release for a newer version, or fetch and verify it (never installs).
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    Status,
    Doctor,
    Dashboard,
    Health,
    Processes,
    Network {
        #[command(subcommand)]
        action: Option<Network>,
    },
    Privacy {
        #[arg(long)]
        watch: bool,
    },
    PrivacyStop {
        pid: u32,
        #[arg(long)]
        exe: std::path::PathBuf,
        #[arg(long)]
        confirm: bool,
    },
    Sample {
        #[arg(long)]
        boot_report: bool,
        /// Cetak satu baris telemetri ke stdout agar tersimpan di jurnal.
        #[arg(long)]
        emit: bool,
    },
    /// Laporan diagnostik berbasis bukti (boot saat ini atau sebelumnya).
    #[command(args_conflicts_with_subcommands = true)]
    Report {
        #[arg(long)]
        previous: bool,
        #[command(subcommand)]
        action: Option<ReportAction>,
    },
    Logs,
    /// Incident evidence report; with a subcommand, the investigation workflow.
    Incidents {
        #[command(subcommand)]
        action: Option<IncidentAction>,
    },
    /// Local evidence records with a SHA-256 manifest (metadata only).
    Evidence {
        #[command(subcommand)]
        action: EvidenceAction,
    },
    /// Investigation cases.
    Cases {
        #[command(subcommand)]
        action: CaseAction,
    },
    Monitor {
        #[arg(long)]
        watch: Vec<std::path::PathBuf>,
        /// Isolate confirmed hits directly inside this explicitly selected directory.
        #[arg(long)]
        isolate_dir: Vec<std::path::PathBuf>,
        /// Ignore this absolute path or directory subtree.
        #[arg(long)]
        exclude: Vec<std::path::PathBuf>,
        #[arg(long)]
        daemon: bool,
        #[arg(long)]
        yara_rules: Option<std::path::PathBuf>,
    },
    Scan {
        #[arg(required_unless_present = "system")]
        path: Option<std::path::PathBuf>,
        #[arg(long, conflicts_with = "path")]
        system: bool,
        #[arg(long)]
        daemon: bool,
        #[arg(long)]
        yara_rules: Option<std::path::PathBuf>,
    },
    Quarantine {
        #[command(subcommand)]
        action: Quarantine,
    },
    Integrity {
        #[command(subcommand)]
        action: Integrity,
    },
    /// Audit konfigurasi keamanan (baca saja): port, izin, PATH, startup, integritas.
    Audit,
    Diagnose {
        #[arg(long)]
        previous: bool,
    },
    /// Lihat atau ubah direktori pemantauan tambahan, pengecualian, dan pemindaian cepat.
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },
}

#[derive(Subcommand)]
enum IncidentAction {
    /// Refresh and list investigation incidents (newest first).
    List {
        #[arg(long)]
        status: Option<String>,
        /// Minimum severity: info, low, medium, high, critical.
        #[arg(long)]
        severity: Option<String>,
        /// Only incidents with events from this source (antivirus, integrity, process, ...).
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        query: Option<String>,
        /// Include resolved, false-positive and archived incidents.
        #[arg(long)]
        all: bool,
        /// Epoch seconds or a duration such as 7d.
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    Show {
        id: String,
    },
    Timeline {
        id: String,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        severity: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Read-only deep dive into processes, files, integrity and network context.
    Investigate {
        id: String,
    },
    /// Close an incident as resolved (or as a false positive) with a note.
    Resolve {
        id: String,
        #[arg(long)]
        note: String,
        #[arg(long)]
        false_positive: bool,
    },
    /// Set any status: new, investigating, resolved, false-positive, archived.
    Status {
        id: String,
        status: String,
        #[arg(long)]
        note: Option<String>,
    },
    Note {
        id: String,
        text: String,
    },
    /// Re-derive incidents from the event log; --audit also records configuration audit findings.
    Refresh {
        #[arg(long)]
        audit: bool,
    },
    /// Read-only listener inventory; --record stores a snapshot for change detection.
    Network {
        #[arg(long)]
        record: bool,
    },
}

#[derive(Subcommand)]
enum EvidenceAction {
    List,
    Collect {
        #[command(subcommand)]
        what: CollectWhat,
    },
    /// Verify record hashes against the manifest (all records when no ID is given).
    Verify {
        id: Option<String>,
    },
    Show {
        id: String,
    },
    /// Delete old, unreferenced evidence records. Requires --confirm.
    Prune {
        #[arg(long)]
        older_than_days: Option<u32>,
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum CollectWhat {
    /// Metadata, SHA-256 and baseline comparison for an absolute path. Contents are never copied.
    File {
        path: std::path::PathBuf,
        #[arg(long)]
        incident: Option<String>,
    },
    /// Read-only process facts (no command line, no environment, no memory).
    Process {
        pid: u32,
        #[arg(long)]
        incident: Option<String>,
    },
    /// Snapshot of an incident's timeline and correlation explanation.
    Incident { id: String },
}

#[derive(Subcommand)]
enum CaseAction {
    List,
    Show {
        id: String,
    },
    Create {
        title: String,
    },
    /// Link an incident to a case.
    Add {
        case: String,
        incident: String,
    },
    /// Link an evidence record to a case.
    Evidence {
        case: String,
        evidence: String,
    },
    Note {
        case: String,
        text: String,
    },
    Status {
        case: String,
        status: String,
        #[arg(long)]
        note: Option<String>,
    },
    Resolve {
        case: String,
        #[arg(long)]
        note: String,
    },
    /// Archive a case. Incidents and evidence are kept.
    Archive {
        case: String,
    },
}

#[derive(Subcommand)]
enum ReportAction {
    /// Plain-text case summary.
    Generate { case: String },
    /// Write a JSON or self-contained HTML report (never overwrites an existing file).
    Export {
        case: String,
        #[arg(long, default_value = "json")]
        format: String,
        /// Redact usernames, home paths, host names and IP addresses.
        #[arg(long)]
        redact: bool,
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    Watch {
        #[arg(long)]
        remove: bool,
        /// Documents, Desktop, atau jalur absolut direktori milik Anda.
        target: String,
    },
    Exclude {
        #[arg(long)]
        remove: bool,
        path: std::path::PathBuf,
    },
    /// Interval jam (1–168) atau `off`.
    Quick { interval: String },
}

#[derive(Subcommand)]
enum Quarantine {
    List,
    Restore {
        id: String,
        destination: std::path::PathBuf,
        #[arg(long)]
        confirm: bool,
    },
    Delete {
        id: String,
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum Integrity {
    Baseline {
        /// Ganti baseline yang ada (lama diarsipkan); wajib bersama --confirm.
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        confirm: bool,
    },
    Check,
}

#[derive(Subcommand)]
enum UpdateAction {
    Check {
        #[arg(long)]
        json: bool,
        /// Evaluate saved release metadata instead of contacting the network (testing, air-gapped review).
        #[arg(long)]
        from_file: Option<std::path::PathBuf>,
    },
    Download {
        #[arg(long, default_value = "portable")]
        artifact: String,
        #[arg(long)]
        dest: Option<std::path::PathBuf>,
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum Network {
    Baseline,
    Block {
        ip: std::net::IpAddr,
        #[arg(long)]
        zone: String,
        #[arg(long, default_value_t = 900)]
        seconds: u32,
        #[arg(long)]
        confirm: bool,
    },
}

fn main() -> Result<()> {
    let command = Cli::parse().command;
    if matches!(
        command,
        Action::Monitor { .. } | Action::Scan { .. } | Action::Quarantine { .. }
    ) && (host::uid() == 0 || unsafe { libc::geteuid() } != host::uid())
    {
        anyhow::bail!("run scanning, monitoring and quarantine as the desktop user, without sudo");
    }
    let lines = match command {
        Action::Update { action } => {
            let current = env!("CARGO_PKG_VERSION");
            match action {
                UpdateAction::Check { json, from_file } => {
                    let outcome = match from_file {
                        Some(path) => update::evaluate(current, &std::fs::read(path)?)?,
                        None => update::check(current)?,
                    };
                    if json {
                        vec![serde_json::to_string_pretty(&outcome)?]
                    } else {
                        update::render(&outcome)
                            .lines()
                            .map(str::to_owned)
                            .collect()
                    }
                }
                UpdateAction::Download {
                    artifact,
                    dest,
                    confirm: true,
                } => {
                    let dest = dest.map_or_else(|| host::state().map(|s| s.join("updates")), Ok)?;
                    let got = update::download(current, &artifact, &dest)?;
                    vec![
                        format!("Downloaded and checksum-verified {}", got.path.display()),
                        format!("SHA-256 {}", got.sha256),
                        "Not installed and not executed. The checksum shows the file matches the release's SHA256SUMS; it does not prove who published it.".into(),
                    ]
                }
                UpdateAction::Download { .. } => {
                    anyhow::bail!("explicit --confirm is required to download an update")
                }
            }
        }
        Action::Status => status::report(&host::state()?),
        Action::Doctor => status::doctor(),
        Action::Dashboard => return dashboard::run(host::state()?),
        Action::Health => health::report(),
        Action::Processes => health::processes(),
        Action::Network { action } => match action {
            None => network::report(&host::state()?)?,
            Some(Network::Baseline) => network::baseline(&host::state()?)?,
            Some(Network::Block {
                ip,
                zone,
                seconds,
                confirm: true,
            }) => vec![network::firewall(&host::state()?, ip, &zone, seconds)?],
            _ => anyhow::bail!("explicit --confirm is required for a firewall change"),
        },
        Action::Privacy { watch: false } => privacy::report(&host::state()?)?,
        Action::Privacy { watch: true } => {
            let state = host::state()?;
            let mut previous = Default::default();
            loop {
                privacy::alert(&state, &mut previous)?;
                std::thread::sleep(std::time::Duration::from_secs(15));
            }
        }
        Action::PrivacyStop {
            pid,
            exe,
            confirm: true,
        } => {
            privacy::stop(&host::state()?, pid, &exe)?;
            vec!["SIGTERM sent to the revalidated process. No forced kill was sent.".into()]
        }
        Action::PrivacyStop { .. } => {
            anyhow::bail!("explicit --confirm is required to send SIGTERM")
        }
        Action::Sample { boot_report, emit } => {
            let state = host::state()?;
            let sample = health::snapshot();
            let diagnostic_line = emit.then(|| health::compact_line(sample.clone()));
            host::record(&state, "telemetry.jsonl", sample)?;
            if let Some(line) = diagnostic_line {
                println!("{line}");
            }
            if boot_report {
                health::record_previous_boot(&state)?;
            }
            vec!["Recorded one local health sample.".into()]
        }
        Action::Report {
            previous: _,
            action: Some(action),
        } => {
            let (state, now) = (host::state()?, host::now());
            match action {
                ReportAction::Generate { case } => {
                    investigation::cli::report_text(&state, &case, now)?
                }
                ReportAction::Export {
                    case,
                    format,
                    redact,
                    output,
                } => investigation::cli::report_export(
                    &state,
                    &case,
                    &format,
                    redact,
                    output.as_deref(),
                    now,
                )?,
            }
        }
        Action::Report {
            previous,
            action: None,
        } => diagnosis::report(&host::state()?, previous),
        Action::Incidents { action: None } => incidents::report(&host::state()?)?,
        Action::Incidents {
            action: Some(action),
        } => {
            use investigation::{cli, store};
            let (state, now) = (host::state()?, host::now());
            let severity = |t: &Option<String>| {
                t.as_deref()
                    .map(|v| {
                        store::parse_severity(v).ok_or_else(|| {
                            anyhow::anyhow!(
                                "unknown severity '{v}'; use info, low, medium, high or critical"
                            )
                        })
                    })
                    .transpose()
            };
            let source = |t: &Option<String>| {
                t.as_deref()
                    .map(|v| {
                        store::parse_source(v)
                            .ok_or_else(|| anyhow::anyhow!("unknown source '{v}'"))
                    })
                    .transpose()
            };
            let time = |t: &Option<String>| {
                t.as_deref()
                    .map(|v| cli::parse_epoch_or_days(v, now))
                    .transpose()
            };
            match action {
                IncidentAction::List {
                    status,
                    severity: sev,
                    source: src,
                    query,
                    all,
                    since,
                    until,
                    limit,
                    offset,
                } => {
                    let filter = store::IncidentFilter {
                        status: status.as_deref().map(cli::parse_status).transpose()?,
                        min_severity: severity(&sev)?,
                        source: source(&src)?,
                        from: time(&since)?,
                        until: time(&until)?,
                        query,
                        open_only: !all,
                    };
                    cli::incidents_list(
                        &state,
                        &cli::ListArgs {
                            filter,
                            offset,
                            limit,
                        },
                        now,
                    )?
                }
                IncidentAction::Show { id } => cli::incident_show(&state, &id)?,
                IncidentAction::Timeline {
                    id,
                    source: src,
                    severity: sev,
                    since,
                    until,
                    limit,
                    offset,
                } => {
                    let filter = store::TimelineFilter {
                        from: time(&since)?,
                        until: time(&until)?,
                        source: source(&src)?,
                        min_severity: severity(&sev)?,
                    };
                    cli::incident_timeline(&state, &id, &filter, offset, limit)?
                }
                IncidentAction::Investigate { id } => cli::incident_investigate(&state, &id, now)?,
                IncidentAction::Resolve {
                    id,
                    note,
                    false_positive,
                } => {
                    let status = if false_positive {
                        investigation::model::Status::FalsePositive
                    } else {
                        investigation::model::Status::Resolved
                    };
                    store::set_status(&state, &id, status, Some(&note), now)?;
                    vec![format!(
                        "{id} marked {}. The original events are unchanged.",
                        status.as_str()
                    )]
                }
                IncidentAction::Status { id, status, note } => {
                    let status = cli::parse_status(&status)?;
                    store::set_status(&state, &id, status, note.as_deref(), now)?;
                    vec![format!("{id} is now {}.", status.as_str())]
                }
                IncidentAction::Note { id, text } => {
                    store::add_note(&state, &id, &text, now)?;
                    vec![format!("Note added to {id}.")]
                }
                IncidentAction::Refresh { audit } => cli::refresh(&state, audit, now)?,
                IncidentAction::Network { record } => cli::network_report(&state, record, now)?,
            }
        }
        Action::Evidence { action } => {
            use investigation::{cli, evidence, store};
            let (state, now) = (host::state()?, host::now());
            match action {
                EvidenceAction::List => cli::evidence_list(&state)?,
                EvidenceAction::Verify { id } => cli::evidence_verify(&state, id.as_deref())?,
                EvidenceAction::Show { id } => {
                    serde_json::to_string_pretty(&evidence::read_record(&state, &id)?)?
                        .lines()
                        .map(str::to_owned)
                        .collect()
                }
                EvidenceAction::Collect { what } => {
                    let (entry, incident) = match what {
                        CollectWhat::File { path, incident } => (
                            evidence::collect_file(&state, &path, incident.as_deref(), now)?,
                            incident,
                        ),
                        CollectWhat::Process { pid, incident } => (
                            evidence::collect_process(&state, pid, incident.as_deref(), None, now)?,
                            incident,
                        ),
                        CollectWhat::Incident { id } => {
                            (evidence::collect_timeline(&state, &id, now)?, Some(id))
                        }
                    };
                    if let Some(id) = incident {
                        store::attach_evidence(&state, &id, &entry.id, now)?;
                    }
                    vec![format!(
                        "Stored {} ({} bytes, sha256 {}). Metadata only; no file contents were copied.",
                        entry.id, entry.bytes, entry.sha256
                    )]
                }
                EvidenceAction::Prune {
                    older_than_days,
                    confirm,
                } => {
                    if !confirm {
                        anyhow::bail!(
                            "evidence prune permanently deletes records; re-run with --confirm"
                        );
                    }
                    let days =
                        older_than_days.unwrap_or_else(|| evidence::config(&state).retention_days);
                    let removed = evidence::prune(
                        &state,
                        days,
                        &investigation::cases::referenced_evidence(&state)?,
                        now,
                    )?;
                    vec![format!(
                        "Removed {} record(s) older than {days} days that no open case or incident references.",
                        removed.len()
                    )]
                }
            }
        }
        Action::Cases { action } => {
            use investigation::{cases, cli};
            let (state, now) = (host::state()?, host::now());
            match action {
                CaseAction::List => cli::cases_list(&state)?,
                CaseAction::Show { id } => cli::case_show(&state, &id)?,
                CaseAction::Create { title } => {
                    vec![format!("Created {}", cases::create(&state, &title, now)?)]
                }
                CaseAction::Add { case, incident } => {
                    cases::add_incident(&state, &case, &incident, now)?;
                    vec![format!("{incident} linked to {case}.")]
                }
                CaseAction::Evidence { case, evidence } => {
                    cases::add_evidence(&state, &case, &evidence, now)?;
                    vec![format!("{evidence} linked to {case}.")]
                }
                CaseAction::Note { case, text } => {
                    cases::add_note(&state, &case, &text, now)?;
                    vec![format!("Note added to {case}.")]
                }
                CaseAction::Status { case, status, note } => {
                    let status = cli::parse_status(&status)?;
                    cases::set_status(&state, &case, status, note.as_deref(), now)?;
                    vec![format!("{case} is now {}.", status.as_str())]
                }
                CaseAction::Resolve { case, note } => {
                    cases::set_status(
                        &state,
                        &case,
                        investigation::model::Status::Resolved,
                        Some(&note),
                        now,
                    )?;
                    vec![format!("{case} resolved. Incidents and evidence are kept.")]
                }
                CaseAction::Archive { case } => {
                    cases::set_status(
                        &state,
                        &case,
                        investigation::model::Status::Archived,
                        None,
                        now,
                    )?;
                    vec![format!("{case} archived. Nothing was deleted.")]
                }
            }
        }
        Action::Config { action } => {
            let state = host::state()?;
            let result = match action {
                None => config::load(&state),
                Some(ConfigAction::Watch { remove, target }) => {
                    let path = if matches!(target.as_str(), "Documents" | "Desktop") {
                        config::standard_dir(&target)?
                    } else {
                        std::path::PathBuf::from(&target)
                    };
                    config::set_watch(&state, &path, !remove)?
                }
                Some(ConfigAction::Exclude { remove, path }) => {
                    config::set_exclude(&state, &path, !remove)?
                }
                Some(ConfigAction::Quick { interval }) => config::set_quick(
                    &state,
                    if interval == "off" {
                        None
                    } else {
                        Some(interval.parse()?)
                    },
                )?,
            };
            let mut lines = vec![
                "Direktori bawaan: ~/Downloads atau --watch/--isolate-dir pada unit layanan."
                    .to_string(),
            ];
            lines.extend(
                result
                    .watch
                    .iter()
                    .map(|p| format!("watch {}", host::safe(&p.to_string_lossy()))),
            );
            lines.extend(
                result
                    .exclude
                    .iter()
                    .map(|p| format!("exclude {}", host::safe(&p.to_string_lossy()))),
            );
            lines.push(match result.quick_hours {
                Some(h) => format!("quick-scan setiap {h} jam saat idle"),
                None => "quick-scan dimatikan".into(),
            });
            lines.extend(result.warnings);
            lines.push("Kolektor membaca perubahan dalam ≤15 detik; isolasi otomatis tetap hanya untuk --isolate-dir.".into());
            lines
        }
        Action::Logs => host::history(&host::state()?, "events.jsonl")?,
        Action::Monitor {
            mut watch,
            isolate_dir,
            exclude,
            daemon,
            yara_rules,
        } => {
            if watch.is_empty()
                && isolate_dir.is_empty()
                && let Some(home) = std::env::var_os("HOME")
            {
                watch.push(std::path::PathBuf::from(home).join("Downloads"));
            }
            let mut watch = watch
                .iter()
                .map(std::path::absolute)
                .collect::<std::io::Result<Vec<_>>>()?;
            let engine = if daemon {
                scan::Engine::Clamd
            } else {
                scan::Engine::Clamav
            };
            let state = host::state()?;
            let isolation = scan::Isolation::new(&state, &isolate_dir)?;
            watch.extend(isolation.roots());
            let exclude = exclude
                .iter()
                .map(std::path::absolute)
                .collect::<std::io::Result<Vec<_>>>()?;
            return service::run(
                &state,
                &watch,
                engine,
                yara_rules.as_deref(),
                &isolation,
                &exclude,
            );
        }
        Action::Audit => audit::render(&audit::run(&host::state()?)),
        Action::Integrity { action } => {
            let state = host::state()?;
            match action {
                Integrity::Baseline { replace, confirm } => {
                    if replace && !confirm {
                        anyhow::bail!("--replace memerlukan --confirm");
                    }
                    integrity::initialize(&state, replace)?
                }
                Integrity::Check => integrity::check(&state)?,
            }
        }
        Action::Scan {
            path,
            system,
            daemon,
            yara_rules,
        } => {
            let state = host::state()?;
            let path = if system {
                "/".into()
            } else {
                path.expect("CLI requires a path")
            };
            let engine = if daemon {
                scan::Engine::Clamd
            } else {
                scan::Engine::Clamav
            };
            match scan::scan(&state, &path, engine, yara_rules.as_deref()) {
                Ok(false) => return Ok(()),
                Ok(true) => std::process::exit(1),
                Err(error) => {
                    eprintln!("Scan failed: {error:#}");
                    std::process::exit(2);
                }
            }
        }
        Action::Quarantine { action } => {
            let state = host::state()?;
            match action {
                Quarantine::List => scan::list(&state)?,
                Quarantine::Restore {
                    id,
                    destination,
                    confirm: true,
                } => {
                    scan::restore(&state, &id, &destination)?;
                    vec![
                        "Restored a copy without executable permissions; quarantine retained."
                            .into(),
                    ]
                }
                Quarantine::Delete { id, confirm: true } => {
                    scan::delete(&state, &id)?;
                    vec!["Deleted the named quarantine copy.".into()]
                }
                _ => anyhow::bail!("explicit --confirm is required"),
            }
        }
        Action::Diagnose { previous } => {
            let mut lines = health::diagnose(previous)?;
            let state = host::state()?;
            lines.extend(health::pressure_diagnosis(&state, previous));
            if !previous {
                lines.extend(health::memory_diagnosis(&state));
            }
            lines
        }
    };
    println!("{}", lines.join("\n"));
    Ok(())
}
