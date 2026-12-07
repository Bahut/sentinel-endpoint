use anyhow::Result;
use clap::{Parser, Subcommand};
use sentinel::{
    audit, config, dashboard, diagnosis, health, host, incidents, integrity, network, privacy,
    scan, service, status,
};

#[derive(Parser)]
#[command(version, about = "SENTINEL local endpoint security")]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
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
    Report {
        #[arg(long)]
        previous: bool,
    },
    Logs,
    Incidents,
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
        Action::Report { previous } => diagnosis::report(&host::state()?, previous),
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
        Action::Incidents => incidents::report(&host::state()?)?,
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
