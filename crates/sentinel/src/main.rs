mod health;
mod host;
mod network;
mod privacy;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(version, about = "SENTINEL local endpoint security")]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    Status,
    Health,
    Processes,
    Network,
    Privacy {
        #[arg(long)]
        watch: bool,
    },
    Sample,
    Logs,
    Diagnose {
        #[arg(long)]
        previous: bool,
    },
}

fn main() -> Result<()> {
    let lines = match Cli::parse().command {
        Action::Status => vec![
            format!("SENTINEL {}", env!("CARGO_PKG_VERSION")),
            "Local observation tools; no privileged protection is enabled by this command.".into(),
        ],
        Action::Health => health::report(),
        Action::Processes => health::processes(),
        Action::Network => network::report()?,
        Action::Privacy { watch: false } => privacy::report(&host::state()?)?,
        Action::Privacy { watch: true } => {
            let state = host::state()?;
            let mut previous = Default::default();
            loop {
                privacy::alert(&state, &mut previous)?;
                std::thread::sleep(std::time::Duration::from_secs(15));
            }
        }
        Action::Sample => {
            host::record(&host::state()?, "telemetry.jsonl", health::snapshot())?;
            vec!["Recorded one local health sample.".into()]
        }
        Action::Logs => host::history(&host::state()?, "events.jsonl")?,
        Action::Diagnose { previous } => health::diagnose(previous)?,
    };
    println!("{}", lines.join("\n"));
    Ok(())
}
