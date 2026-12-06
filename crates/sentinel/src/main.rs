mod health;
mod host;
mod network;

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
