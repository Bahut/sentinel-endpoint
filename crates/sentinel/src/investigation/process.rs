//! Read-only process investigation through `/proc`.
//!
//! No ptrace, no memory reads, no signals, no command line (it routinely contains secrets) and no
//! environment. Every field is optional because processes exit, belong to other users, or hide
//! details; missing data is reported as a limitation instead of an error.
use super::model::TimelineEvent;
use super::normalize::NormEvent;
use crate::{host, scan};
use serde::Serialize;
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PARENTS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    pub comm: String,
    pub ppid: u32,
    pub start_ticks: u64,
}

/// Parse `/proc/<pid>/stat`. The command name may contain spaces and parentheses, so split on the
/// first `(` and the last `)`.
pub fn parse_stat(text: &str) -> Option<Stat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    Some(Stat {
        comm: host::safe(&text[open + 1..close]),
        ppid: rest.get(1)?.parse().ok()?,
        start_ticks: rest.get(19)?.parse().ok()?,
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct Parent {
    pub pid: u32,
    pub comm: String,
    pub exe: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub found: bool,
    pub comm: Option<String>,
    pub ppid: Option<u32>,
    pub start_epoch: Option<u64>,
    pub uid: Option<u32>,
    pub exe: Option<String>,
    pub exe_deleted: bool,
    pub exe_owner: Option<(u32, u32)>,
    pub exe_mode: Option<String>,
    pub exe_sha256: Option<String>,
    pub package: Option<String>,
    pub parents: Vec<Parent>,
    pub observations: Vec<TimelineEvent>,
    /// An observation named this PID but predates the process: the PID was reused.
    pub pid_reused: bool,
    pub limitations: Vec<String>,
}

fn read_stat(pid: u32) -> Option<Stat> {
    parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn boot_epoch() -> Option<u64> {
    fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
}

fn start_epoch(ticks: u64) -> Option<u64> {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (hz > 0).then(|| boot_epoch().map(|b| b + ticks / hz as u64))?
}

fn exe_of(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| host::safe(&p.to_string_lossy()))
}

/// Full inspection (hashes the executable, asks RPM for the owning package).
pub fn investigate(pid: u32, observed_at: Option<u64>, events: &[NormEvent]) -> ProcessInfo {
    investigate_with(pid, observed_at, events, true)
}

/// Inspect one process. `observed_at` is when an earlier observation named this PID (if any).
/// With `deep == false` the expensive steps (hashing, RPM query) are skipped, which keeps GUI page loads cheap.
pub fn investigate_with(
    pid: u32,
    observed_at: Option<u64>,
    events: &[NormEvent],
    deep: bool,
) -> ProcessInfo {
    let mut info = ProcessInfo {
        pid,
        ..Default::default()
    };
    let Some(stat) = read_stat(pid) else {
        info.limitations.push(format!("PID {pid} is not running (or /proc is not readable); only recorded observations are available."));
        info.observations = related(
            pid,
            None,
            events,
            &mut info.pid_reused,
            &mut info.limitations,
        );
        return info;
    };
    info.found = true;
    info.comm = Some(stat.comm.clone());
    info.ppid = Some(stat.ppid);
    info.start_epoch = start_epoch(stat.start_ticks);
    if info.start_epoch.is_none() {
        info.limitations
            .push("Process start time could not be derived.".into());
    }
    if let (Some(start), Some(seen)) = (info.start_epoch, observed_at)
        && start > seen + 2
    {
        info.pid_reused = true;
        info.limitations.push("This PID now belongs to a process that started after the observation; the observed process has exited and the PID was reused.".into());
    }
    info.uid = fs::metadata(format!("/proc/{pid}")).ok().map(|m| m.uid());
    match exe_of(pid) {
        Some(path) => {
            info.exe_deleted = path.ends_with(" (deleted)");
            let clean = path.strip_suffix(" (deleted)").unwrap_or(&path).to_owned();
            if let Ok(meta) = fs::metadata(format!("/proc/{pid}/exe")) {
                info.exe_owner = Some((meta.uid(), meta.gid()));
                info.exe_mode = Some(format!("{:o}", meta.mode() & 0o7777));
                if !deep {
                    info.limitations.push("Executable hash and package lookup were skipped in this overview; run `sentinel incidents investigate` for them.".into());
                } else if meta.len() <= MAX_HASH_BYTES {
                    info.exe_sha256 = hash_exe(pid, stat.start_ticks, meta.len(), &mut info.limitations);
                } else {
                    info.limitations.push("Executable is larger than the hashing limit; SHA-256 skipped.".into());
                }
            } else {
                info.limitations.push("Executable metadata is not readable (permission or process ended).".into());
            }
            if deep && !info.exe_deleted && clean.starts_with('/') {
                info.package = host::text("/usr/bin/rpm", &["-qf", "--queryformat", "%{NAME}-%{VERSION}-%{RELEASE}\n", "--", &clean], 2)
                    .ok()
                    .and_then(|t| t.lines().next().map(host::safe))
                    .filter(|l| !l.is_empty());
            }
            info.exe = Some(clean);
        }
        None => info.limitations.push("Executable path is not readable (other user's process, kernel thread or process ended).".into()),
    }
    let mut next = stat.ppid;
    while info.parents.len() < MAX_PARENTS && next > 1 {
        let Some(parent) = read_stat(next) else { break };
        info.parents.push(Parent {
            pid: next,
            comm: parent.comm.clone(),
            exe: exe_of(next).map(|e| e.strip_suffix(" (deleted)").unwrap_or(&e).to_owned()),
        });
        next = parent.ppid;
    }
    info.limitations.push("Command line and environment are intentionally not collected (they often contain secrets).".into());
    info.observations = related(
        pid,
        info.start_epoch,
        events,
        &mut info.pid_reused,
        &mut info.limitations,
    );
    info
}

fn hash_exe(pid: u32, ticks: u64, len: u64, limitations: &mut Vec<String>) -> Option<String> {
    let file = match fs::File::open(format!("/proc/{pid}/exe")) {
        Ok(f) => f,
        Err(_) => {
            limitations.push("Executable could not be opened for hashing (permission).".into());
            return None;
        }
    };
    let digest = scan::hash(&mut file.take(len.min(MAX_HASH_BYTES) + 1)).ok()?;
    if read_stat(pid).map(|s| s.start_ticks) != Some(ticks) {
        limitations.push(
            "The process changed while it was being inspected; the hash was discarded.".into(),
        );
        return None;
    }
    Some(digest)
}

/// Recorded observations that name this PID. Observations from before the process started belong
/// to an earlier holder of the PID and are excluded.
fn related(
    pid: u32,
    start: Option<u64>,
    events: &[NormEvent],
    reused: &mut bool,
    limitations: &mut Vec<String>,
) -> Vec<TimelineEvent> {
    let mut out = Vec::new();
    let mut excluded = 0;
    for event in events.iter().filter(|e| e.entities.pid == Some(pid)) {
        if let (Some(start), Some(ts)) = (start, event.ts)
            && ts + 2 < start
        {
            excluded += 1;
            continue;
        }
        out.push(TimelineEvent {
            id: event.id.clone(),
            ts: event.ts,
            source: event.source,
            category: event.category.clone(),
            severity: event.severity,
            confidence: event.confidence,
            summary: event.summary.clone(),
            flags: event.flags.iter().map(|f| (*f).to_owned()).collect(),
            why: "names this PID".into(),
        });
        if out.len() >= 50 {
            break;
        }
    }
    if excluded > 0 {
        *reused = true;
        limitations.push(format!("{excluded} recorded observation(s) named this PID before the current process started and were excluded (PID reuse)."));
    }
    out.sort_by_key(|e| e.ts);
    out
}

/// Only for tests and callers that already hold a path: true when `path` exists as a process directory.
pub fn is_running(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::model::{Confidence, Severity, Source};
    use crate::investigation::normalize::Entities;

    #[test]
    fn stat_parsing_survives_spaces_and_parentheses_in_the_command_name() {
        let line = "123 (my (weird) name) S 45 123 123 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 100 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        let stat = parse_stat(line).unwrap();
        assert_eq!(
            (stat.comm.as_str(), stat.ppid, stat.start_ticks),
            ("my (weird) name", 45, 98765)
        );
        assert_eq!(parse_stat("garbage"), None);
        assert_eq!(parse_stat("1 (x) S"), None);
    }

    #[test]
    fn current_process_is_described_without_reading_commandline_or_environment() {
        let me = std::process::id();
        let info = investigate(me, None, &[]);
        assert!(info.found && info.exe.is_some() && info.uid == Some(host::uid()));
        assert_eq!(info.exe_sha256.as_ref().map(String::len), Some(64));
        assert!(
            info.limitations
                .iter()
                .any(|l| l.contains("Command line and environment"))
        );
        assert!(!info.pid_reused && !info.parents.is_empty());
    }

    #[test]
    fn missing_pids_report_a_limitation_instead_of_failing() {
        let info = investigate(4_000_000, None, &[]);
        assert!(!info.found && info.limitations[0].contains("not running"));
    }

    #[test]
    fn observations_older_than_the_process_are_excluded_as_pid_reuse() {
        let me = std::process::id();
        let start = start_epoch(read_stat(me).unwrap().start_ticks).unwrap();
        let ev = |id: &str, ts: u64| NormEvent {
            id: id.into(),
            ts: Some(ts),
            source: Source::Process,
            category: "incident".into(),
            severity: Severity::Medium,
            confidence: Confidence::Signal,
            summary: id.into(),
            entities: Entities {
                pid: Some(me),
                ..Default::default()
            },
            flags: vec![],
        };
        let info = investigate(
            me,
            Some(start.saturating_sub(500)),
            &[ev("old", start.saturating_sub(500)), ev("new", start + 1)],
        );
        assert_eq!(
            info.observations
                .iter()
                .map(|e| e.id.as_str())
                .collect::<Vec<_>>(),
            ["new"]
        );
        assert!(
            info.pid_reused,
            "an observation from before the process started proves the PID was reused"
        );
    }
}
