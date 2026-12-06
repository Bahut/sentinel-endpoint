use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn safe(text: &str) -> String {
    text.chars()
        .take(4096)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

pub struct Output {
    pub status: ExitStatus,
    pub bytes: Vec<u8>,
}

pub fn command(program: &str, args: &[&str], seconds: u32) -> Result<Output> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--kill-after=2s", "--", &seconds.to_string(), program])
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .context("missing command output")?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes);
    let status = child.wait()?;
    read?;
    if bytes.len() as u64 > LIMIT || matches!(status.code(), Some(124 | 137)) {
        bail!("{program} exceeded its output or time limit");
    }
    Ok(Output { status, bytes })
}

pub fn text(program: &str, args: &[&str], seconds: u32) -> Result<String> {
    let output = command(program, args, seconds)?;
    if !output.status.success() {
        bail!("{program} failed ({})", output.status);
    }
    Ok(String::from_utf8_lossy(&output.bytes).into_owned())
}

pub fn uid() -> u32 {
    // getuid reads the real process identity without changing it.
    unsafe { libc::getuid() }
}

pub fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o077 != 0 {
        bail!(
            "{} must be a real directory owned by this user with mode 0700",
            path.display()
        );
    }
    Ok(())
}

pub fn state() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|path| Path::new(path).is_absolute())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .context("HOME is unset")?;
    fs::create_dir_all(&base)?;
    let path = base.join("sentinel");
    private_dir(&path)?;
    Ok(path)
}

pub fn private_file(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        bail!("unsafe state file: {}", path.display());
    }
    Ok(file)
}

pub fn lock(file: &fs::File, nonblocking: bool) -> Result<()> {
    use std::os::fd::AsRawFd;
    let operation = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
    // The lock lives as long as the caller keeps this descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub fn record(state: &Path, file: &str, value: serde_json::Value) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let gate = private_file(&state.join(format!("{file}.lock")))?;
    lock(&gate, false)?;
    let path = state.join(file);
    let mut new_segment = !path.try_exists()?;
    let mut out = private_file(&path)?;
    if out.metadata()?.len() >= 1024 * 1024 {
        if file == "events.jsonl" {
            let archive = state.join("events-archive");
            private_dir(&archive)?;
            let segment = tempfile::Builder::new()
                .prefix(&format!("{}-", now()))
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(&archive)?;
            let retained = segment.keep();
            fs::rename(&path, retained.join("events.jsonl"))?;
            fs::File::open(&retained)?.sync_all()?;
            fs::File::open(&archive)?.sync_all()?;
        } else {
            fs::rename(&path, path.with_extension("previous.jsonl"))?;
        }
        out = private_file(&path)?;
        new_segment = true;
    }
    out.seek(SeekFrom::End(0))?;
    writeln!(out, "{value}")?;
    out.sync_data()?;
    if new_segment {
        fs::File::open(state)?.sync_all()?;
    }
    Ok(())
}

pub fn history(state: &Path, file: &str) -> Result<Vec<String>> {
    Ok(history_raw(state, file)?
        .iter()
        .map(|line| safe(line))
        .collect())
}

pub fn history_raw(state: &Path, file: &str) -> Result<Vec<String>> {
    let gate = private_file(&state.join(format!("{file}.lock")))?;
    lock(&gate, false)?;
    let mut lines = std::collections::VecDeque::with_capacity(40);
    let path = state.join(file);
    let previous = if file == "events.jsonl" {
        fs::read_dir(state.join("events-archive"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let segment = entry.path().join("events.jsonl");
                Some((
                    fs::symlink_metadata(&segment).ok()?.modified().ok()?,
                    segment,
                ))
            })
            .max_by_key(|(time, _)| *time)
            .map(|(_, segment)| segment)
    } else {
        None
    };
    for segment in [
        previous.unwrap_or_else(|| path.with_extension("previous.jsonl")),
        path,
    ] {
        if segment.try_exists()? {
            for line in BufReader::new(private_file(&segment)?.take(2 * 1024 * 1024)).lines() {
                if lines.len() == 40 {
                    lines.pop_front();
                }
                lines.push_back(line?);
            }
        }
    }
    Ok(lines.into_iter().collect())
}

#[derive(Deserialize)]
pub struct JournalEntry {
    #[serde(rename = "MESSAGE", default)]
    pub message: serde_json::Value,
    #[serde(rename = "__REALTIME_TIMESTAMP", default)]
    pub timestamp: String,
}

pub fn journal(args: &[&str]) -> Result<Vec<JournalEntry>> {
    let mut options = vec!["--quiet", "--no-pager", "--output=json", "--lines=350"];
    options.extend_from_slice(args);
    let output = text("/usr/bin/journalctl", &options, 6)?;
    output
        .lines()
        .map(|line| serde_json::from_str(line).map_err(Into::into))
        .collect()
}

pub fn journal_time(entry: &JournalEntry) -> String {
    entry
        .timestamp
        .parse::<u64>()
        .map(|micros| format!("epoch {}", micros / 1_000_000))
        .unwrap_or_else(|_| "time unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_preserves_security_history_and_keeps_current_log_readable() {
        let work = tempfile::tempdir().unwrap();
        let state = work.path();
        let old = serde_json::json!({"before": "x".repeat(1024 * 1024)});
        record(state, "events.jsonl", old.clone()).unwrap();
        record(state, "events.jsonl", serde_json::json!({"after": true})).unwrap();
        let archive = fs::read_dir(state.join("events-archive"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let stored: serde_json::Value =
            serde_json::from_reader(fs::File::open(archive.path().join("events.jsonl")).unwrap())
                .unwrap();
        assert_eq!(stored, old);
        assert!(
            history(state, "events.jsonl")
                .unwrap()
                .last()
                .unwrap()
                .contains("after")
        );
    }
}
