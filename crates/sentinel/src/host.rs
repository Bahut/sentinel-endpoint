use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    ffi::CString,
    fs,
    io::{self, BufRead, BufReader, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn open_at(dir: i32, path: &Path, flags: i32, mode: u32) -> io::Result<fs::File> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())?;
    // open_how ABI: flags, mode, RESOLVE_NO_SYMLINKS (includes magic links).
    let how = [(flags | libc::O_CLOEXEC) as u64, u64::from(mode), 0x04];
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            c_path.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    if fd >= 0 {
        return Ok(unsafe { fs::File::from_raw_fd(fd as i32) });
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOSYS) {
        // systemd (RestrictSUIDSGID, implied by DynamicUser) blocks openat2 with ENOSYS.
        return open_nofollow_walk(dir, path, flags, mode).map_err(|e| {
            io::Error::new(e.kind(), format!("openat {}: {e}", path.to_string_lossy()))
        });
    }
    Err(io::Error::new(
        error.kind(),
        format!("openat2 {}: {error}", path.to_string_lossy()),
    ))
}

/// Setara RESOLVE_NO_SYMLINKS: setiap komponen dibuka dengan O_NOFOLLOW; ".." ditolak.
fn open_nofollow_walk(dir: i32, path: &Path, flags: i32, mode: u32) -> io::Result<fs::File> {
    use std::path::Component;
    if path.as_os_str().is_empty() {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    let parts: Vec<_> = path.components().collect();
    let mut current = if path.is_absolute() {
        fs::File::open("/")?
    } else if dir == libc::AT_FDCWD {
        fs::File::open(".")?
    } else {
        let fd = unsafe { libc::fcntl(dir, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { fs::File::from_raw_fd(fd) }
    };
    let names: Vec<_> = parts
        .iter()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(Ok(*n)),
            Component::CurDir | Component::RootDir => None,
            _ => Some(Err(io::Error::from_raw_os_error(libc::EXDEV))),
        })
        .collect::<io::Result<_>>()?;
    let step = |from: &fs::File, name: &std::ffi::OsStr, f: i32, m: u32| -> io::Result<fs::File> {
        let c = CString::new(name.as_encoded_bytes())?;
        let fd = unsafe {
            libc::openat(
                from.as_raw_fd(),
                c.as_ptr(),
                f | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                m,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    };
    let (last, parents) = names
        .split_last()
        .map_or((std::ffi::OsStr::new("."), &[][..]), |(last, parents)| {
            (*last, parents)
        });
    for name in parents {
        current = step(&current, name, libc::O_PATH | libc::O_DIRECTORY, 0)?;
    }
    let directory = path.as_os_str().as_encoded_bytes().ends_with(b"/");
    let file = step(
        &current,
        last,
        flags | if directory { libc::O_DIRECTORY } else { 0 },
        mode,
    )?;
    // O_PATH|O_NOFOLLOW membuka symlink itu sendiri; tolak seperti RESOLVE_NO_SYMLINKS.
    if file.metadata()?.file_type().is_symlink() && flags & libc::O_PATH != 0 {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    Ok(file)
}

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
    let base = fs::canonicalize(base)?;
    let metadata = fs::metadata(&base)?;
    if metadata.uid() != uid() || metadata.mode() & 0o022 != 0 {
        bail!("state base must be owned by the current user and not writable by other accounts");
    }
    let path = base.join("sentinel");
    private_dir(&path)?;
    Ok(path)
}

pub fn private_file(path: &Path) -> Result<fs::File> {
    private_file_at(libc::AT_FDCWD, path)
}

pub fn private_file_at(dir: i32, path: &Path) -> Result<fs::File> {
    let reopen = |handle: fs::File| -> Result<fs::File> {
        validate_private_file(&handle, path)?;
        // Only the already validated regular inode can be opened for I/O.
        Ok(fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?)
    };
    let file = match open_at(dir, path, libc::O_PATH, 0) {
        Ok(handle) => reopen(handle)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match open_at(
                dir,
                path,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    reopen(open_at(dir, path, libc::O_PATH, 0)?)?
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    };
    validate_private_file(&file, path)?;
    Ok(file)
}

fn validate_private_file(file: &fs::File, path: &Path) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        bail!("unsafe state file: {}", path.display());
    }
    Ok(())
}

fn flock_once(file: &fs::File, nonblocking: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let operation = libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 };
    // The lock lives as long as the caller keeps this descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Satu percobaan tanpa menunggu: untuk probe "apakah proses lain memegang kunci".
pub fn lock_probe(file: &fs::File) -> Result<()> {
    Ok(flock_once(file, true)?)
}

/// Non-blocking dengan jendela retry singkat. `fork`/spawn dari thread lain menyalin descriptor yang
/// terkunci sampai `exec` (O_CLOEXEC), sehingga kunci yang baru dilepas bisa tampak dipegang selama
/// beberapa milidetik; kontensi nyata (pemindaian lain) bertahan lebih lama dan tetap dilaporkan.
pub fn lock(file: &fs::File, nonblocking: bool) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    loop {
        match flock_once(file, nonblocking) {
            Ok(()) => return Ok(()),
            Err(error)
                if nonblocking
                    && error.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(error) => return Err(error.into()),
        }
    }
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
    if out.seek(SeekFrom::End(0))? != 0 {
        let mut last = [0];
        out.seek(SeekFrom::End(-1))?;
        out.read_exact(&mut last)?;
        if last[0] != b'\n' {
            writeln!(out)?;
        }
    }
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
    history_tail(state, file, 40)
}

/// Baris terakhir dari segmen sekarang dan sebelumnya (maksimal `limit`).
pub fn history_tail(state: &Path, file: &str, limit: usize) -> Result<Vec<String>> {
    let limit = limit.min(4096);
    if limit == 0 {
        return Ok(Vec::new());
    }
    let gate = private_file(&state.join(format!("{file}.lock")))?;
    lock(&gate, false)?;
    let mut lines = std::collections::VecDeque::with_capacity(limit);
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
            for line in BufReader::new(private_file(&segment)?.take(2 * 1024 * 1024)).split(b'\n') {
                let Ok(line) = String::from_utf8(line?) else {
                    continue;
                };
                if lines.len() >= limit {
                    lines.pop_front();
                }
                lines.push_back(line);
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
    let raw = command("/usr/bin/journalctl", &options, 6)?;
    // journalctl --grep keluar dengan 1 bila tidak ada yang cocok: itu hasil kosong, bukan kegagalan.
    if raw.status.code() == Some(1) && raw.bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.status.success() {
        bail!("journalctl failed ({})", raw.status);
    }
    let output = String::from_utf8_lossy(&raw.bytes).into_owned();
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
    fn telemetry_storage_stays_bounded_and_the_tail_is_the_newest_data() {
        let work = tempfile::tempdir().unwrap();
        for n in 0..3500 {
            record(
                work.path(),
                "telemetry.jsonl",
                serde_json::json!({"n": n, "pad": "x".repeat(900)}),
            )
            .unwrap();
        }
        let size = |name: &str| fs::metadata(work.path().join(name)).map_or(0, |m| m.len());
        assert!(
            size("telemetry.jsonl") + size("telemetry.previous.jsonl") <= 2 * 1024 * 1024 + 4096
        );
        assert!(!work.path().join("events-archive").exists());
        let tail = history_tail(work.path(), "telemetry.jsonl", 3).unwrap();
        assert!(tail.last().unwrap().contains("\"n\":3499"));
        assert_eq!(tail.len(), 3);
    }

    #[test]
    fn nofollow_walk_matches_openat2_symlink_policy() {
        let work = tempfile::tempdir().unwrap();
        let real = work.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink(&real, work.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(real.join("f"), real.join("link")).unwrap();
        let open = |p: &Path| open_nofollow_walk(libc::AT_FDCWD, p, libc::O_PATH, 0);
        assert!(open(&real.join("f")).is_ok());
        assert!(open(&work.path().join("alias/f")).is_err());
        assert!(open(&real.join("link")).is_err());
        assert!(
            open_nofollow_walk(libc::AT_FDCWD, &real.join("../real/f"), libc::O_PATH, 0).is_err()
        );
    }

    #[test]
    fn private_state_rejects_symlink_ancestors_and_hard_links() {
        let work = tempfile::tempdir().unwrap();
        let folder = work.path().join("owned");
        private_dir(&folder).unwrap();
        let file = folder.join("state");
        private_file(&file).unwrap();
        let alias = work.path().join("alias");
        std::os::unix::fs::symlink(&folder, &alias).unwrap();
        assert!(private_file(&alias.join("state")).is_err());
        fs::hard_link(&file, folder.join("hardlink")).unwrap();
        assert!(private_file(&file).is_err());
    }

    #[test]
    fn a_torn_log_record_does_not_corrupt_the_next_event() {
        use std::io::Write;
        let work = tempfile::tempdir().unwrap();
        write!(
            private_file(&work.path().join("events.jsonl")).unwrap(),
            "{{\"partial\""
        )
        .unwrap();
        record(
            work.path(),
            "events.jsonl",
            serde_json::json!({"recovered": true}),
        )
        .unwrap();
        let lines = history_raw(work.path(), "events.jsonl").unwrap();
        assert_eq!(lines[0], "{\"partial\"");
        assert_eq!(lines[1], r#"{"recovered":true}"#);
    }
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

    #[test]
    fn state_lock_descriptors_are_cloexec_and_real_contention_is_still_reported() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scan.lock");
        let first = private_file(&path).unwrap();
        let flags = unsafe { libc::fcntl(first.as_raw_fd(), libc::F_GETFD) };
        assert!(
            flags >= 0 && flags & libc::FD_CLOEXEC != 0,
            "kunci tidak boleh bocor ke proses anak"
        );
        lock(&first, true).unwrap();
        let second = private_file(&path).unwrap();
        let started = std::time::Instant::now();
        let error = lock(&second, true).unwrap_err();
        assert!(
            error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "retry harus terbatas"
        );
        assert!(
            lock_probe(&second).is_err(),
            "probe satu percobaan tidak menunggu"
        );
        drop(first);
        lock(&second, true).unwrap();
    }

    #[test]
    fn nonblocking_lock_waits_out_a_short_hold_by_another_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("scan.lock");
        let holder = private_file(&path).unwrap();
        lock(&holder, true).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(holder);
        });
        lock(&private_file(&path).unwrap(), true).unwrap();
        release.join().unwrap();
    }
}
