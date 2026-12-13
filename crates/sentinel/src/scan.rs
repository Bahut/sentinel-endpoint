use crate::host;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File, Metadata},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 20_000;
const MAX_VAULT: u64 = 512 * 1024 * 1024;
const CLAMD_CONFIG: &str = "/etc/clamd.d/scan.conf";

fn local_clamd_only() -> Result<()> {
    let path = Path::new(CLAMD_CONFIG);
    let file = open_regular(path, 128 * 1024)?;
    let md = file.metadata()?;
    if md.uid() != 0 || md.mode() & 0o022 != 0 {
        bail!("clamd configuration must be owned by root and not group/world writable");
    }
    let mut config = String::new();
    file.take(128 * 1024 + 1).read_to_string(&mut config)?;
    let mut local = false;
    for line in config.lines() {
        let Some((key, value)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        if key == "TCPSocket" {
            bail!("SENTINEL requires a Unix-only clamd configuration");
        }
        if key == "LocalSocket" {
            local = Path::new(value.trim()).is_absolute();
        }
    }
    if !local {
        bail!("clamd LocalSocket is not configured");
    }
    Ok(())
}

fn open_path(path: &Path, flags: i32) -> Result<File> {
    open_at(libc::AT_FDCWD, path, flags)
}

fn open_at(dir: i32, path: &Path, flags: i32) -> Result<File> {
    Ok(host::open_at(dir, path, flags, 0)?)
}

pub fn open_regular(path: &Path, limit: u64) -> Result<File> {
    open_regular_at(libc::AT_FDCWD, path, limit)
}

fn open_regular_at(dir: i32, path: &Path, limit: u64) -> Result<File> {
    let handle = open_at(dir, path, libc::O_PATH)?;
    let metadata = handle.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        bail!("not a regular file within the {limit}-byte limit");
    }
    Ok(File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?)
}

pub fn hash(input: &mut impl Read) -> Result<String> {
    let mut digest = Sha256::new();
    io::copy(input, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

#[derive(Clone, Copy, Debug)]
pub enum Engine {
    Clamav,
    Clamd,
}

impl Engine {
    fn program(self) -> &'static str {
        match self {
            Self::Clamav => "/usr/bin/clamscan",
            Self::Clamd => "/usr/bin/clamdscan",
        }
    }

    pub fn probe(self) -> Result<String> {
        let version = match self {
            Self::Clamav => host::text(self.program(), &["--version"], 4)?,
            Self::Clamd => {
                local_clamd_only()?;
                let config = "--config-file=/etc/clamd.d/scan.conf";
                let pong = host::text(self.program(), &[config, "--ping=1"], 4)?;
                if pong.trim() != "PONG" {
                    bail!("clamd did not acknowledge the probe");
                }
                host::text(self.program(), &[config, "--version"], 4)?
            }
        };
        if version
            .trim()
            .split('/')
            .nth(1)
            .and_then(|number| number.parse::<u32>().ok())
            .is_none()
        {
            bail!("ClamAV did not report a loaded signature database");
        }
        Ok(host::safe(version.trim()))
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Evidence {
    timestamp_epoch: u64,
    source_display: String,
    sha256: String,
    bytes: u64,
    signature: String,
    scanner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original: Option<Original>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Original {
    path_bytes: Vec<u8>,
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    atime: (i64, i64),
}

impl Original {
    fn new(path: &Path, md: &Metadata) -> Self {
        Self {
            path_bytes: path.as_os_str().as_encoded_bytes().to_vec(),
            device: md.dev(),
            inode: md.ino(),
            uid: md.uid(),
            gid: md.gid(),
            mode: md.mode(),
            links: md.nlink(),
            mtime: (md.mtime(), md.mtime_nsec()),
            ctime: (md.ctime(), md.ctime_nsec()),
            atime: (md.atime(), md.atime_nsec()),
        }
    }

    fn matches(&self, md: &Metadata) -> bool {
        md.is_file()
            && (
                md.dev(),
                md.ino(),
                md.uid(),
                md.gid(),
                md.mode(),
                md.nlink(),
            ) == (
                self.device,
                self.inode,
                self.uid,
                self.gid,
                self.mode,
                self.links,
            )
            && (md.mtime(), md.mtime_nsec()) == self.mtime
    }
}

#[derive(Default)]
pub struct Isolation(Vec<(PathBuf, File)>);

impl Isolation {
    pub fn new(state: &Path, paths: &[PathBuf]) -> Result<Self> {
        if paths.is_empty() {
            return Ok(Self::default());
        }
        let home = fs::canonicalize(std::env::var_os("HOME").context("HOME is unset")?)?;
        Self::validate(state, paths, &home)
    }

    fn validate(state: &Path, paths: &[PathBuf], home: &Path) -> Result<Self> {
        if host::uid() == 0 || unsafe { libc::geteuid() } != host::uid() {
            bail!("automatic isolation must run as an unprivileged desktop user");
        }
        let home_md = open_path(home, libc::O_PATH | libc::O_DIRECTORY)?.metadata()?;
        if home_md.uid() != host::uid() || home_md.mode() & 0o022 != 0 {
            bail!("isolation requires a user-owned home without group or world write access");
        }
        let state = fs::canonicalize(state)?;
        let mut roots = Vec::new();
        for path in paths {
            let path = std::path::absolute(path)?;
            let dir = open_path(&path, libc::O_RDONLY | libc::O_DIRECTORY)?;
            let path = fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
            let relative = path
                .strip_prefix(home)
                .context("isolation directory must be under HOME")?;
            let md = dir.metadata()?;
            if relative.as_os_str().is_empty()
                || path.starts_with(&state)
                || state.starts_with(&path)
                || relative
                    .components()
                    .any(|part| part.as_os_str().as_encoded_bytes().starts_with(b"."))
                || md.uid() != host::uid()
                || md.mode() & 0o022 != 0
            {
                bail!(
                    "isolation requires a non-hidden, user-owned, non-shared directory below HOME"
                );
            }
            for ancestor in path
                .ancestors()
                .skip(1)
                .take_while(|parent| *parent != home)
            {
                let md = open_path(ancestor, libc::O_PATH | libc::O_DIRECTORY)?.metadata()?;
                if md.uid() != host::uid() || md.mode() & 0o022 != 0 {
                    bail!("isolation directory has an unsafe ancestor");
                }
            }
            roots.push((path, dir));
        }
        Ok(Self(roots))
    }

    /// Isolation roots on a different filesystem than the state directory. `renameat2` cannot move across filesystems,
    /// so isolation there always fails with EXDEV (the original stays in place; only the protected copy is made).
    pub fn cross_device_roots(&self, state: &Path) -> Vec<PathBuf> {
        let Ok(state_dev) = fs::metadata(state).map(|md| md.dev()) else {
            return Vec::new();
        };
        self.0
            .iter()
            .filter(|(_, dir)| dir.metadata().is_ok_and(|md| md.dev() != state_dev))
            .map(|(path, _)| path.clone())
            .collect()
    }

    pub fn roots(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.0.iter().map(|(path, _)| path.clone())
    }

    fn capture(&self, state: &Path, path: &Path, id: &str, evidence: &Evidence) -> Result<bool> {
        let Some((parent, dir)) = self
            .0
            .iter()
            .find(|(root, _)| Some(root.as_path()) == path.parent())
        else {
            return Ok(false);
        };
        let source = evidence
            .original
            .as_ref()
            .context("missing original metadata")?;
        if source.uid != host::uid() || source.links != 1 || source.mode & 0o6000 != 0 {
            bail!("isolation refused for an unsafe owner, link count, or mode");
        }
        if fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))? != *parent {
            bail!("isolation directory moved since registration");
        }
        let entry = entry_path(state, id)?;
        let target = open_path(&entry, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let target_fd = PathBuf::from(format!("/proc/self/fd/{}", target.as_raw_fd()));
        let name = Path::new(path.file_name().context("missing source name")?);
        let current = open_at(dir.as_raw_fd(), name, libc::O_PATH)?.metadata()?;
        if !source.matches(&current) || (current.ctime(), current.ctime_nsec()) != source.ctime {
            bail!("source changed after scanning");
        }
        if !verified(&entry.join("sample"), evidence)? {
            bail!("protected copy failed hash verification");
        }
        if vault_usage(&vault(state)?)?
            .0
            .saturating_add(evidence.bytes)
            > MAX_VAULT
        {
            bail!("insufficient vault capacity to retain the original inode");
        }
        let moved = Path::new("original");
        host::record(
            state,
            "events.jsonl",
            serde_json::json!({
                "timestamp_epoch": host::now(), "category": "isolation_requested", "id": id
            }),
        )?;
        rename_noreplace(dir, name, &target, moved)?;
        let result = (|| -> Result<()> {
            let moved_handle = open_at(target.as_raw_fd(), moved, libc::O_PATH)?;
            if !source.matches(&moved_handle.metadata()?) {
                bail!("captured name no longer refers to the scanned inode");
            }
            let mut input = File::open(format!("/proc/self/fd/{}", moved_handle.as_raw_fd()))?;
            if !verified_file(&mut input, evidence)? || !source.matches(&input.metadata()?) {
                bail!("captured file no longer matches the scanned bytes");
            }
            // Preserve both names durably until explicit quarantine deletion.
            target.sync_all()?;
            dir.sync_all()?;
            let marker = host::private_file_at(target.as_raw_fd(), Path::new("isolated"))?;
            marker.sync_all()?;
            target.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result {
            if !target_fd.join("isolated").exists() {
                rename_noreplace(&target, moved, dir, name).with_context(|| {
                    format!("{error:#}; rollback blocked; original retained in {id}/original")
                })?;
                target.sync_all()?;
                dir.sync_all()?;
            }
            return Err(error);
        }
        Ok(true)
    }
}

fn rename_noreplace(old_dir: &File, old: &Path, new_dir: &File, new: &Path) -> Result<()> {
    let old = CString::new(old.as_os_str().as_encoded_bytes())?;
    let new = CString::new(new.as_os_str().as_encoded_bytes())?;
    let result = unsafe {
        libc::renameat2(
            old_dir.as_raw_fd(),
            old.as_ptr(),
            new_dir.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn verified_file(file: &mut File, evidence: &Evidence) -> Result<bool> {
    Ok(file.metadata()?.len() == evidence.bytes
        && hash(&mut file.take(MAX_FILE + 1))? == evidence.sha256)
}

fn verified(path: &Path, evidence: &Evidence) -> Result<bool> {
    verified_file(&mut open_regular(path, MAX_FILE)?, evidence)
}

fn allowlisted(state: &Path, digest: &str) -> Result<bool> {
    let path = state.join("allow-sha256.txt");
    if !path.try_exists()? {
        return Ok(false);
    }
    let mut text = String::new();
    host::private_file(&path)?
        .take(65_537)
        .read_to_string(&mut text)?;
    if text.len() > 65_536 {
        bail!("allow-sha256.txt exceeds 64 KiB");
    }
    let mut matched = false;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        if line.len() != 64 || !line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("allow-sha256.txt must contain complete SHA-256 digests");
        }
        matched |= line.eq_ignore_ascii_case(digest);
    }
    Ok(matched)
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Clean,
    Signature(String),
}

fn verdict(code: Option<i32>, output: &str) -> Result<Verdict> {
    match code {
        Some(0) => Ok(Verdict::Clean),
        Some(1) => {
            let signature = output
                .lines()
                .find_map(|line| {
                    line.strip_suffix(" FOUND")?
                        .split_once(": ")
                        .map(|(_, signature)| signature)
                })
                .context("scanner detected a match but provided no usable signature")?;
            if signature.is_empty() {
                bail!("empty signature");
            }
            Ok(Verdict::Signature(host::safe(signature)))
        }
        _ => bail!("scanner error (exit {code:?}); no clean verdict"),
    }
}

fn scan_one(
    state: &Path,
    path: &Path,
    engine: Engine,
    rules: Option<&Path>,
    isolation: &Isolation,
) -> Result<String> {
    let display = host::safe(&path.to_string_lossy());
    let mut source = open_regular(path, MAX_FILE)?;
    let before = source.metadata()?;
    let mut stage = tempfile::NamedTempFile::new_in(state)?;
    let bytes = io::copy(&mut (&mut source).take(MAX_FILE + 1), &mut stage)?;
    let after = source.metadata()?;
    if bytes > MAX_FILE
        || bytes != before.len()
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        bail!("source changed during read or exceeded the scan limit");
    }
    let staged_path = stage.path().to_str().context("state path is not UTF-8")?;
    let options = match engine {
        Engine::Clamav => vec![
            "--no-summary",
            "--allmatch=no",
            "--alert-exceeds-max=yes",
            "--",
            staged_path,
        ],
        Engine::Clamd => {
            local_clamd_only()?;
            // SELinux can reject SCM_RIGHTS from the desktop domain; stream to the local socket.
            vec![
                "--stream",
                "--config-file=/etc/clamd.d/scan.conf",
                "--no-summary",
                "--",
                staged_path,
            ]
        }
    };
    let output = host::command(engine.program(), &options, 45)?;
    let verdict = verdict(
        output.status.code(),
        &String::from_utf8_lossy(&output.bytes),
    )?;
    if let Verdict::Signature(signature) = verdict {
        let mut staged = stage.reopen()?;
        let evidence = Evidence {
            timestamp_epoch: host::now(),
            source_display: display.clone(),
            sha256: hash(&mut staged)?,
            bytes,
            signature: signature.clone(),
            scanner: engine.program().into(),
            original: Some(Original::new(path, &before)),
        };
        let allowed = allowlisted(state, &evidence.sha256)?;
        let entry =
            if allowed || signature.starts_with("Heuristics.") || signature.starts_with("PUA.") {
                None
            } else {
                Some(save(state, stage, &evidence)?)
            };
        let id = entry.as_ref().map(|(id, _)| id);
        let mut isolated = false;
        let mut error = None;
        if let Some(id) = id {
            match isolation.capture(state, path, id, &evidence) {
                Ok(done) => isolated = done,
                Err(problem) => error = Some(format!("{problem:#}")),
            }
        }
        if entry.as_ref().is_none_or(|(_, fresh)| *fresh) || isolated {
            host::record(
                state,
                "events.jsonl",
                serde_json::json!({
                    "category": "antivirus_signature", "evidence": evidence, "quarantine_copy": id,
                    "isolated": isolated, "isolation_error": error, "allowlisted": allowed
                }),
            )?;
        }
        let disposition = id
            .map(|id| {
                if isolated {
                    format!("isolated in {id}")
                } else if let Some(error) = error {
                    format!("protected copy {id}; isolation failed: {error}")
                } else {
                    format!("protected copy {id}; original remains")
                }
            })
            .unwrap_or_else(|| {
                if allowed {
                    "allowlisted SHA-256; file unchanged"
                } else {
                    "heuristic/PUA; file unchanged"
                }
                .into()
            });
        return Ok(format!(
            "DETECTED | {display} | {signature} | {disposition}"
        ));
    }
    if let Some(rules) = rules {
        let rules = std::path::absolute(rules)?;
        let rules = rules.to_str().context("YARA rules path is not UTF-8")?;
        let matches = host::text("/usr/bin/yara", &["-a", "10", rules, staged_path], 14)?;
        if !matches.trim().is_empty() {
            let rules = host::safe(
                &matches
                    .lines()
                    .filter_map(|line| line.split_whitespace().next())
                    .take(20)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            host::record(
                state,
                "events.jsonl",
                serde_json::json!({
                    "timestamp_epoch": host::now(), "category": "yara_observation", "source": display, "rules": rules,
                }),
            )?;
            return Ok(format!(
                "YARA OBSERVATION | {display} | {rules} | file unchanged"
            ));
        }
    }
    Ok(format!("NO MATCH | {display}"))
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct ScanSummary {
    pub visited: usize,
    pub clean: usize,
    pub detections: usize,
    pub skipped: usize,
    pub errors: usize,
    pub truncated: bool,
}

impl ScanSummary {
    pub fn complete(&self) -> bool {
        self.errors == 0 && !self.truncated && self.skipped == 0 && self.clean + self.detections > 0
    }
}

pub fn scan(state: &Path, root: &Path, engine: Engine, rules: Option<&Path>) -> Result<bool> {
    let summary = scan_impl(state, root, engine, rules, None, None)?;
    if !summary.complete() {
        bail!("scan incomplete; review coverage");
    }
    Ok(summary.detections > 0)
}

pub fn scan_interactive(
    state: &Path,
    root: &Path,
    mut progress: impl FnMut(&ScanSummary),
) -> Result<ScanSummary> {
    scan_impl(state, root, Engine::Clamd, None, None, Some(&mut progress))
}

pub fn scan_event(
    state: &Path,
    root: &Path,
    engine: Engine,
    rules: Option<&Path>,
    isolation: &Isolation,
) -> Result<bool> {
    Ok(scan_impl(state, root, engine, rules, Some(isolation), None)?.detections > 0)
}

fn scan_impl(
    state: &Path,
    root: &Path,
    engine: Engine,
    rules: Option<&Path>,
    event: Option<&Isolation>,
    mut progress: Option<&mut dyn FnMut(&ScanSummary)>,
) -> Result<ScanSummary> {
    if !Path::new(engine.program()).is_file() {
        bail!("{} is unavailable; no files scanned", engine.program());
    }
    let state = fs::canonicalize(state)?;
    let root = std::path::absolute(root)?;
    let root_handle =
        open_path(&root, libc::O_PATH).context("opening scan root without following symlinks")?;
    let root_real = fs::read_link(format!("/proc/self/fd/{}", root_handle.as_raw_fd()))?;
    if root_real.starts_with(&state) {
        bail!("scan root is inside SENTINEL state");
    }
    let lock = || -> Result<File> {
        let gate = host::private_file(&state.join("scan.lock"))?;
        host::lock(&gate, true).context("another scan or quarantine operation is active")?;
        Ok(gate)
    };
    let _operation_gate = progress.is_none().then(lock).transpose()?;
    if let Some(isolation) = event {
        if !root_handle.metadata()?.is_file() {
            bail!("watch event no longer refers to a regular file");
        }
        let result = scan_one(&state, &root_real, engine, rules, isolation)?;
        let detected = !result.starts_with("NO MATCH");
        println!("{result}");
        return Ok(ScanSummary {
            visited: 1,
            clean: usize::from(!detected),
            detections: usize::from(detected),
            ..Default::default()
        });
    }
    let mut summary = ScanSummary::default();
    let directory = root_handle.metadata()?.is_dir();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    let copy_only = Isolation::default();
    let mut files = walkdir::WalkDir::new(&root_real)
        .follow_links(false)
        .follow_root_links(false)
        .same_file_system(true)
        .max_depth(40)
        .into_iter();
    while let Some(entry) = files.next() {
        if let Some(progress) = progress.as_deref_mut() {
            progress(&summary);
        }
        summary.visited += 1;
        if summary.visited > MAX_FILES || std::time::Instant::now() >= deadline {
            summary.truncated = true;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                summary.errors += 1;
                if progress.is_none() && summary.errors <= 20 {
                    eprintln!("SKIPPED | {}", host::safe(&error.to_string()));
                }
                continue;
            }
        };
        if entry.path().starts_with(&state)
            || ["/proc", "/sys", "/dev"]
                .iter()
                .any(|path| entry.path().starts_with(path))
            || (entry.path().starts_with("/run") && !root_real.starts_with("/run/media"))
            || entry.depth() == 40
        {
            if entry.file_type().is_dir() {
                files.skip_current_dir();
            }
            summary.skipped += 1;
            continue;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if !entry.file_type().is_file() {
            summary.skipped += 1;
            continue;
        }
        let result = (|| {
            // Release the desktop scan lock between files so the installed collector can run.
            let _file_gate = progress.is_some().then(lock).transpose()?;
            scan_one(&state, entry.path(), engine, rules, &copy_only)
        })();
        match result {
            Ok(result) if result.starts_with("NO MATCH") => {
                summary.clean += 1;
                if !directory && progress.is_none() {
                    println!("{result}");
                }
            }
            Ok(result) => {
                summary.detections += 1;
                if progress.is_none() {
                    println!("{result}");
                }
            }
            Err(error) => {
                summary.errors += 1;
                if progress.is_none() && summary.errors <= 20 {
                    eprintln!(
                        "UNSCANNED | {} | {error:#}",
                        host::safe(&entry.path().to_string_lossy())
                    );
                }
            }
        }
    }
    if progress.is_none() {
        println!(
            "Scan: no match {}; detections/observations {}; skipped {}; errors {}; entry/time limit reached: {}",
            summary.clean, summary.detections, summary.skipped, summary.errors, summary.truncated
        );
    }
    Ok(summary)
}

fn vault(state: &Path) -> Result<PathBuf> {
    let vault = state.join("quarantine");
    host::private_dir(&vault)?;
    Ok(vault)
}

fn save(
    state: &Path,
    stage: tempfile::NamedTempFile,
    evidence: &Evidence,
) -> Result<(String, bool)> {
    let vault = vault(state)?;
    let (used, entries) = vault_usage(&vault)?;
    if let Some(source) = &evidence.original {
        for entry in entries.iter().take(2048) {
            let Some(id) = entry.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if entry_path(state, id).is_ok()
                && let Ok(prior) = self::evidence(entry)
                && prior.original.as_ref().is_some_and(|old| {
                    old.path_bytes == source.path_bytes
                        && old.device == source.device
                        && old.inode == source.inode
                        && old.ctime == source.ctime
                })
                && prior.signature == evidence.signature
                && prior.sha256 == evidence.sha256
                && verified(&entry.join("sample"), evidence).unwrap_or(false)
            {
                return Ok((id.to_owned(), false));
            }
        }
    }
    if used.saturating_add(evidence.bytes) > MAX_VAULT || entries.len() >= 2048 {
        bail!("quarantine capacity reached");
    }
    let entry = tempfile::Builder::new()
        .prefix("q-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&vault)?;
    let mut metadata = host::private_file(&entry.path().join("metadata.json"))?;
    serde_json::to_writer(&mut metadata, evidence)?;
    metadata.sync_all()?;
    stage.as_file().sync_all()?;
    stage.persist_noclobber(entry.path().join("sample"))?;
    let id = entry
        .path()
        .file_name()
        .context("missing quarantine ID")?
        .to_string_lossy()
        .into_owned();
    File::open(entry.path())?.sync_all()?;
    File::open(&vault)?.sync_all()?;
    File::open(state)?.sync_all()?;
    let _ = entry.keep();
    Ok((id, true))
}

fn vault_usage(vault: &Path) -> Result<(u64, Vec<PathBuf>)> {
    let mut used = 0_u64;
    let mut entries = Vec::new();
    for entry in fs::read_dir(vault)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Ok(metadata) = fs::symlink_metadata(entry.path().join("sample")) {
            used = used.saturating_add(metadata.len());
        }
        if let Ok(metadata) = fs::symlink_metadata(entry.path().join("original")) {
            used = used.saturating_add(metadata.len());
        }
        entries.push(entry.path());
    }
    Ok((used, entries))
}

fn entry_path(state: &Path, id: &str) -> Result<PathBuf> {
    if !id.strip_prefix("q-").is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    }) {
        bail!("invalid quarantine ID");
    }
    let entry = vault(state)?.join(id);
    let metadata = fs::symlink_metadata(&entry)?;
    if !metadata.is_dir() || metadata.uid() != host::uid() || metadata.mode() & 0o077 != 0 {
        bail!("unsafe quarantine entry");
    }
    Ok(entry)
}

fn evidence(entry: &Path) -> Result<Evidence> {
    let directory = open_path(entry, libc::O_RDONLY | libc::O_DIRECTORY)?;
    read_evidence(&directory)
}

fn private_member(directory: &File, name: &str, limit: u64) -> Result<File> {
    let file = open_regular_at(directory.as_raw_fd(), Path::new(name), limit)?;
    let md = file.metadata()?;
    if md.uid() != host::uid() || md.nlink() != 1 || md.mode() & 0o177 != 0 {
        bail!("quarantine member {name} must be private, non-executable and single-linked");
    }
    Ok(file)
}

fn read_evidence(directory: &File) -> Result<Evidence> {
    Ok(serde_json::from_reader(private_member(
        directory,
        "metadata.json",
        32 * 1024,
    )?)?)
}

fn quarantine_directory(state: &Path, id: &str) -> Result<(PathBuf, File)> {
    let path = entry_path(state, id)?;
    let directory = open_path(&path, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let md = directory.metadata()?;
    if md.uid() != host::uid() || md.mode() & 0o077 != 0 {
        bail!("unsafe quarantine directory");
    }
    Ok((path, directory))
}

#[derive(Serialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub signature: Option<String>,
    pub sha256: Option<String>,
    pub source: Option<String>,
    pub timestamp: Option<u64>,
    pub bytes: Option<u64>,
    pub disposition: &'static str,
}

pub fn quarantine_entries(state: &Path) -> Result<Vec<QuarantineEntry>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(vault(state)?)? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        let record = entry_path(state, &id).and_then(|path| evidence(&path));
        entries.push(match record {
            Ok(record) => QuarantineEntry {
                id,
                signature: Some(host::safe(&record.signature)),
                sha256: Some(record.sha256),
                source: Some(host::safe(&record.source_display)),
                timestamp: Some(record.timestamp_epoch),
                bytes: Some(record.bytes),
                disposition: if entry.path().join("original").symlink_metadata().is_ok() {
                    if entry.path().join("isolated").is_file() {
                        "isolated"
                    } else {
                        "retained original: manual recovery required"
                    }
                } else {
                    "copy"
                },
            },
            Err(_) => QuarantineEntry {
                id: host::safe(&id),
                signature: None,
                sha256: None,
                source: None,
                timestamp: None,
                bytes: None,
                disposition: "unreadable quarantine metadata",
            },
        });
    }
    // Oldest first, newest last, ties and unreadable entries by id: "the latest entry" is well defined. Selecting an
    // entry by its position in an id-sorted list once picked the wrong EICAR entry; select by source and signature.
    entries.sort_by(|a, b| (a.timestamp, &a.id).cmp(&(b.timestamp, &b.id)));
    Ok(entries)
}

pub fn list(state: &Path) -> Result<Vec<String>> {
    let mut lines = quarantine_entries(state)?
        .into_iter()
        .map(
            |entry| match (entry.signature, entry.sha256, entry.source) {
                (Some(signature), Some(sha), Some(source)) => format!(
                    "{} | {signature} | SHA-256 {sha} | {source} | {}",
                    entry.id, entry.disposition
                ),
                _ => format!("{} | {}", entry.id, entry.disposition),
            },
        )
        .collect::<Vec<_>>();
    if lines.is_empty() {
        lines.push("No quarantine copies.".into());
    }
    Ok(lines)
}

pub fn restore(state: &Path, id: &str, destination: &Path) -> Result<()> {
    let gate = host::private_file(&state.join("scan.lock"))?;
    host::lock(&gate, true)?;
    let (_, entry) = quarantine_directory(state, id)?;
    let expected = read_evidence(&entry)?;
    let destination = std::path::absolute(destination)?;
    let parent = open_path(
        destination.parent().context("missing destination parent")?,
        libc::O_RDONLY | libc::O_DIRECTORY,
    )?;
    let target = destination
        .file_name()
        .context("missing destination filename")?;
    let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    let resolved_parent = fs::read_link(&descriptor_path)?;
    if resolved_parent.starts_with(fs::canonicalize(state)?) {
        bail!("cannot restore into SENTINEL state");
    }
    let md = parent.metadata()?;
    if md.uid() != host::uid() || md.mode() & 0o022 != 0 {
        bail!(
            "restore destination directory must be owned by this user and not writable by others"
        );
    }
    let mut sample = private_member(&entry, "sample", MAX_FILE)?;
    let mut staged = tempfile::NamedTempFile::new_in(&descriptor_path)?;
    let count = io::copy(&mut (&mut sample).take(MAX_FILE + 1), &mut staged)?;
    if count != expected.bytes || hash(&mut staged.reopen()?)? != expected.sha256 {
        bail!("quarantine bytes no longer match their saved identity");
    }
    staged.as_file().sync_all()?;
    staged.persist_noclobber(descriptor_path.join(target))?;
    parent.sync_all()?;
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "quarantine_restored", "id": id,
        }),
    )
}

pub fn delete(state: &Path, id: &str) -> Result<()> {
    let gate = host::private_file(&state.join("scan.lock"))?;
    host::lock(&gate, true)?;
    let (path, entry) = quarantine_directory(state, id)?;
    let expected = read_evidence(&entry)?;
    let mut sample = private_member(&entry, "sample", MAX_FILE)?;
    if hash(&mut (&mut sample).take(MAX_FILE + 1))? != expected.sha256 {
        bail!("quarantine sample does not match metadata");
    }
    let directory = PathBuf::from(format!("/proc/self/fd/{}", entry.as_raw_fd()));
    let original = directory.join("original");
    let isolated = directory.join("isolated");
    let has_original = match original.symlink_metadata() {
        Ok(_) => {
            let mut file = open_regular_at(entry.as_raw_fd(), Path::new("original"), MAX_FILE)?;
            let md = file.metadata()?;
            if private_member(&entry, "isolated", 0).is_err()
                || !expected
                    .original
                    .as_ref()
                    .is_some_and(|item| item.matches(&md))
                || !verified_file(&mut file, &expected)?
            {
                bail!("original requires manual recovery; nothing was deleted");
            }
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let marker = match isolated.symlink_metadata() {
        Ok(_) => {
            private_member(&entry, "isolated", 0)?;
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let original_dir = entry.metadata()?;
    let current = fs::symlink_metadata(&path)?;
    if (original_dir.dev(), original_dir.ino()) != (current.dev(), current.ino()) {
        bail!("quarantine directory changed; nothing was deleted");
    }
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "quarantine_delete_requested", "id": id,
        }),
    )?;
    if has_original {
        fs::remove_file(original)?;
    }
    if marker {
        fs::remove_file(isolated)?;
    }
    fs::remove_file(directory.join("sample"))?;
    fs::remove_file(directory.join("metadata.json"))?;
    fs::remove_dir(&path)?;
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "quarantine_deleted", "id": id,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn scanner_failure_is_not_clean_or_a_detection() {
        assert_eq!(verdict(Some(0), "file: OK").unwrap(), Verdict::Clean);
        assert_eq!(
            verdict(Some(1), "file: Eicar-Test-Signature FOUND").unwrap(),
            Verdict::Signature("Eicar-Test-Signature".into())
        );
        assert!(verdict(Some(2), "file: engine failure").is_err());
        assert!(verdict(Some(1), "unexpected output").is_err());
    }

    #[test]
    fn rejects_symlink_in_any_scan_path_component_and_non_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"test").unwrap();
        std::os::unix::fs::symlink(dir.path(), dir.path().join("alias")).unwrap();
        assert!(open_regular(&file, 4).is_ok());
        assert!(open_regular(&file, 3).is_err());
        assert!(open_regular(&dir.path().join("alias/file"), 4).is_err());
        assert!(open_regular(dir.path(), 4096).is_err());
    }

    /// Regresi: fork/spawn dari thread lain menyalin descriptor yang terkunci sampai exec, sehingga
    /// `flock(LOCK_NB)` berikutnya pada berkas yang sama sempat gagal dengan EAGAIN.
    #[test]
    fn quarantine_operations_survive_concurrent_process_spawns() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let churn = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::process::Command::new("/usr/bin/true").status();
                }
            })
        };
        for round in 0..200 {
            let dir = tempfile::tempdir().unwrap();
            let mut staged = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
            staged.write_all(b"example").unwrap();
            let record = Evidence {
                timestamp_epoch: 1,
                source_display: "/example".into(),
                sha256: hash(&mut b"example".as_slice()).unwrap(),
                bytes: 7,
                signature: "test".into(),
                scanner: "unit test".into(),
                original: None,
            };
            let (id, _) = save(dir.path(), staged, &record).unwrap();
            let output = tempfile::tempdir().unwrap();
            let destination = output.path().join("restored");
            restore(dir.path(), &id, &destination)
                .unwrap_or_else(|e| panic!("restore, putaran {round}: {e:#}"));
            assert_eq!(fs::read(&destination).unwrap(), b"example");
            delete(dir.path(), &id).unwrap_or_else(|e| panic!("delete, putaran {round}: {e:#}"));
        }
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
    }

    #[test]
    fn restores_exact_bytes_without_overwrite_and_deletes_only_the_saved_entry() {
        let dir = tempfile::tempdir().unwrap();
        let mut staged = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        staged.write_all(b"example").unwrap();
        let record = Evidence {
            timestamp_epoch: 1,
            source_display: "/example".into(),
            sha256: hash(&mut b"example".as_slice()).unwrap(),
            bytes: 7,
            signature: "test".into(),
            scanner: "unit test".into(),
            original: None,
        };
        let (id, fresh) = save(dir.path(), staged, &record).unwrap();
        assert!(fresh);
        let output = tempfile::tempdir().unwrap();
        let destination = output.path().join("restored");
        restore(dir.path(), &id, &destination).unwrap();
        assert!(restore(dir.path(), &id, &destination).is_err());
        assert_eq!(fs::read(destination).unwrap(), b"example");
        assert!(delete(dir.path(), "../").is_err());
        delete(dir.path(), &id).unwrap();
        assert_eq!(list(dir.path()).unwrap(), ["No quarantine copies."]);
    }

    fn put(state: &Path, body: &[u8], source: &str, at: u64) -> String {
        let mut staged = tempfile::NamedTempFile::new_in(state).unwrap();
        staged.write_all(body).unwrap();
        let record = Evidence {
            timestamp_epoch: at,
            source_display: source.into(),
            sha256: hash(&mut &body[..]).unwrap(),
            bytes: body.len() as u64,
            signature: "Eicar-Test-Signature".into(),
            scanner: "unit test".into(),
            original: None,
        };
        save(state, staged, &record).unwrap().0
    }

    #[test]
    fn listing_is_oldest_first_and_an_entry_is_selected_by_source_not_position() {
        // Regression: a deployment script once restored/deleted the last EICAR line of an id-sorted list, which was an
        // older test entry, not the one it had just created.
        let state = tempfile::tempdir().unwrap();
        let mut ids = Vec::new();
        for (n, source) in ["/t/old-a.txt", "/t/new.com", "/t/old-b.txt"]
            .into_iter()
            .enumerate()
        {
            let at = if source.contains("new") {
                3000
            } else {
                1000 + n as u64
            };
            ids.push((
                put(state.path(), format!("sample-{n}").as_bytes(), source, at),
                source,
                at,
            ));
        }
        let entries = quarantine_entries(state.path()).unwrap();
        let times: Vec<_> = entries.iter().map(|e| e.timestamp.unwrap()).collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]), "{times:?}");
        assert_eq!(
            entries.last().unwrap().source.as_deref(),
            Some("/t/new.com")
        );
        let chosen = entries
            .iter()
            .find(|e| e.source.as_deref() == Some("/t/new.com"))
            .unwrap();
        assert_eq!(
            chosen.id,
            ids.iter().find(|i| i.1 == "/t/new.com").unwrap().0
        );
        // every list line carries the source so scripts can select by it
        assert!(
            list(state.path())
                .unwrap()
                .iter()
                .filter(|l| l.contains("/t/new.com"))
                .count()
                == 1
        );
    }

    #[test]
    fn tampered_truncated_or_symlinked_entries_are_refused_and_never_deleted() {
        let state = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        let id = put(state.path(), b"payload-bytes", "/t/x", 10);
        let sample = entry_path(state.path(), &id).unwrap().join("sample");
        // truncated copy
        let original = fs::read(&sample).unwrap();
        fs::write(&sample, &original[..4]).unwrap();
        assert!(restore(state.path(), &id, &out.path().join("r1")).is_err());
        assert!(delete(state.path(), &id).is_err());
        assert!(
            entry_path(state.path(), &id).unwrap().exists(),
            "failed delete keeps the entry"
        );
        assert!(!out.path().join("r1").exists(), "no partial restore target");
        // sample replaced by a symlink to another file
        fs::remove_file(&sample).unwrap();
        let elsewhere = out.path().join("elsewhere");
        fs::write(&elsewhere, &original).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &sample).unwrap();
        assert!(restore(state.path(), &id, &out.path().join("r2")).is_err());
        assert!(delete(state.path(), &id).is_err());
        assert_eq!(
            fs::read(&elsewhere).unwrap(),
            original,
            "the symlink target is untouched"
        );
        // the intact entry still restores after repair
        fs::remove_file(&sample).unwrap();
        fs::write(&sample, &original).unwrap();
        // correct bytes but a group/world-readable mode are still refused: the member must be private
        assert!(restore(state.path(), &id, &out.path().join("r3")).is_err());
        fs::set_permissions(&sample, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        restore(state.path(), &id, &out.path().join("r3")).unwrap();
        assert_eq!(fs::read(out.path().join("r3")).unwrap(), original);
    }

    #[test]
    fn a_save_interrupted_by_a_crash_leaves_a_listed_unusable_entry_not_a_silent_failure() {
        let state = tempfile::tempdir().unwrap();
        let good = put(state.path(), b"ok-bytes", "/t/good", 5);
        let vault = vault(state.path()).unwrap();
        // simulate SIGKILL during save: an entry directory with no sample, and one with a metadata-only record
        for (name, files) in [
            ("q-crashEMPTY", &[][..]),
            ("q-crashMETA", &["metadata.json"][..]),
        ] {
            let dir = vault.join(name);
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
            for f in files {
                fs::write(dir.join(f), "{}").unwrap();
                fs::set_permissions(
                    dir.join(f),
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
            }
        }
        let entries = quarantine_entries(state.path()).unwrap();
        assert_eq!(entries.len(), 3);
        let broken: Vec<_> = entries
            .iter()
            .filter(|e| e.disposition == "unreadable quarantine metadata")
            .collect();
        assert_eq!(broken.len(), 2, "crash leftovers are shown as unreadable");
        let out = tempfile::tempdir().unwrap();
        for e in &broken {
            assert!(restore(state.path(), &e.id, &out.path().join("x")).is_err());
            assert!(delete(state.path(), &e.id).is_err());
        }
        assert_eq!(
            fs::read_dir(out.path()).unwrap().count(),
            0,
            "nothing was restored"
        );
        assert!(
            restore(state.path(), &good, &out.path().join("good")).is_ok(),
            "other entries stay usable"
        );
    }

    #[test]
    fn restore_refuses_unsafe_destinations() {
        let state = tempfile::tempdir().unwrap();
        let id = put(state.path(), b"abc", "/t/y", 10);
        let shared = tempfile::tempdir().unwrap();
        fs::set_permissions(
            shared.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o777),
        )
        .unwrap();
        assert!(
            restore(state.path(), &id, &shared.path().join("f")).is_err(),
            "world-writable directory"
        );
        assert!(
            restore(state.path(), &id, &state.path().join("inside")).is_err(),
            "inside SENTINEL state"
        );
        let target = tempfile::tempdir().unwrap();
        let link_dir = target.path().join("link");
        std::os::unix::fs::symlink(state.path(), &link_dir).unwrap();
        assert!(
            restore(state.path(), &id, &link_dir.join("via-symlink")).is_err(),
            "symlinked parent into state"
        );
        assert!(restore(state.path(), &id, Path::new("/")).is_err());
        assert!(
            restore(state.path(), "../etc", &target.path().join("z")).is_err(),
            "traversal id"
        );
        assert_eq!(quarantine_entries(state.path()).unwrap().len(), 1);
    }

    #[test]
    fn isolation_roots_on_another_filesystem_are_reported_before_they_silently_fail() {
        if host::uid() == 0 || !Path::new("/dev/shm").is_dir() {
            return;
        }
        let home = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let watch = home.path().join("Downloads");
        host::private_dir(&watch).unwrap();
        let same = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(home.path())
            .unwrap();
        let scope =
            Isolation::validate(same.path(), std::slice::from_ref(&watch), home.path()).unwrap();
        assert!(scope.cross_device_roots(same.path()).is_empty());
        // state on /dev/shm (a different mount) while the watched directory stays on the home filesystem
        let shm = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/dev/shm")
            .unwrap();
        let other =
            Isolation::validate(shm.path(), std::slice::from_ref(&watch), home.path()).unwrap();
        let home_dev = fs::metadata(&watch).unwrap().dev();
        let shm_dev = fs::metadata(shm.path()).unwrap().dev();
        if home_dev != shm_dev {
            assert_eq!(
                other.cross_device_roots(shm.path()),
                [fs::canonicalize(&watch).unwrap()]
            );
        }
    }

    #[test]
    fn isolates_verified_inode_and_refuses_a_replacement_or_corrupt_copy() {
        if host::uid() == 0 {
            return;
        }
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let state = temp.path().join("state");
        let watch = temp.path().join("Downloads");
        host::private_dir(&state).unwrap();
        host::private_dir(&watch).unwrap();
        let scope = Isolation::validate(&state, std::slice::from_ref(&watch), temp.path()).unwrap();
        assert!(Isolation::validate(&state, &[temp.path().to_owned()], temp.path()).is_err());
        let source = watch.join("sample");
        fs::write(&source, b"example").unwrap();
        let original = Original::new(&source, &fs::metadata(&source).unwrap());
        let record = Evidence {
            timestamp_epoch: 1,
            source_display: "sample".into(),
            sha256: hash(&mut b"example".as_slice()).unwrap(),
            bytes: 7,
            signature: "test signature".into(),
            scanner: "unit test".into(),
            original: Some(original),
        };
        let make_copy = || {
            let mut stage = tempfile::NamedTempFile::new_in(&state).unwrap();
            stage.write_all(b"example").unwrap();
            save(&state, stage, &record).unwrap()
        };
        let (id, fresh) = make_copy();
        assert!(fresh);
        assert_eq!(make_copy(), (id.clone(), false));
        let entry = entry_path(&state, &id).unwrap();
        fs::write(entry.join("sample"), b"corrupt").unwrap();
        assert!(scope.capture(&state, &source, &id, &record).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"example");
        fs::write(entry.join("sample"), b"example").unwrap();
        assert!(scope.capture(&state, &source, &id, &record).unwrap());
        assert!(!source.exists());
        assert_eq!(
            fs::metadata(entry.join("original")).unwrap().ino(),
            record.original.as_ref().unwrap().inode
        );
        fs::write(&source, b"innocent replacement").unwrap();
        assert!(scope.capture(&state, &source, &id, &record).is_err());
        assert!(restore(&state, &id, &source).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"innocent replacement");
        delete(&state, &id).unwrap();
    }

    #[test]
    fn allowlist_requires_an_exact_complete_digest() {
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let digest = "ab".repeat(32);
        assert!(!allowlisted(temp.path(), &digest).unwrap());
        let mut list = host::private_file(&temp.path().join("allow-sha256.txt")).unwrap();
        writeln!(list, "# test\n{}", digest.to_uppercase()).unwrap();
        assert!(allowlisted(temp.path(), &digest).unwrap());
        assert!(!allowlisted(temp.path(), &"ac".repeat(32)).unwrap());
        writeln!(list, "bad").unwrap();
        assert!(allowlisted(temp.path(), &digest).is_err());
    }
}
