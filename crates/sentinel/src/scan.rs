use crate::host;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 20_000;
const MAX_VAULT: u64 = 512 * 1024 * 1024;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn open_path(path: &Path, flags: i32) -> Result<File> {
    let name = CString::new(path.as_os_str().as_encoded_bytes())?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: 0x04,
    };
    // RESOLVE_NO_SYMLINKS covers every path component and implies NO_MAGICLINKS.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // A successful open returns a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

pub fn open_regular(path: &Path, limit: u64) -> Result<File> {
    let handle = open_path(path, libc::O_PATH)?;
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
}

#[derive(Debug, Deserialize, Serialize)]
struct Evidence {
    timestamp_epoch: u64,
    source_display: String,
    sha256: String,
    bytes: u64,
    signature: String,
    scanner: String,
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

fn scan_one(state: &Path, path: &Path, engine: Engine, rules: Option<&Path>) -> Result<String> {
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
        Engine::Clamd => vec![
            "--fdpass",
            "--config-file=/etc/clamd.d/scan.conf",
            "--no-summary",
            "--",
            staged_path,
        ],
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
        };
        let id = if signature.starts_with("Heuristics.") || signature.starts_with("PUA.") {
            None
        } else {
            Some(save(state, stage, &evidence)?)
        };
        host::record(
            state,
            "events.jsonl",
            serde_json::json!({
                "category": "antivirus_signature", "evidence": evidence, "quarantine_copy": id
            }),
        )?;
        let disposition = id
            .map(|id| format!("protected copy {id}; original remains"))
            .unwrap_or_else(|| "heuristic/PUA; file unchanged".into());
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

pub fn scan(state: &Path, root: &Path, engine: Engine, rules: Option<&Path>) -> Result<bool> {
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
    let gate = host::private_file(&state.join("scan.lock"))?;
    host::lock(&gate, true).context("another scan or quarantine operation is active")?;
    let mut clean = 0;
    let mut hits = 0;
    let mut skipped = 0;
    let mut errors = 0;
    let mut visited = 0;
    let directory = root_handle.metadata()?.is_dir();
    let mut truncated = false;
    let mut files = walkdir::WalkDir::new(&root_real)
        .follow_links(false)
        .follow_root_links(false)
        .same_file_system(true)
        .max_depth(40)
        .into_iter();
    while let Some(entry) = files.next() {
        visited += 1;
        if visited > MAX_FILES {
            truncated = true;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors += 1;
                if errors <= 20 {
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
            skipped += 1;
            continue;
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if !entry.file_type().is_file() {
            skipped += 1;
            continue;
        }
        match scan_one(&state, entry.path(), engine, rules) {
            Ok(result) if result.starts_with("NO MATCH") => {
                clean += 1;
                if !directory {
                    println!("{result}");
                }
            }
            Ok(result) => {
                hits += 1;
                println!("{result}");
            }
            Err(error) => {
                errors += 1;
                if errors <= 20 {
                    eprintln!(
                        "UNSCANNED | {} | {error:#}",
                        host::safe(&entry.path().to_string_lossy())
                    );
                }
            }
        }
    }
    println!(
        "Scan: no match {clean}; detections/observations {hits}; skipped {skipped}; errors {errors}; entry limit reached: {truncated}"
    );
    if errors > 0 || truncated || skipped > 0 || clean + hits == 0 {
        bail!("scan incomplete; review coverage");
    }
    Ok(hits > 0)
}

fn vault(state: &Path) -> Result<PathBuf> {
    let vault = state.join("quarantine");
    host::private_dir(&vault)?;
    Ok(vault)
}

fn save(state: &Path, stage: tempfile::NamedTempFile, evidence: &Evidence) -> Result<String> {
    let vault = vault(state)?;
    let mut used = 0_u64;
    for entry in fs::read_dir(&vault)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Ok(metadata) = fs::symlink_metadata(entry.path().join("sample")) {
            used = used.saturating_add(metadata.len());
        }
        if used.saturating_add(evidence.bytes) > MAX_VAULT {
            bail!("quarantine capacity reached");
        }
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
    let _ = entry.keep();
    Ok(id)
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
    Ok(serde_json::from_reader(open_regular(
        &entry.join("metadata.json"),
        32 * 1024,
    )?)?)
}

pub fn list(state: &Path) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for entry in fs::read_dir(vault(state)?)? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        let record = entry_path(state, &id).and_then(|path| evidence(&path));
        lines.push(match record {
            Ok(record) => format!(
                "{id} | {} | SHA-256 {} | {}",
                host::safe(&record.signature),
                record.sha256,
                host::safe(&record.source_display)
            ),
            Err(_) => format!("{} | unreadable quarantine metadata", host::safe(&id)),
        });
    }
    lines.sort();
    if lines.is_empty() {
        lines.push("No quarantine copies.".into());
    }
    Ok(lines)
}

pub fn restore(state: &Path, id: &str, destination: &Path) -> Result<()> {
    let gate = host::private_file(&state.join("scan.lock"))?;
    host::lock(&gate, true)?;
    let entry = entry_path(state, id)?;
    let expected = evidence(&entry)?;
    let destination = std::path::absolute(destination)?;
    let parent = open_path(
        destination.parent().context("missing destination parent")?,
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    let target = destination
        .file_name()
        .context("missing destination filename")?;
    let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    let resolved_parent = fs::read_link(&descriptor_path)?;
    if resolved_parent.starts_with(fs::canonicalize(state)?) {
        bail!("cannot restore into SENTINEL state");
    }
    let mut sample = open_regular(&entry.join("sample"), MAX_FILE)?;
    let mut staged = tempfile::NamedTempFile::new_in(&descriptor_path)?;
    let count = io::copy(&mut (&mut sample).take(MAX_FILE + 1), &mut staged)?;
    if count != expected.bytes || hash(&mut staged.reopen()?)? != expected.sha256 {
        bail!("quarantine bytes no longer match their saved identity");
    }
    staged.as_file().sync_all()?;
    staged.persist_noclobber(descriptor_path.join(target))?;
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
    let entry = entry_path(state, id)?;
    let expected = evidence(&entry)?;
    let mut sample = open_regular(&entry.join("sample"), MAX_FILE)?;
    if hash(&mut (&mut sample).take(MAX_FILE + 1))? != expected.sha256 {
        bail!("quarantine sample does not match metadata");
    }
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "quarantine_delete_requested", "id": id,
        }),
    )?;
    fs::remove_file(entry.join("sample"))?;
    fs::remove_file(entry.join("metadata.json"))?;
    fs::remove_dir(entry)?;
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
        };
        let id = save(dir.path(), staged, &record).unwrap();
        let output = tempfile::tempdir().unwrap();
        let destination = output.path().join("restored");
        restore(dir.path(), &id, &destination).unwrap();
        assert!(restore(dir.path(), &id, &destination).is_err());
        assert_eq!(fs::read(destination).unwrap(), b"example");
        assert!(delete(dir.path(), "../").is_err());
        delete(dir.path(), &id).unwrap();
        assert_eq!(list(dir.path()).unwrap(), ["No quarantine copies."]);
    }
}
