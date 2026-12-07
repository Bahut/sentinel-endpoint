use crate::{host, scan};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const ROOTS: &[&str] = &[
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/systemd/system",
    "/etc/systemd/user",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/xdg/autostart",
    "/etc/pam.d",
    "/etc/ld.so.preload",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bashrc",
    "/etc/rc.d/rc.local",
    "/etc/udev/rules.d",
];
const MAX_FILE: u64 = 8 * 1024 * 1024;

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct FileState {
    mode: u32,
    uid: u32,
    gid: u32,
    content: Option<String>,
}

type Baseline = BTreeMap<String, FileState>;

fn inspect(path: &Path) -> Result<FileState> {
    let metadata = fs::symlink_metadata(path)?;
    let content = if metadata.is_symlink() {
        Some(format!("link:{}", fs::read_link(path)?.to_string_lossy()))
    } else if metadata.is_file() {
        let file = scan::open_regular(path, MAX_FILE)?;
        let before = file.metadata()?;
        let mut bounded = (&file).take(MAX_FILE + 1);
        let digest = scan::hash(&mut bounded)?;
        let after = file.metadata()?;
        if before.ino() != metadata.ino()
            || before.dev() != metadata.dev()
            || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
            || bounded.limit() == 0
        {
            bail!("file changed while hashing or exceeded size limit");
        }
        Some(digest)
    } else {
        None
    };
    Ok(FileState {
        mode: metadata.mode(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        content,
    })
}

fn snapshot(roots: Vec<PathBuf>) -> (Baseline, usize) {
    let mut files = BTreeMap::new();
    let mut unavailable = 0;
    for root in roots {
        for entry in walkdir::WalkDir::new(&root)
            .follow_links(false)
            .follow_root_links(false)
            .max_depth(8)
        {
            if files.len() >= 4000 {
                return (files, unavailable + 1);
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error)
                    if error
                        .io_error()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(_) => {
                    unavailable += 1;
                    continue;
                }
            };
            match (entry.path().to_str(), inspect(entry.path())) {
                (Some(path), Ok(file)) => {
                    files.insert(path.to_owned(), file);
                }
                _ => unavailable += 1,
            }
        }
    }
    (files, unavailable)
}

fn roots() -> Vec<PathBuf> {
    let mut roots = ROOTS.iter().map(PathBuf::from).collect::<Vec<_>>();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.extend(
            [
                ".config/autostart",
                ".config/systemd/user",
                ".ssh/authorized_keys",
                ".ssh/config",
                ".ssh/rc",
                ".bashrc",
                ".bash_profile",
                ".bashrc_custom",
                ".profile",
                ".zshrc",
                ".zprofile",
                ".xprofile",
                ".config/fish/config.fish",
                ".config/environment.d",
                ".config/hypr",
            ]
            .map(|path| home.join(path)),
        );
    }
    roots
}

/// Buat baseline persistensi. Baseline yang ada tidak pernah diganti diam-diam: `replace` mengarsipkan
/// salinan lama ke `baseline-history/` (nama = waktu + awalan SHA-256, tanpa menimpa) sebelum mengganti.
pub fn initialize(state: &Path, replace: bool) -> Result<Vec<String>> {
    initialize_with(state, replace, roots())
}

fn initialize_with(state: &Path, replace: bool, roots: Vec<PathBuf>) -> Result<Vec<String>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let path = state.join("baseline.json");
    let (files, unavailable) = snapshot(roots);
    if files.is_empty() {
        bail!("no accessible integrity paths");
    }
    let mut stage = tempfile::NamedTempFile::new_in(state)?;
    serde_json::to_writer(stage.as_file_mut(), &files)?;
    stage.as_file().sync_all()?;
    let new_digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&files)?));
    let mut archived = None;
    if path.try_exists()? {
        if !replace {
            bail!(
                "baseline sudah ada; tinjau perbedaan dengan `integrity check`, lalu gunakan `--replace --confirm` untuk menggantinya (salinan lama diarsipkan)"
            );
        }
        let mut old = Vec::new();
        host::private_file(&path)?
            .take(64 * 1024 * 1024)
            .read_to_end(&mut old)?;
        let old_digest = format!("{:x}", Sha256::digest(&old));
        let history = state.join("baseline-history");
        host::private_dir(&history)?;
        let name = history.join(format!("{}-{}.json", host::now(), &old_digest[..12]));
        let mut copy = tempfile::NamedTempFile::new_in(&history)?;
        std::io::Write::write_all(&mut copy, &old)?;
        copy.as_file().sync_all()?;
        copy.persist_noclobber(&name)
            .context("arsip baseline tidak dapat dibuat; baseline lama dipertahankan")?;
        fs::File::open(&history)?.sync_all()?;
        archived = Some((name, old_digest));
        stage.persist(&path)?;
    } else {
        stage
            .persist_noclobber(&path)
            .context("baseline already exists or cannot be saved")?;
    }
    fs::File::open(state)?.sync_all()?;
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "category": if archived.is_some() { "integrity_baseline_replaced" } else { "integrity_baseline_created" },
            "timestamp_epoch": host::now(), "entries": files.len(), "new_sha256": new_digest,
            "previous_sha256": archived.as_ref().map(|(_, digest)| digest),
        }),
    )?;
    let mut lines = vec![format!(
        "Baseline {}: {} visible entries; {unavailable} unavailable/truncated.",
        if archived.is_some() {
            "diganti"
        } else {
            "created"
        },
        files.len()
    )];
    if let Some((name, _)) = archived {
        lines.push(format!(
            "Baseline lama diarsipkan di {}",
            host::safe(&name.to_string_lossy())
        ));
    }
    Ok(lines)
}

fn differences(before: &Baseline, after: &Baseline) -> Vec<(&'static str, String)> {
    let mut changes = Vec::new();
    for (name, value) in after {
        match before.get(name) {
            None => changes.push(("new", name.clone())),
            Some(previous) if previous != value => changes.push(("changed", name.clone())),
            _ => (),
        }
    }
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        changes.push(("missing or unreadable", name.clone()));
    }
    changes
}

fn rpm_matches(output: &str, path: &str, current: &FileState) -> bool {
    output.lines().any(|line| {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, digest, mode, "root", "root"] = fields.as_slice() else {
            return false;
        };
        *name == path
            && digest.len() == 64
            && current.content.as_deref() == Some(*digest)
            && u32::from_str_radix(mode, 8).ok() == Some(current.mode)
    })
}

pub fn check(state: &Path) -> Result<Vec<String>> {
    let path = state.join("baseline.json");
    let before: Baseline = serde_json::from_reader(
        scan::open_regular(&path, 8 * 1024 * 1024)
            .context("no readable baseline; run sentinel integrity baseline")?,
    )?;
    let (after, unavailable) = snapshot(roots());
    let changes = differences(&before, &after);
    let mut lines = vec![format!(
        "{} differences; {unavailable} unavailable/truncated entries. Changes are observations, not proof of intrusion.",
        changes.len()
    )];
    let mut rpm_checks = 0;
    for (kind, path) in changes.into_iter().take(150) {
        let mut context = "";
        if rpm_checks < 8
            && Path::new(&path).starts_with("/etc")
            && let Some(current) = after.get(&path)
            && (current.uid, current.gid, current.mode & libc::S_IFMT) == (0, 0, libc::S_IFREG)
        {
            rpm_checks += 1;
            let format = "[%{FILENAMES}\\t%{FILEDIGESTS}\\t%{FILEMODES:octal}\\t%{FILEUSERNAME}\\t%{FILEGROUPNAME}\\n]";
            if host::text(
                "/usr/bin/rpm",
                &["-qf", "--queryformat", format, "--", &path],
                2,
            )
            .is_ok_and(|output| rpm_matches(&output, &path, current))
            {
                context = " | SHA-256, mode and ownership match installed RPM metadata";
            }
        }
        lines.push(format!("{kind} | {}{context}", host::safe(&path)));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_both_content_and_mode_to_match_package_metadata() {
        let digest = "12".repeat(32);
        let mut state = FileState {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            content: Some(digest.clone()),
        };
        let metadata = format!("/etc/test\t{digest}\t100644\troot\troot");
        assert!(rpm_matches(&metadata, "/etc/test", &state));
        state.mode = 0o100666;
        assert!(!rpm_matches(&metadata, "/etc/test", &state));
    }

    #[test]
    fn detects_content_drift_and_records_symlinks_without_following() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file");
        fs::write(&path, "before").unwrap();
        let (base, errors) = snapshot(vec![root.path().to_owned()]);
        assert_eq!(errors, 0);
        fs::write(&path, "after").unwrap();
        std::os::unix::fs::symlink("/etc/shadow", root.path().join("escape")).unwrap();
        let (current, errors) = snapshot(vec![root.path().to_owned()]);
        assert_eq!(errors, 0);
        assert_eq!(
            current[&root.path().join("escape").to_string_lossy().into_owned()]
                .content
                .as_deref(),
            Some("link:/etc/shadow")
        );
        assert!(
            differences(&base, &current)
                .iter()
                .any(|(kind, name)| *kind == "changed" && Path::new(name) == path)
        );
    }

    #[test]
    fn baseline_is_never_replaced_silently_and_replacement_is_archived() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        host::private_dir(&state).unwrap();
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join(".profile"), "one").unwrap();
        let roots = || vec![home.path().join(".profile")];
        let created = initialize_with(&state, false, roots()).unwrap();
        let first = fs::read(state.join("baseline.json")).unwrap();
        assert!(created[0].contains("created"));
        fs::write(home.path().join(".profile"), "two").unwrap();
        assert!(initialize_with(&state, false, roots()).is_err());
        assert_eq!(
            fs::read(state.join("baseline.json")).unwrap(),
            first,
            "tanpa --replace baseline tetap"
        );
        let replaced = initialize(&state, true).unwrap();
        match before {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        assert!(replaced[0].contains("diganti"));
        let archive: Vec<_> = fs::read_dir(state.join("baseline-history"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(archive.len(), 1);
        assert_eq!(fs::read(archive[0].path()).unwrap(), first);
        assert_ne!(fs::read(state.join("baseline.json")).unwrap(), first);
        let events = fs::read_to_string(state.join("events.jsonl")).unwrap();
        assert!(
            events.contains("integrity_baseline_created")
                && events.contains("integrity_baseline_replaced")
        );
    }
}
