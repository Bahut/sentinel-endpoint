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
/// Batas untuk executable/pustaka besar (mis. biner CLI dan pustaka CUDA).
const EXEC_MAX: u64 = 4 * 1024 * 1024 * 1024;
const ENTRY_CAP: usize = 6000;

#[derive(Debug, Clone, Deserialize, Serialize)]
struct FileState {
    mode: u32,
    uid: u32,
    gid: u32,
    content: Option<String>,
    /// (ukuran, inode, ctime, ctime_nsec) saat di-hash. Hanya cache agar pemeriksaan berkala tidak
    /// menghash ulang berkas yang tidak berubah (ctime berubah pada setiap tulis/chmod/rename); tidak ikut perbandingan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ident: Option<(u64, u64, i64, i64)>,
}

impl PartialEq for FileState {
    fn eq(&self, other: &Self) -> bool {
        (self.mode, self.uid, self.gid, &self.content)
            == (other.mode, other.uid, other.gid, &other.content)
    }
}
impl Eq for FileState {}

/// Satu akar pemantauan. `big` mengizinkan berkas besar; `follow` ikut mencatat target regular dari symlink.
#[derive(Clone, Debug)]
struct Scope {
    path: PathBuf,
    depth: usize,
    big: bool,
    follow: bool,
}

impl Scope {
    fn tree(path: PathBuf) -> Self {
        Self {
            path,
            depth: 8,
            big: false,
            follow: false,
        }
    }
    fn exec(path: PathBuf, depth: usize) -> Self {
        Self {
            path,
            depth,
            big: true,
            follow: true,
        }
    }
}

type Baseline = BTreeMap<String, FileState>;

fn inspect(path: &Path, limit: u64, previous: Option<&FileState>) -> Result<FileState> {
    let metadata = fs::symlink_metadata(path)?;
    let mut ident = None;
    let content = if metadata.is_symlink() {
        Some(format!("link:{}", fs::read_link(path)?.to_string_lossy()))
    } else if metadata.is_file() {
        let now = (
            metadata.len(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        );
        ident = Some(now);
        if let Some(cached) = previous.filter(|p| p.ident == ident && p.content.is_some()) {
            cached.content.clone()
        } else {
            let file = scan::open_regular(path, limit)?;
            let before = file.metadata()?;
            let mut bounded = (&file).take(limit + 1);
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
        }
    } else {
        None
    };
    Ok(FileState {
        mode: metadata.mode(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        content,
        ident,
    })
}

fn snapshot(scopes: Vec<Scope>, previous: Option<&Baseline>) -> (Baseline, usize) {
    let mut files = BTreeMap::new();
    let mut unavailable = 0;
    let add = |files: &mut Baseline, unavailable: &mut usize, path: &Path, limit: u64| match path
        .to_str()
        .map(|name| {
            (
                name,
                inspect(path, limit, previous.and_then(|b| b.get(name))),
            )
        }) {
        Some((name, Ok(file))) => {
            files.insert(name.to_owned(), file);
        }
        _ => *unavailable += 1,
    };
    for scope in scopes {
        let limit = if scope.big { EXEC_MAX } else { MAX_FILE };
        for entry in walkdir::WalkDir::new(&scope.path)
            .follow_links(false)
            .follow_root_links(false)
            .max_depth(scope.depth)
        {
            if files.len() >= ENTRY_CAP {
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
            add(&mut files, &mut unavailable, entry.path(), limit);
            if scope.follow
                && entry.path_is_symlink()
                && let Ok(target) = fs::canonicalize(entry.path())
                && fs::metadata(&target).is_ok_and(|m| m.is_file())
                && target.to_str().is_some_and(|t| !files.contains_key(t))
            {
                add(&mut files, &mut unavailable, &target, EXEC_MAX);
            }
        }
    }
    (files, unavailable)
}

/// Executable dan skrip yang disebut `Exec*=` pada unit systemd (jalur absolut, atau relatif terhadap
/// `WorkingDirectory=`). Hanya jalur; argumen dan lingkungan tidak dibaca. Murni agar mudah diuji.
pub(crate) fn exec_paths(unit: &str, home: &Path) -> Vec<PathBuf> {
    let expand = |text: &str| PathBuf::from(text.replace("%h", &home.to_string_lossy()));
    let mut working = None;
    for line in unit.lines() {
        if let Some(value) = line.trim().strip_prefix("WorkingDirectory=") {
            working = Some(expand(value.trim_start_matches(['-', '!'])));
        }
    }
    let mut out = Vec::new();
    for line in unit.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !matches!(
            key,
            "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecStop" | "ExecReload"
        ) {
            continue;
        }
        for (index, token) in value.split_whitespace().enumerate() {
            let token = if index == 0 {
                token.trim_start_matches(['@', '-', ':', '+', '!'])
            } else {
                token
            };
            if token.starts_with('-') || token.contains('=') || token.contains('$') {
                continue;
            }
            let candidate = if token.starts_with('/') || token.starts_with("%h") {
                expand(token)
            } else if index > 0 && token.contains('/') && !token.contains("..") {
                match &working {
                    Some(dir) => dir.join(token),
                    None => continue,
                }
            } else {
                continue;
            };
            if !out.contains(&candidate) && out.len() < 8 {
                out.push(candidate);
            }
        }
    }
    out
}

pub(crate) fn service_executables(home: &Path) -> Vec<PathBuf> {
    let mut units = Vec::new();
    for dir in [
        home.join(".config/systemd/user"),
        PathBuf::from("/etc/systemd/system"),
    ] {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".service") {
                units.push(path);
            } else if name.ends_with(".wants") || name.ends_with(".requires") {
                units.extend(
                    fs::read_dir(&path)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .map(|e| e.path()),
                );
            }
        }
    }
    let mut found = std::collections::BTreeSet::new();
    for unit in units.into_iter().take(600) {
        let Ok(real) = fs::canonicalize(&unit) else {
            continue;
        };
        if real.extension().is_none_or(|e| e != "service") {
            continue;
        }
        let mut text = String::new();
        if fs::File::open(&real)
            .and_then(|f| f.take(64 * 1024).read_to_string(&mut text))
            .is_err()
        {
            continue;
        }
        for path in exec_paths(&text, home) {
            if fs::symlink_metadata(&path).is_ok() && found.len() < 400 {
                found.insert(path);
            }
        }
    }
    found.into_iter().collect()
}

/// Berkas Docker Compose langsung di HOME dan satu tingkat di bawah direktori non-tersembunyi.
/// Hanya hash/izin/pemilik yang dicatat, isi (variabel lingkungan, rahasia) tidak pernah disimpan.
fn compose_files(home: &Path) -> Vec<PathBuf> {
    let is_compose = |name: &str| {
        (name.starts_with("docker-compose") || name.starts_with("compose."))
            && (name.ends_with(".yml") || name.ends_with(".yaml"))
    };
    let mut dirs = vec![home.to_owned()];
    for entry in fs::read_dir(home).into_iter().flatten().flatten().take(400) {
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            dirs.push(entry.path());
        }
    }
    let mut out = Vec::new();
    for dir in dirs {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if is_compose(&entry.file_name().to_string_lossy()) && out.len() < 40 {
                out.push(entry.path());
            }
        }
    }
    out
}

fn roots() -> Vec<Scope> {
    let mut roots = ROOTS
        .iter()
        .map(|p| Scope::tree(PathBuf::from(p)))
        .collect::<Vec<_>>();
    roots.push(Scope::exec(PathBuf::from("/usr/local/bin"), 1));
    roots.push(Scope::exec(PathBuf::from("/usr/local/lib/ollama"), 4));
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        roots.extend(
            [
                ".config/autostart",
                ".config/systemd/user",
                ".local/share/systemd/user",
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
                ".config/ml4w/scripts",
                ".config/ml4w/listeners.sh",
                ".config/waybar/launch.sh",
            ]
            .map(|path| Scope::tree(home.join(path))),
        );
        roots.extend(
            [
                (".local/bin", 1),
                (".cargo/bin", 1),
                ("bin", 1),
                (".npm-global/bin", 1),
                (".local/lib/ollama", 4),
            ]
            .map(|(path, depth)| Scope::exec(home.join(path), depth)),
        );
        roots.extend(
            service_executables(&home)
                .into_iter()
                .map(|p| Scope::exec(p, 0)),
        );
        roots.extend(compose_files(&home).into_iter().map(|p| Scope {
            path: p,
            depth: 0,
            big: false,
            follow: false,
        }));
    }
    // Akar yang berupa symlink ke direktori (mis. dotfiles) tidak diikuti oleh walkdir; pindai juga targetnya.
    let linked = roots
        .iter()
        .filter(|scope| fs::symlink_metadata(&scope.path).is_ok_and(|m| m.is_symlink()))
        .filter_map(|scope| {
            let target = fs::canonicalize(&scope.path).ok()?;
            target.is_dir().then(|| Scope {
                path: target,
                ..scope.clone()
            })
        })
        .collect::<Vec<_>>();
    roots.extend(linked);
    // Pembukaan aman menolak symlink pada komponen induk; ganti induk dengan jalur kanonik.
    for scope in &mut roots {
        if let (Some(parent), Some(name)) = (scope.path.parent(), scope.path.file_name())
            && let Ok(real) = fs::canonicalize(parent)
            && real != parent
        {
            scope.path = real.join(name);
        }
    }
    roots
}

/// Buat baseline persistensi. Baseline yang ada tidak pernah diganti diam-diam: `replace` mengarsipkan
/// salinan lama ke `baseline-history/` (nama = waktu + awalan SHA-256, tanpa menimpa) sebelum mengganti.
pub fn initialize(state: &Path, replace: bool) -> Result<Vec<String>> {
    initialize_with(state, replace, roots())
}

fn initialize_with(state: &Path, replace: bool, roots: Vec<Scope>) -> Result<Vec<String>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let path = state.join("baseline.json");
    let (files, unavailable) = snapshot(roots, None);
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
    let (after, unavailable) = snapshot(roots(), Some(&before));
    let changes = differences(&before, &after);
    let mut lines = vec![format!(
        "{} differences; {unavailable} unavailable/truncated entries. Changes are observations, not proof of intrusion.",
        changes.len()
    )];
    let mut rpm_checks = 0;
    for (kind, path) in changes.into_iter().take(150) {
        let mut context = "";
        if rpm_checks < 16
            && (Path::new(&path).starts_with("/etc") || Path::new(&path).starts_with("/usr"))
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

/// One side of a baseline comparison, trimmed to what an investigator needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// SHA-256 for files, `link:<target>` for symlinks, `None` for directories and unhashed entries.
    pub content: Option<String>,
}

impl From<&FileState> for View {
    fn from(state: &FileState) -> Self {
        Self {
            mode: state.mode,
            uid: state.uid,
            gid: state.gid,
            content: state.content.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Difference {
    pub path: String,
    /// `new`, `changed` or `missing`.
    pub kind: &'static str,
    /// Which attributes differ: `hash`, `permissions`, `ownership`, `symlink target`, `file type`, ...
    pub changes: Vec<&'static str>,
    pub before: Option<View>,
    pub after: Option<View>,
    pub package: Option<String>,
    pub assessment: &'static str,
    /// Earlier integrity checks that already listed this path.
    pub seen_before: usize,
}

#[derive(Debug, Serialize)]
pub struct Investigation {
    pub differences: Vec<Difference>,
    pub total: usize,
    pub unavailable: usize,
}

/// Attribute-level description of how two states of the same path differ.
fn describe_change(before: &FileState, after: &FileState) -> Vec<&'static str> {
    let mut changes = Vec::new();
    let link = |s: &FileState| s.content.as_deref().is_some_and(|c| c.starts_with("link:"));
    if before.mode & libc::S_IFMT != after.mode & libc::S_IFMT {
        // Hashes and permission bits are not comparable across types (a symlink is always 0777).
        changes.push("file type");
        if (before.uid, before.gid) != (after.uid, after.gid) {
            changes.push("ownership");
        }
        return changes;
    }
    match (link(before), link(after)) {
        (true, true) if before.content != after.content => changes.push("symlink target"),
        (false, false) if before.content != after.content => changes.push("hash"),
        _ => (),
    }
    if before.mode & 0o7777 != after.mode & 0o7777 {
        changes.push("permissions");
    }
    if (before.uid, before.gid) != (after.uid, after.gid) {
        changes.push("ownership");
    }
    changes
}

fn package_of(path: &str) -> Option<String> {
    if !(path.starts_with("/etc/") || path.starts_with("/usr/")) {
        return None;
    }
    let text = host::text(
        "/usr/bin/rpm",
        &[
            "-qf",
            "--queryformat",
            "%{NAME}-%{VERSION}-%{RELEASE}\\n",
            "--",
            path,
        ],
        2,
    )
    .ok()?;
    text.lines()
        .next()
        .filter(|l| !l.is_empty())
        .map(host::safe)
}

/// `(baseline view, current view, changed attributes)` for one path.
pub type PathComparison = (Option<View>, Option<View>, Vec<&'static str>);

/// Compare a single path with the baseline. `Ok(None)` when the path is not in the baseline.
pub fn compare_path(state: &Path, path: &Path) -> Result<Option<PathComparison>> {
    let baseline: Baseline = serde_json::from_reader(
        scan::open_regular(&state.join("baseline.json"), 8 * 1024 * 1024)
            .context("no readable baseline; run sentinel integrity baseline")?,
    )?;
    let Some(name) = path.to_str() else {
        return Ok(None);
    };
    let Some(old) = baseline.get(name) else {
        return Ok(None);
    };
    Ok(Some(match inspect(path, EXEC_MAX, Some(old)) {
        Ok(now) => (
            Some(View::from(old)),
            Some(View::from(&now)),
            describe_change(old, &now),
        ),
        Err(_) => (Some(View::from(old)), None, vec!["missing or unreadable"]),
    }))
}

/// Compare the baseline with the current state in detail. Read-only: the baseline is never changed.
pub fn investigate(state: &Path) -> Result<Investigation> {
    let path = state.join("baseline.json");
    let before: Baseline = serde_json::from_reader(
        scan::open_regular(&path, 8 * 1024 * 1024)
            .context("no readable baseline; run sentinel integrity baseline")?,
    )?;
    let (after, unavailable) = snapshot(roots(), Some(&before));
    let changes = differences(&before, &after);
    let total = changes.len();
    let history: Vec<String> = host::history_tail(state, "events.jsonl", 2048).unwrap_or_default();
    let past: Vec<serde_json::Value> = history
        .iter()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["category"] == "integrity_check")
        .collect();
    let mut rpm_checks = 0;
    let mut out = Vec::new();
    for (kind, name) in changes.into_iter().take(200) {
        let (old, new) = (before.get(&name), after.get(&name));
        let mut attrs = match (old, new) {
            (Some(a), Some(b)) => describe_change(a, b),
            (Some(a), None) => {
                let mut v = vec!["missing"];
                if a.mode & 0o111 != 0 && a.mode & libc::S_IFMT == libc::S_IFREG {
                    v.push("executable removed");
                }
                v
            }
            _ => vec!["new entry"],
        };
        attrs.dedup();
        let mut package = None;
        let mut assessment = "unexplained: no package metadata was consulted for this path";
        if rpm_checks < 40 && (name.starts_with("/etc/") || name.starts_with("/usr/")) {
            rpm_checks += 1;
            package = package_of(&name);
            assessment = match (new, package.is_some()) {
                (Some(current), true) => {
                    let format = "[%{FILENAMES}\\t%{FILEDIGESTS}\\t%{FILEMODES:octal}\\t%{FILEUSERNAME}\\t%{FILEGROUPNAME}\\n]";
                    if host::text(
                        "/usr/bin/rpm",
                        &["-qf", "--queryformat", format, "--", &name],
                        2,
                    )
                    .is_ok_and(|o| rpm_matches(&o, &name, current))
                    {
                        "consistent with installed package metadata (likely a package update)"
                    } else {
                        "package-owned file differs from the package; may be a local edit or an unexplained change"
                    }
                }
                (None, true) => "package-owned file is missing",
                _ => "unexplained: no installed package owns this path",
            };
        }
        let seen_before = past
            .iter()
            .filter(|v| {
                v["evidence"].as_array().is_some_and(|a| {
                    a.iter()
                        .filter_map(serde_json::Value::as_str)
                        .any(|l| l.split(" | ").nth(1) == Some(name.as_str()))
                })
            })
            .count()
            .saturating_sub(1);
        out.push(Difference {
            path: host::safe(&name),
            kind,
            changes: attrs,
            before: old.map(View::from),
            after: new.map(View::from),
            package,
            assessment,
            seen_before,
        });
    }
    Ok(Investigation {
        differences: out,
        total,
        unavailable,
    })
}

#[cfg(test)]
mod tests {

    fn diff_kinds(before: &Baseline, after: &Baseline) -> Vec<String> {
        differences(before, after)
            .into_iter()
            .map(|(kind, path)| format!("{kind}|{}", path.rsplit('/').next().unwrap()))
            .collect()
    }

    #[test]
    fn detects_creation_modification_deletion_mode_change_and_new_executables() {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [("keep", "k"), ("edit", "e"), ("gone", "g"), ("perm", "p")] {
            fs::write(dir.path().join(name), body).unwrap();
        }
        let scope = || vec![Scope::tree(dir.path().to_path_buf())];
        let (before, _) = snapshot(scope(), None);
        fs::write(dir.path().join("edit"), "changed").unwrap();
        fs::remove_file(dir.path().join("gone")).unwrap();
        fs::set_permissions(dir.path().join("perm"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.path().join("fresh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(dir.path().join("fresh"), fs::Permissions::from_mode(0o755)).unwrap();
        let (after, _) = snapshot(scope(), Some(&before));
        let mut kinds = diff_kinds(&before, &after);
        kinds.sort();
        assert_eq!(
            kinds,
            [
                "changed|edit",
                "changed|perm",
                "missing or unreadable|gone",
                "new|fresh"
            ]
        );
        // a new executable is reported with its executable mode; nothing is ever accepted automatically
        assert_eq!(
            after[dir.path().join("fresh").to_str().unwrap()].mode & 0o111,
            0o111
        );
        assert!(!diff_kinds(&before, &before).iter().any(|_| true));
    }

    #[test]
    fn a_file_that_becomes_unreadable_is_never_reported_clean() {
        if host::uid() == 0 {
            return; // root ignores mode bits
        }
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "data").unwrap();
        let scope = || vec![Scope::tree(dir.path().to_path_buf())];
        let (before, unavailable) = snapshot(scope(), None);
        assert_eq!(unavailable, 0);
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        let (after, unavailable) = snapshot(scope(), Some(&before));
        assert_eq!(unavailable, 1, "the unreadable file is counted");
        assert_eq!(
            diff_kinds(&before, &after),
            ["missing or unreadable|secret"]
        );
        // a file unreadable at baseline time is counted too, so "0 differences" is never shown without the gap
        let (baseline_with_gap, gap) = snapshot(scope(), None);
        assert_eq!(gap, 1);
        assert!(!baseline_with_gap.contains_key(secret.to_str().unwrap()));
    }

    #[test]
    fn corrupted_or_foreign_baselines_are_errors_not_clean_results() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("baseline.json");
        assert!(
            check(state.path())
                .unwrap_err()
                .to_string()
                .contains("no readable baseline")
        );
        for bad in [
            &b""[..],
            b"{",
            b"not json",
            b"[1,2,3]",
            b"null",
            b"{\"/etc/x\": 5}",
            b"{\"/etc/x\": {\"mode\": \"rw\"}}",
            b"{\"schema\": 99, \"entries\": {}}",
            &[0xff, 0xfe, 0x00],
        ] {
            fs::write(&path, bad).unwrap();
            assert!(
                check(state.path()).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // oversized baseline and a symlinked baseline are refused
        fs::write(&path, vec![b' '; 9 * 1024 * 1024]).unwrap();
        assert!(check(state.path()).is_err());
        fs::remove_file(&path).unwrap();
        let target = state.path().join("elsewhere.json");
        fs::write(&target, "{}").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(check(state.path()).is_err());
    }

    #[test]
    fn a_failed_replacement_keeps_the_previous_baseline() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        host::private_dir(&state).unwrap();
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join("f"), "one").unwrap();
        let roots = || vec![Scope::tree(home.path().join("f"))];
        initialize_with(&state, false, roots()).unwrap();
        let first = fs::read(state.join("baseline.json")).unwrap();
        fs::write(home.path().join("f"), "two").unwrap();
        // the archive location is blocked by a regular file: the replacement must fail before touching the baseline
        fs::write(state.join("baseline-history"), "block").unwrap();
        assert!(initialize_with(&state, true, roots()).is_err());
        assert_eq!(fs::read(state.join("baseline.json")).unwrap(), first);
        // a leftover staging file from an interrupted write does not affect later operations
        fs::write(state.join(".tmpINTERRUPTED"), "partial").unwrap();
        fs::remove_file(state.join("baseline-history")).unwrap();
        assert!(initialize_with(&state, true, roots()).is_ok());
        assert_eq!(
            fs::read_dir(state.join("baseline-history"))
                .unwrap()
                .count(),
            1
        );
    }
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn requires_both_content_and_mode_to_match_package_metadata() {
        let digest = "12".repeat(32);
        let mut state = FileState {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            content: Some(digest.clone()),
            ident: None,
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
        let (base, errors) = snapshot(vec![Scope::tree(root.path().to_owned())], None);
        assert_eq!(errors, 0);
        fs::write(&path, "after").unwrap();
        std::os::unix::fs::symlink("/etc/shadow", root.path().join("escape")).unwrap();
        let (current, errors) = snapshot(vec![Scope::tree(root.path().to_owned())], None);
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
        let roots = || vec![Scope::tree(home.path().join(".profile"))];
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
        let replaced = initialize_with(&state, true, roots()).unwrap();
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

    #[test]
    fn exec_paths_reads_only_paths_from_exec_lines_and_ignores_environment_and_flags() {
        let home = Path::new("/home/u");
        let unit = "[Service]\nWorkingDirectory=/home/u/app\nEnvironment=TOKEN=secret\nEnvironmentFile=/home/u/.env\n\
ExecStart=/usr/bin/node src/server/index.ts --port 1 --key=abc\nExecStartPre=-/usr/bin/true\nExecStart=%h/.local/bin/tool serve\n\
ExecStart=fumon\n";
        assert_eq!(
            exec_paths(unit, home),
            [
                PathBuf::from("/usr/bin/node"),
                PathBuf::from("/home/u/app/src/server/index.ts"),
                PathBuf::from("/usr/bin/true"),
                PathBuf::from("/home/u/.local/bin/tool"),
            ]
        );
        assert!(exec_paths("[Service]\nExecStart=/bin/x ../../etc/passwd\n", home).len() == 1);
    }

    #[test]
    fn large_binaries_symlink_targets_and_unchanged_files_are_handled_without_rehashing() {
        let root = tempfile::tempdir().unwrap();
        let big = root.path().join("big.bin");
        fs::File::create(&big)
            .unwrap()
            .set_len(MAX_FILE + 4096)
            .unwrap();
        let tool = root.path().join("real-tool");
        fs::write(&tool, "v1").unwrap();
        let bin = root.path().join("bin");
        fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink(&tool, bin.join("tool")).unwrap();
        let (plain, bad) = snapshot(vec![Scope::tree(root.path().to_owned())], None);
        assert!(
            bad >= 1 && !plain.contains_key(big.to_str().unwrap()),
            "berkas besar ditolak pada akar biasa"
        );
        let scopes = || vec![Scope::exec(root.path().to_owned(), 2)];
        let (base, bad) = snapshot(scopes(), None);
        assert_eq!(bad, 0);
        assert!(
            base[big.to_str().unwrap()]
                .content
                .as_deref()
                .is_some_and(|d| d.len() == 64)
        );
        assert!(
            base.contains_key(tool.to_str().unwrap()),
            "target symlink ikut dicatat"
        );
        // cache identitas dipakai ulang: hash "diracun" bertahan selama ctime/inode/ukuran sama.
        let mut poisoned = base.clone();
        poisoned.get_mut(tool.to_str().unwrap()).unwrap().content = Some("poison".into());
        let (again, _) = snapshot(scopes(), Some(&poisoned));
        assert_eq!(
            again[tool.to_str().unwrap()].content.as_deref(),
            Some("poison")
        );
        // perubahan isi mengubah ctime/ukuran dan tetap terdeteksi walau cache lama ada.
        fs::write(&tool, "v2-longer").unwrap();
        let (changed, _) = snapshot(scopes(), Some(&base));
        assert!(
            differences(&base, &changed)
                .iter()
                .any(|(k, n)| *k == "changed" && Path::new(n) == tool)
        );
        // sentuhan tanpa perubahan isi tidak dianggap perubahan.
        let (after_touch_base, _) = snapshot(scopes(), None);
        fs::File::options()
            .write(true)
            .open(&tool)
            .unwrap()
            .set_modified(std::time::SystemTime::now())
            .unwrap();
        let (touched, _) = snapshot(scopes(), Some(&after_touch_base));
        assert!(differences(&after_touch_base, &touched).is_empty());
    }

    #[test]
    fn compose_files_are_found_but_their_contents_never_enter_the_baseline() {
        let home = tempfile::tempdir().unwrap();
        let app = home.path().join("app");
        fs::create_dir(&app).unwrap();
        fs::write(
            app.join("docker-compose.yml"),
            "environment:\n  - API_KEY=TOP-SECRET-VALUE\n",
        )
        .unwrap();
        fs::write(app.join("notes.yml"), "x").unwrap();
        let found = compose_files(home.path());
        assert_eq!(found, [app.join("docker-compose.yml")]);
        let (base, _) = snapshot(
            vec![Scope {
                path: found[0].clone(),
                depth: 0,
                big: false,
                follow: false,
            }],
            None,
        );
        let json = serde_json::to_string(&base).unwrap();
        assert!(!json.contains("TOP-SECRET") && !json.contains("API_KEY"));
    }

    #[test]
    fn describe_change_names_each_attribute_and_distinguishes_links_from_files() {
        let file = |content: &str, mode: u32, uid: u32| FileState {
            mode: libc::S_IFREG | mode,
            uid,
            gid: 0,
            content: Some(content.into()),
            ident: None,
        };
        let link = |target: &str| FileState {
            mode: libc::S_IFLNK | 0o777,
            uid: 0,
            gid: 0,
            content: Some(format!("link:{target}")),
            ident: None,
        };
        assert_eq!(
            describe_change(&file("a", 0o755, 0), &file("b", 0o755, 0)),
            ["hash"]
        );
        assert_eq!(
            describe_change(&file("a", 0o755, 0), &file("a", 0o777, 1000)),
            ["permissions", "ownership"]
        );
        assert_eq!(
            describe_change(&link("/usr/bin/x"), &link("/tmp/x")),
            ["symlink target"]
        );
        assert_eq!(
            describe_change(&file("a", 0o755, 0), &link("/tmp/x")),
            ["file type"]
        );
        assert!(describe_change(&file("a", 0o755, 0), &file("a", 0o755, 0)).is_empty());
    }
}
