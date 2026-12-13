//! Konfigurasi pemantauan yang dapat diubah pengguna (`<state>/monitor.conf`, mode 0600).
//! Hanya menambah direktori yang diamati dan pengecualian; isolasi otomatis tetap hanya untuk
//! `--isolate-dir` saat startup, sehingga konfigurasi ini tidak pernah memindahkan atau menghapus berkas.
use crate::host;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime},
};

const FILE: &str = "monitor.conf";
const LIMIT: u64 = 64 * 1024;
pub const MAX_ROOTS: usize = 16;
/// Interval pemindaian cepat bawaan (jam).
pub const DEFAULT_QUICK_HOURS: u32 = 6;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MonitorConfig {
    pub watch: BTreeSet<PathBuf>,
    pub exclude: BTreeSet<PathBuf>,
    /// `None` berarti pemindaian cepat dimatikan.
    pub quick_hours: Option<u32>,
    /// Behavioural indicator thresholds (`behavior` line); record-only, never a response.
    #[serde(skip)]
    pub behavior: crate::behavior::BehaviorConfig,
    pub warnings: Vec<String>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            watch: BTreeSet::new(),
            exclude: BTreeSet::new(),
            quick_hours: Some(DEFAULT_QUICK_HOURS),
            behavior: crate::behavior::BehaviorConfig::default(),
            warnings: Vec::new(),
        }
    }
}

const SYSTEM_PREFIXES: &[&str] = &[
    "/etc", "/usr", "/boot", "/proc", "/sys", "/dev", "/bin", "/sbin", "/lib", "/lib64", "/var",
    "/root", "/run", "/opt", "/srv", "/efi",
];

/// Direktori sistem tidak boleh diamati sebagai target perlindungan pengguna; `/run/media/<user>` dikecualikan.
fn system_path(path: &Path) -> bool {
    if path.parent().is_none() {
        return true;
    }
    if let Some(user) = std::env::var_os("USER") {
        let media = Path::new("/run/media").join(user);
        if path.starts_with(&media) && path != media {
            return false;
        }
    }
    SYSTEM_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn clean(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || path
            .to_str()
            .is_none_or(|text| text.len() > 4096 || text.chars().any(char::is_control))
    {
        bail!("Jalur harus absolut, UTF-8, tanpa karakter kontrol atau `..`.");
    }
    Ok(())
}

/// Validasi direktori yang akan diamati: ada, bukan symlink, bukan direktori sistem atau state.
pub fn validate_watch(path: &Path, state: &Path) -> Result<()> {
    clean(path)?;
    if system_path(path) {
        bail!("Direktori sistem tidak dapat dijadikan target pemantauan.");
    }
    let canonical_state = fs::canonicalize(state).unwrap_or_else(|_| state.to_owned());
    if path.starts_with(&canonical_state)
        || canonical_state.starts_with(path) && path != Path::new("/")
    {
        bail!("Direktori state SENTINEL tidak boleh diamati.");
    }
    let handle = host::open_at(libc::AT_FDCWD, path, libc::O_PATH | libc::O_DIRECTORY, 0)
        .with_context(|| {
            format!(
                "Direktori tidak dapat dibuka tanpa mengikuti symlink: {}",
                path.display()
            )
        })?;
    let metadata = handle.metadata()?;
    if !metadata.is_dir() {
        bail!("Bukan direktori.");
    }
    if metadata.uid() != host::uid() && !path.starts_with("/run/media") {
        bail!("Direktori harus dimiliki pengguna ini.");
    }
    Ok(())
}

pub fn validate_exclude(path: &Path) -> Result<()> {
    clean(path)?;
    if path.parent().is_none() {
        bail!("Akar sistem tidak dapat dikecualikan.");
    }
    Ok(())
}

pub fn parse(text: &str) -> MonitorConfig {
    let mut config = MonitorConfig::default();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let (key, value) = line
            .split_once(' ')
            .map_or((line, ""), |(k, v)| (k, v.trim()));
        match key {
            "watch" if config.watch.len() < MAX_ROOTS => match clean(Path::new(value)) {
                Ok(()) if !system_path(Path::new(value)) => {
                    config.watch.insert(PathBuf::from(value));
                }
                _ => config.warnings.push(format!(
                    "Baris {number}: jalur watch tidak valid diabaikan."
                )),
            },
            "exclude" if config.exclude.len() < 64 => match clean(Path::new(value)) {
                Ok(()) if Path::new(value).parent().is_some() => {
                    config.exclude.insert(PathBuf::from(value));
                }
                _ => config.warnings.push(format!(
                    "Baris {number}: jalur exclude tidak valid diabaikan."
                )),
            },
            "quick-scan" => match value {
                "off" => config.quick_hours = None,
                hours => match hours.parse::<u32>() {
                    Ok(h) if (1..=168).contains(&h) => config.quick_hours = Some(h),
                    _ => config.warnings.push(format!(
                        "Baris {number}: interval quick-scan harus 1–168 jam atau off."
                    )),
                },
            },
            "behavior" => {
                if let Err(error) = config.behavior.apply(value) {
                    config
                        .warnings
                        .push(format!("Baris {number}: behavior diabaikan ({error})."));
                }
            }
            _ => config.warnings.push(format!(
                "Baris {number}: entri tidak dikenal atau melebihi batas diabaikan."
            )),
        }
    }
    config
}

pub fn render(config: &MonitorConfig) -> String {
    let mut out =
        String::from("# SENTINEL monitor.conf — dikelola melalui `sentinel config` atau GUI.\n");
    for path in &config.watch {
        out.push_str(&format!("watch {}\n", path.display()));
    }
    for path in &config.exclude {
        out.push_str(&format!("exclude {}\n", path.display()));
    }
    if config.behavior != crate::behavior::BehaviorConfig::default() {
        out.push_str(&config.behavior.render());
    }
    out.push_str(&match config.quick_hours {
        Some(hours) => format!("quick-scan {hours}\n"),
        None => "quick-scan off\n".into(),
    });
    out
}

pub fn load(state: &Path) -> MonitorConfig {
    let path = state.join(FILE);
    match path.try_exists() {
        Ok(false) => return MonitorConfig::default(),
        Err(error) => return failed(format!("monitor.conf tidak terbaca: {error}")),
        Ok(true) => {}
    }
    let mut text = String::new();
    let read = host::private_file(&path).and_then(|file| {
        file.take(LIMIT + 1)
            .read_to_string(&mut text)
            .map_err(Into::into)
    });
    match read {
        Ok(_) if text.len() as u64 > LIMIT => {
            failed("monitor.conf terlalu besar; konfigurasi bawaan dipakai.".into())
        }
        Ok(_) => parse(&text),
        Err(error) => failed(format!(
            "monitor.conf tidak aman atau tidak terbaca ({error:#}); konfigurasi bawaan dipakai."
        )),
    }
}

fn failed(warning: String) -> MonitorConfig {
    MonitorConfig {
        warnings: vec![warning],
        ..MonitorConfig::default()
    }
}

fn update(
    state: &Path,
    change: impl FnOnce(&mut MonitorConfig) -> Result<()>,
) -> Result<MonitorConfig> {
    let lock = host::private_file(&state.join("monitor.conf.lock"))?;
    host::lock(&lock, false)?;
    let mut config = load(state);
    if config
        .warnings
        .iter()
        .any(|w| w.contains("tidak aman") || w.contains("terlalu besar"))
    {
        bail!("monitor.conf tidak aman; perbaiki berkas secara manual sebelum mengubahnya.");
    }
    config.warnings.clear();
    change(&mut config)?;
    let mut staged = tempfile::NamedTempFile::new_in(state)?;
    staged.write_all(render(&config).as_bytes())?;
    staged.as_file().sync_all()?;
    staged.persist(state.join(FILE))?;
    fs::File::open(state)?.sync_all()?;
    Ok(config)
}

pub fn set_watch(state: &Path, path: &Path, add: bool) -> Result<MonitorConfig> {
    if add {
        validate_watch(path, state)?;
    } else {
        clean(path)?;
    }
    update(state, |config| {
        if add {
            if config.watch.len() >= MAX_ROOTS && !config.watch.contains(path) {
                bail!("Batas {MAX_ROOTS} direktori tambahan tercapai.");
            }
            config.watch.insert(path.to_owned());
        } else {
            config.watch.remove(path);
        }
        Ok(())
    })
}

pub fn set_exclude(state: &Path, path: &Path, add: bool) -> Result<MonitorConfig> {
    validate_exclude(path)?;
    update(state, |config| {
        if add {
            config.exclude.insert(path.to_owned());
        } else {
            config.exclude.remove(path);
        }
        Ok(())
    })
}

pub fn set_quick(state: &Path, hours: Option<u32>) -> Result<MonitorConfig> {
    if hours.is_some_and(|h| !(1..=168).contains(&h)) {
        bail!("Interval harus 1–168 jam.");
    }
    update(state, |config| {
        config.quick_hours = hours;
        Ok(())
    })
}

/// Direktori standar pengguna yang disebut dengan nama tetap (tanpa jalur dari frontend).
pub fn standard_dir(name: &str) -> Result<PathBuf> {
    if !matches!(name, "Documents" | "Desktop") {
        bail!("Hanya Documents dan Desktop yang tersedia.");
    }
    let home = std::env::var_os("HOME").context("HOME tidak tersedia")?;
    Ok(PathBuf::from(home).join(name))
}

/// Gerbang sumber daya untuk pemindaian terjadwal: beban rendah, tekanan CPU rendah, dan daya memadai.
pub fn resources_allow(
    load1: f64,
    cpus: u64,
    cpu_psi10: f64,
    on_battery: bool,
    battery_pct: Option<i64>,
) -> bool {
    cpus > 0
        && load1 / (cpus as f64) < 0.6
        && cpu_psi10 < 20.0
        && !(on_battery && battery_pct.is_none_or(|pct| pct < 40))
}

pub fn system_resources_allow() -> bool {
    let read = |path: &str| fs::read_to_string(path).ok();
    let load1 =
        read("/proc/loadavg").and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok());
    let psi = read("/proc/pressure/cpu").and_then(|text| {
        text.lines()
            .find(|l| l.starts_with("some"))?
            .split_whitespace()
            .find_map(|f| f.strip_prefix("avg10=")?.parse::<f64>().ok())
    });
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(0) as u64;
    let (mut battery, mut ac) = (None, None);
    for entry in fs::read_dir("/sys/class/power_supply")
        .into_iter()
        .flatten()
        .flatten()
    {
        let dir = entry.path();
        match read(&dir.join("type").to_string_lossy())
            .as_deref()
            .map(str::trim)
        {
            Some("Battery") => {
                battery = read(&dir.join("capacity").to_string_lossy())
                    .and_then(|t| t.trim().parse::<i64>().ok())
            }
            Some("Mains") => {
                ac = ac.or(read(&dir.join("online").to_string_lossy()).map(|t| t.trim() == "1"))
            }
            _ => {}
        }
    }
    match (load1, psi) {
        (Some(load1), Some(psi)) => resources_allow(load1, cpus, psi, ac == Some(false), battery),
        _ => false,
    }
}

/// Berkas yang baru berubah di bawah root yang diamati (maks. kedalaman 3), tanpa mengikuti symlink.
pub fn quick_candidates(
    roots: &[PathBuf],
    state: &Path,
    exclusions: &[PathBuf],
    limit: usize,
) -> Vec<PathBuf> {
    let cutoff = SystemTime::now() - Duration::from_secs(7 * 86_400);
    let mut found = Vec::new();
    for root in roots {
        let mut walk = walkdir::WalkDir::new(root)
            .follow_links(false)
            .follow_root_links(false)
            .same_file_system(true)
            .max_depth(3)
            .into_iter();
        while let Some(entry) = walk.next() {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if path.starts_with(state) || exclusions.iter().any(|ex| path.starts_with(ex)) {
                if entry.file_type().is_dir() {
                    walk.skip_current_dir();
                }
                continue;
            }
            if entry.file_type().is_file()
                && !matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("part" | "crdownload")
                )
                && entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .is_some_and(|m| m >= cutoff)
            {
                found.push(path.to_owned());
                if found.len() >= limit {
                    return found;
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_system_paths_symlinks_state_and_relative_entries() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        host::private_dir(&state).unwrap();
        let real = root.path().join("docs");
        fs::create_dir(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for bad in [
            "/",
            "/etc",
            "/usr/bin",
            "/proc/1",
            "relative/dir",
            "/tmp/../etc",
        ] {
            assert!(validate_watch(Path::new(bad), &state).is_err(), "{bad}");
        }
        assert!(validate_watch(&link, &state).is_err());
        assert!(validate_watch(&state, &state).is_err());
        assert!(validate_watch(&state.join("x"), &state).is_err());
        validate_watch(&real, &state).unwrap();
        let parsed = parse(
            "watch /etc\nwatch /home/u/Documents\nexclude /home/u/Documents/tmp\nquick-scan 500\nbogus\n",
        );
        assert_eq!(parsed.watch.len(), 1);
        assert_eq!(parsed.warnings.len(), 3);
        assert_eq!(parsed.quick_hours, Some(DEFAULT_QUICK_HOURS));
    }

    #[test]
    fn config_round_trips_and_edits_preserve_other_entries() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        host::private_dir(&state).unwrap();
        let docs = root.path().join("Documents");
        fs::create_dir(&docs).unwrap();
        set_watch(&state, &docs, true).unwrap();
        set_exclude(&state, &docs.join("cache"), true).unwrap();
        set_quick(&state, None).unwrap();
        let loaded = load(&state);
        assert_eq!(loaded.watch, BTreeSet::from([docs.clone()]));
        assert_eq!(loaded.exclude.len(), 1);
        assert_eq!(loaded.quick_hours, None);
        set_watch(&state, &docs, false).unwrap();
        assert!(load(&state).watch.is_empty() && load(&state).exclude.len() == 1);
        assert!(set_quick(&state, Some(0)).is_err());
    }

    #[test]
    fn quick_candidates_skip_state_exclusions_old_files_and_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let docs = root.path().join("d");
        let state = docs.join("state");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir(docs.join("skip")).unwrap();
        for file in [
            "new.txt",
            "skip/a.txt",
            "state/s.txt",
            "stale.txt",
            "x.part",
        ] {
            fs::write(docs.join(file), "x").unwrap();
        }
        std::os::unix::fs::symlink("/etc/passwd", docs.join("link")).unwrap();
        let old = SystemTime::now() - Duration::from_secs(30 * 86_400);
        fs::File::options()
            .write(true)
            .open(docs.join("stale.txt"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        let found = quick_candidates(
            std::slice::from_ref(&docs),
            &state,
            &[docs.join("skip")],
            10,
        );
        assert_eq!(found, vec![docs.join("new.txt")]);
        assert_eq!(quick_candidates(&[docs], &state, &[], 1).len(), 1);
    }

    #[test]
    fn resource_gate_waits_for_idle_ac_or_healthy_battery() {
        assert!(resources_allow(0.5, 8, 2.0, false, Some(80)));
        assert!(!resources_allow(6.0, 8, 2.0, false, None));
        assert!(!resources_allow(0.5, 8, 35.0, false, None));
        assert!(!resources_allow(0.5, 8, 2.0, true, Some(20)));
        assert!(!resources_allow(0.5, 8, 2.0, true, None));
        assert!(resources_allow(0.5, 8, 2.0, true, Some(70)));
    }
}
