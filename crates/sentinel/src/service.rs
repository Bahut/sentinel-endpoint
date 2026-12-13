use crate::{behavior, config, health, host, incidents, integrity, privacy, scan};
use anyhow::{Context, Result};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    os::unix::{ffi::OsStringExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Heartbeat {
    pub timestamp: u64,
    pub engine: String,
    pub engine_error: Option<String>,
    pub watched: usize,
    pub isolation_roots: usize,
    pub removable: usize,
    pub queued: usize,
    pub coverage_loss: u64,
    pub completed_scans: u64,
    pub detections: u64,
    pub last_scan_error: Option<String>,
    /// Direktori yang benar-benar diamati dan pengecualian aktif (maks. 32 entri tiap daftar).
    pub roots: Vec<String>,
    pub exclusions: Vec<String>,
    pub config_warnings: Vec<String>,
    pub quick_scan: String,
    pub last_quick_scan: u64,
    pub quick_scan_files: u64,
    /// Subdirectories of the watched roots that are watched too (depth ≤ 3, bounded).
    pub subdirs: usize,
    /// True when a root has more subdirectories than the bounds allow; the rest is covered by quick scans only.
    pub subdirs_truncated: bool,
}

pub fn read_heartbeat(state: &Path) -> Result<Option<Heartbeat>> {
    let lock_path = state.join("collector.lock");
    if !lock_path.try_exists()? {
        return Ok(None);
    }
    let gate = host::private_file(&lock_path)?;
    match host::lock_probe(&gate) {
        Ok(()) => return Ok(None),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::WouldBlock) => {}
        Err(error) => return Err(error),
    }
    let path = state.join("collector-status.json");
    use std::io::Read;
    let input = host::private_file(&path)?;
    Ok(Some(
        serde_json::from_reader(input.take(16 * 1024))
            .context("collector has no readable heartbeat yet")?,
    ))
}

pub fn run(
    state: &Path,
    downloads: &[PathBuf],
    engine: scan::Engine,
    rules: Option<&Path>,
    isolation: &scan::Isolation,
    exclusions: &[PathBuf],
) -> Result<()> {
    let gate = host::private_file(&state.join("collector.lock"))?;
    host::lock(&gate, true).context("collector already running")?;
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&stop))?;
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let (send, receive) = mpsc::sync_channel::<notify::Result<Event>>(4096);
    let overflow = Arc::clone(&dropped);
    let mut watcher = notify::recommended_watcher(move |event| {
        if send.try_send(event).is_err() {
            overflow.store(true, Ordering::Relaxed);
        }
    })?;
    let mut watched = BTreeMap::new();
    let mut mounts = BTreeSet::new();
    let mut next_refresh = Instant::now();
    let mut next_privacy = next_refresh;
    let mut next_health = next_refresh;
    let mut next_integrity = next_refresh;
    let mut next_incidents = next_refresh;
    let mut next_heartbeat = next_refresh;
    let mut next_engine_probe = next_refresh;
    let mut heartbeat = Heartbeat {
        engine: format!("{engine:?}"),
        isolation_roots: isolation.roots().count(),
        ..Heartbeat::default()
    };
    let base_exclusions = exclusions;
    let mut exclusions = base_exclusions.to_vec();
    let base_roots = downloads.to_vec();
    let mut downloads = base_roots.clone();
    let mut quick_hours = config::MonitorConfig::default().quick_hours;
    let mut next_quick = next_refresh + Duration::from_secs(600);
    let mut prior_integrity = Vec::new();
    let mut prior_incidents = BTreeSet::new();
    let mut prior_privacy = BTreeSet::new();
    let mut perf_recorded = BTreeMap::new();
    let mut pending = BTreeMap::new();
    let mut detector = behavior::Detector::new(config::MonitorConfig::default().behavior);
    let mut clean_versions = BTreeMap::new();
    let mut engine_version = None;
    let mut last_scan = Instant::now();
    let pace = pacing(engine);
    let mut first_refresh_done = false;
    let isolation_warnings: Vec<String> = isolation
        .cross_device_roots(state)
        .iter()
        .map(|root| {
            format!(
                "Isolasi otomatis di {} akan gagal: direktori itu berada di filesystem berbeda dari direktori state (rename lintas filesystem tidak mungkin); berkas hanya disalin ke karantina.",
                host::safe(&root.to_string_lossy())
            )
        })
        .collect();
    QUEUE_CAP.store(pace.queue_cap, Ordering::Relaxed);
    if let Err(error) = health::record_previous_boot(state) {
        eprintln!("Previous boot report: {error:#}");
    }
    while !stop.load(Ordering::Relaxed) {
        if dropped.swap(false, Ordering::Relaxed) {
            eprintln!("Filesystem event queue overflow; coverage gap");
            heartbeat.coverage_loss += 1;
        }
        let now = Instant::now();
        if now >= next_refresh {
            let media = match fs::read_to_string("/proc/self/mountinfo") {
                Ok(text) => removable_mounts(&text, &media_roots()),
                Err(error) => {
                    eprintln!("Removable media discovery unavailable: {error}");
                    mounts.clone()
                }
            };
            let monitor = config::load(state);
            downloads.retain(|path| base_roots.contains(path));
            downloads.extend(
                monitor
                    .watch
                    .iter()
                    .filter(|p| !base_roots.contains(*p))
                    .cloned(),
            );
            exclusions = base_exclusions
                .iter()
                .cloned()
                .chain(monitor.exclude.iter().cloned())
                .collect();
            quick_hours = monitor.quick_hours;
            detector.set_config(monitor.behavior);
            heartbeat.config_warnings = isolation_warnings
                .iter()
                .chain(monitor.warnings.iter())
                .take(8)
                .cloned()
                .collect();
            heartbeat.exclusions = exclusions
                .iter()
                .take(32)
                .map(|p| host::safe(&p.to_string_lossy()))
                .collect();
            let (added, subdirs, truncated) =
                refresh_with(&mut watcher, &mut watched, &downloads, &media, &exclusions);
            heartbeat.subdirs = subdirs;
            heartbeat.subdirs_truncated = truncated;
            if first_refresh_done {
                // New subdirectories (an archive being extracted, a new project folder): scan what is already inside.
                for dir in added
                    .iter()
                    .filter(|dir| !downloads.contains(*dir) && !media.contains(*dir))
                {
                    seed_dir(&mut pending, dir, state, &exclusions);
                }
            }
            first_refresh_done = true;
            for mount in media.iter().filter(|mount| {
                watched.contains_key(*mount) && (!mounts.contains(*mount) || added.contains(*mount))
            }) {
                seed_mount(&mut pending, mount, state, &exclusions);
            }
            mounts = media
                .into_iter()
                .filter(|mount| watched.contains_key(mount))
                .collect();
            next_refresh = now + Duration::from_secs(15);
        }
        if now >= next_engine_probe {
            match engine.probe() {
                Ok(version) => {
                    if engine_version.as_ref() != Some(&version) {
                        clean_versions.clear();
                        engine_version = Some(version);
                    }
                    heartbeat.engine_error = None;
                }
                Err(error) => {
                    clean_versions.clear();
                    heartbeat.engine_error = Some(host::safe(&error.to_string()));
                }
            }
            next_engine_probe = now + Duration::from_secs(30);
        }
        if now >= next_heartbeat {
            heartbeat.timestamp = host::now();
            heartbeat.watched = watched
                .keys()
                .filter(|path| downloads.contains(*path) || mounts.contains(*path))
                .count();
            heartbeat.roots = watched
                .keys()
                .filter(|path| downloads.contains(*path) || mounts.contains(*path))
                .take(32)
                .map(|p| host::safe(&p.to_string_lossy()))
                .collect();
            heartbeat.quick_scan = match quick_hours {
                None => "dimatikan".into(),
                Some(h) => format!("setiap {h} jam; hanya saat sistem idle"),
            };
            heartbeat.removable = mounts.len();
            heartbeat.queued = pending.len();
            let mut stage = tempfile::NamedTempFile::new_in(state)?;
            serde_json::to_writer(stage.as_file_mut(), &heartbeat)?;
            stage.persist(state.join("collector-status.json"))?;
            next_heartbeat = now + Duration::from_secs(20);
        }
        if let Some(hours) = quick_hours
            && now >= next_quick
        {
            if config::system_resources_allow() {
                let roots: Vec<PathBuf> = watched
                    .keys()
                    .filter(|p| !mounts.contains(*p))
                    .cloned()
                    .collect();
                let files = config::quick_candidates(&roots, state, &exclusions, 64);
                let queued = files
                    .into_iter()
                    .filter(|file| schedule(&mut pending, file.clone()))
                    .count() as u64;
                heartbeat.last_quick_scan = host::now();
                heartbeat.quick_scan_files = queued;
                let _ = host::record(
                    state,
                    "events.jsonl",
                    serde_json::json!({
                        "category": "quick_scan", "timestamp_epoch": host::now(), "queued": queued,
                        "roots": roots.len(), "interval_hours": hours,
                    }),
                );
                next_quick = now + Duration::from_secs(u64::from(hours) * 3600);
            } else {
                next_quick = now + Duration::from_secs(600);
            }
        }
        if now >= next_health {
            host::record(state, "telemetry.jsonl", health::snapshot())?;
            if let Err(error) = crate::diagnosis::live_incidents(state, &mut perf_recorded) {
                eprintln!("Performance incidents: {error:#}");
            }
            next_health = now + Duration::from_secs(60);
        }
        if now >= next_privacy {
            if let Err(error) = privacy::alert(state, &mut prior_privacy) {
                eprintln!("Privacy alert: {error}");
            }
            next_privacy = now + Duration::from_secs(15);
        }
        if now >= next_integrity {
            if state.join("baseline.json").is_file() {
                match integrity::check(state) {
                    Ok(report) if report != prior_integrity => {
                        host::record(
                            state,
                            "events.jsonl",
                            serde_json::json!({
                                "category": "integrity_check", "timestamp_epoch": host::now(), "evidence": report,
                            }),
                        )?;
                        prior_integrity = report;
                    }
                    Err(error) => eprintln!("Integrity check: {error}"),
                    _ => (),
                }
            }
            next_integrity = now + Duration::from_secs(300);
        }
        if now >= next_incidents {
            if let Err(error) = incidents::record(state, &mut prior_incidents, &prior_integrity) {
                eprintln!("Incident evidence: {error:#}");
            }
            next_incidents = now + Duration::from_secs(60);
        }
        if heartbeat.engine_error.is_none() && last_scan.elapsed() >= pace.gap {
            let pass = Instant::now();
            let mut handled = 0;
            while handled < pace.per_pass && (handled == 0 || pass.elapsed() < pace.pass_budget) {
                let due_now = Instant::now();
                let Some(path) = pending
                    .iter()
                    .find(|(_, due)| due_now >= **due)
                    .map(|(path, _): (&PathBuf, &Instant)| path.clone())
                else {
                    break;
                };
                handled += 1;
                pending.remove(&path);
                let before = file_version(&path);
                let deduplicate = rules.is_none()
                    && before.is_some_and(|version| version.4 != 0)
                    && !mounts.iter().any(|mount| path.starts_with(mount));
                if before.is_none() || (deduplicate && clean_versions.get(&path) == before.as_ref())
                {
                    handled -= 1; // a skipped file is not a scan: it neither uses the pass allowance nor the pacing gap
                    continue;
                }
                if watched.keys().any(|root| path.starts_with(root)) {
                    match scan::scan_event(state, &path, engine, rules, isolation) {
                        Ok(detected) => {
                            heartbeat.completed_scans += 1;
                            heartbeat.detections += u64::from(detected);
                            heartbeat.last_scan_error = None;
                            if !detected
                                && deduplicate
                                && before == file_version(&path)
                                && let Some(version) = before
                            {
                                if clean_versions.len() >= 256 {
                                    clean_versions.clear();
                                }
                                clean_versions.insert(path.clone(), version);
                            }
                        }
                        Err(error)
                            if error.downcast_ref::<std::io::Error>().is_some_and(|err| {
                                err.kind() == std::io::ErrorKind::WouldBlock
                            }) =>
                        {
                            // A manual scan/restore owns the shared lock. Retry without losing the event.
                            schedule(&mut pending, path);
                        }
                        Err(error) => {
                            eprintln!("Automatic scan: {error:#}");
                            heartbeat.last_scan_error = Some(host::safe(&error.to_string()));
                        }
                    }
                }
            }
            if handled > 0 {
                last_scan = Instant::now();
            }
        }
        // Wake quickly while files are waiting so queued scans start on time; otherwise idle at 1 s.
        let wait = if pending.is_empty() {
            Duration::from_secs(1)
        } else {
            Duration::from_millis(100)
        };
        match receive.recv_timeout(wait) {
            Ok(Ok(event)) => {
                if matches!(
                    event.kind,
                    EventKind::Create(notify::event::CreateKind::Folder)
                ) && next_refresh > now + Duration::from_secs(2)
                {
                    next_refresh = now + Duration::from_secs(2); // watch a new subdirectory within ~2 s, not up to 15 s
                }
                observe_behavior(&mut detector, &event, state, &watched, &exclusions);
                heartbeat.coverage_loss +=
                    u64::from(enqueue(&mut pending, event, state, &watched, &exclusions));
            }
            Ok(Err(error)) => {
                eprintln!("Filesystem monitor reported missed or inaccessible events: {error}");
                heartbeat.coverage_loss += 1;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                anyhow::bail!("filesystem monitor disconnected")
            }
        }
    }
    Ok(())
}

fn file_version(path: &Path) -> Option<(u64, u64, u64, i64, i64)> {
    let md = path.symlink_metadata().ok()?;
    md.is_file()
        .then(|| (md.dev(), md.ino(), md.len(), md.ctime(), md.ctime_nsec()))
}

fn media_roots() -> Vec<PathBuf> {
    let Some(user) = std::env::var_os("USER") else {
        return Vec::new();
    };
    if Path::new(&user).components().count() != 1 || Path::new(&user).file_name().is_none() {
        return Vec::new();
    }
    ["/run/media", "/media"]
        .iter()
        .map(|base| Path::new(base).join(&user))
        .collect()
}

#[cfg(test)]
pub(crate) fn removable_mounts_for_test(text: &str) -> usize {
    removable_mounts(text, &[PathBuf::from("/run/media/u")]).len()
}

fn removable_mounts(text: &str, bases: &[PathBuf]) -> BTreeSet<PathBuf> {
    text.lines()
        .filter_map(|line| {
            let encoded = line.split_ascii_whitespace().nth(4)?.as_bytes();
            let mut decoded = Vec::new();
            let mut rest = encoded;
            while let Some((&byte, tail)) = rest.split_first() {
                if byte == b'\\' {
                    let octal = tail.get(..3)?;
                    let decoded_byte =
                        u8::from_str_radix(std::str::from_utf8(octal).ok()?, 8).ok()?;
                    decoded.push(decoded_byte);
                    rest = &tail[3..];
                } else {
                    decoded.push(byte);
                    rest = tail;
                }
            }
            let mount = PathBuf::from(OsString::from_vec(decoded));
            bases
                .iter()
                .any(|base| mount.parent() == Some(base))
                .then_some(mount)
        })
        .collect()
}

/// Subdirectories are watched one by one (inotify is not recursive) so that files written inside extracted archives or
/// project folders are scanned like files in the root. Bounds protect the inotify watch limit and the 15 s refresh cost:
/// depth 3, 256 per root, 5000 entries visited; hidden directories and well-known build/cache directories are skipped.
const SUBDIR_DEPTH: usize = 3;
const SUBDIRS_PER_ROOT: usize = 256;
const WALK_BUDGET: usize = 5000;
const SKIPPED_DIRS: &[&str] = &["node_modules", "target", "__pycache__", "venv"];

/// Returns the subdirectories of `root` to watch and whether a bound cut the list short.
fn subdirectories(root: &Path, exclusions: &[PathBuf]) -> (Vec<PathBuf>, bool) {
    let mut found = Vec::new();
    let mut visited = 0;
    let mut truncated = false;
    let walk = walkdir::WalkDir::new(root)
        .min_depth(1)
        .max_depth(SUBDIR_DEPTH)
        .follow_links(false)
        .follow_root_links(false)
        .same_file_system(true)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            entry.file_type().is_dir()
                && !entry.file_name().as_encoded_bytes().starts_with(b".")
                && !SKIPPED_DIRS.iter().any(|name| entry.file_name() == *name)
                && !exclusions
                    .iter()
                    .any(|excluded| entry.path().starts_with(excluded))
        });
    for entry in walk {
        visited += 1;
        let Ok(entry) = entry else { continue };
        if visited > WALK_BUDGET || found.len() >= SUBDIRS_PER_ROOT {
            truncated = true;
            break;
        }
        found.push(entry.into_path());
    }
    (found, truncated)
}

/// Existing regular files of a freshly watched subdirectory: files written before the watch existed would otherwise be missed.
fn seed_dir(
    pending: &mut BTreeMap<PathBuf, Instant>,
    dir: &Path,
    state: &Path,
    exclusions: &[PathBuf],
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(64) {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_file())
            && eligible(&path, state, exclusions)
            && !schedule(pending, path)
        {
            return;
        }
    }
}

#[cfg(test)]
fn refresh(
    watcher: &mut impl Watcher,
    watched: &mut BTreeMap<PathBuf, (u64, u64)>,
    downloads: &[PathBuf],
    media: &BTreeSet<PathBuf>,
    exclusions: &[PathBuf],
) -> BTreeSet<PathBuf> {
    refresh_with(watcher, watched, downloads, media, exclusions).0
}

/// Like `refresh`, also reporting how many subdirectories are watched and whether any root hit a bound.
fn refresh_with(
    watcher: &mut impl Watcher,
    watched: &mut BTreeMap<PathBuf, (u64, u64)>,
    downloads: &[PathBuf],
    media: &BTreeSet<PathBuf>,
    exclusions: &[PathBuf],
) -> (BTreeSet<PathBuf>, usize, bool) {
    let roots: BTreeMap<PathBuf, (u64, u64)> = downloads
        .iter()
        .chain(media)
        .filter(|path| !exclusions.iter().any(|excluded| path.starts_with(excluded)))
        .filter_map(|path| {
            let file =
                host::open_at(libc::AT_FDCWD, path, libc::O_PATH | libc::O_DIRECTORY, 0).ok()?;
            let md = file.metadata().ok()?;
            Some((path.clone(), (md.dev(), md.ino())))
        })
        .collect();
    let mut targets = roots.clone();
    let (mut subdirs, mut truncated) = (0, false);
    for root in roots.keys() {
        let (found, cut) = subdirectories(root, exclusions);
        truncated |= cut;
        for dir in found {
            let Ok(file) = host::open_at(libc::AT_FDCWD, &dir, libc::O_PATH | libc::O_DIRECTORY, 0)
            else {
                continue;
            };
            let Ok(md) = file.metadata() else { continue };
            subdirs += 1;
            targets.insert(dir, (md.dev(), md.ino()));
        }
    }
    let roots = targets;
    let stale = watched
        .iter()
        .filter(|(path, identity)| roots.get(*path) != Some(*identity))
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();
    for stale in stale {
        let _ = watcher.unwatch(&stale);
        watched.remove(&stale);
    }
    let mut added = BTreeSet::new();
    for (root, identity) in roots {
        if watched.contains_key(&root) {
            continue;
        }
        match watcher.watch(&root, RecursiveMode::NonRecursive) {
            Ok(()) => {
                added.insert(root.clone());
                watched.insert(root, identity);
            }
            Err(error) => eprintln!(
                "Cannot watch {}: {error}",
                host::safe(&root.to_string_lossy())
            ),
        }
    }
    (added, subdirs, truncated)
}

fn seed_mount(
    pending: &mut BTreeMap<PathBuf, Instant>,
    mount: &Path,
    state: &Path,
    exclusions: &[PathBuf],
) {
    const INVENTORY_LIMIT: usize = 256;
    let mut entries = walkdir::WalkDir::new(mount)
        .follow_links(false)
        .follow_root_links(false)
        .same_file_system(true)
        .max_depth(8)
        .into_iter();
    for _ in 0..INVENTORY_LIMIT {
        let Some(entry) = entries.next() else { return };
        let Ok(entry) = entry else { continue };
        if !eligible(entry.path(), state, exclusions) {
            if entry.file_type().is_dir() {
                entries.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_file() && !schedule(pending, entry.into_path()) {
            break;
        }
    }
    eprintln!(
        "Removable inventory limit reached for {}; coverage is partial",
        host::safe(&mount.to_string_lossy())
    );
}

fn eligible(path: &Path, state: &Path, exclusions: &[PathBuf]) -> bool {
    !path.starts_with(state)
        && !exclusions.iter().any(|excluded| path.starts_with(excluded))
        && !matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("part" | "crdownload")
        )
}

/// How fast queued files are scanned. The one-shot `clamscan` engine loads the whole signature database per file (about
/// 16 CPU-seconds and ~1 GiB), so it stays at one file per 5 s; with `clamd` a scan costs milliseconds, and the same
/// throttle left a burst of new files (archive extraction, a dropper writing many files) unscanned for minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pacing {
    gap: Duration,
    per_pass: usize,
    pass_budget: Duration,
    queue_cap: usize,
}

fn pacing(engine: scan::Engine) -> Pacing {
    match engine {
        scan::Engine::Clamav => Pacing {
            gap: Duration::from_secs(5),
            per_pass: 1,
            pass_budget: Duration::ZERO,
            queue_cap: 128,
        },
        scan::Engine::Clamd => Pacing {
            gap: Duration::ZERO,
            per_pass: 32,
            pass_budget: Duration::from_millis(400),
            queue_cap: 2048,
        },
    }
}

static QUEUE_CAP: AtomicUsize = AtomicUsize::new(128);

fn schedule(pending: &mut BTreeMap<PathBuf, Instant>, path: PathBuf) -> bool {
    if pending.len() >= QUEUE_CAP.load(Ordering::Relaxed) && !pending.contains_key(&path) {
        return false;
    }
    pending.insert(path, Instant::now() + Duration::from_secs(3));
    true
}

/// Feed a watched-directory write/create event to the behavioural detector and record any indicator (record-only).
fn observe_behavior(
    detector: &mut behavior::Detector,
    event: &Event,
    state: &Path,
    watched: &BTreeMap<PathBuf, (u64, u64)>,
    exclusions: &[PathBuf],
) {
    let Some(path) = written_path(event) else {
        return;
    };
    if !path
        .parent()
        .is_some_and(|parent| watched.contains_key(parent))
        || !eligible(path, state, exclusions)
    {
        return;
    }
    let Ok(md) = path.symlink_metadata() else {
        return;
    };
    if !md.is_file() {
        return;
    }
    let executable = std::os::unix::fs::MetadataExt::mode(&md) & 0o111 != 0;
    for indicator in detector.observe(host::now(), path, executable) {
        let record = serde_json::json!({
            "category": "behavior_indicator", "timestamp_epoch": host::now(),
            "kind": indicator.kind, "confidence": indicator.confidence, "count": indicator.count,
            "window_secs": indicator.window_secs, "directories": indicator.directories,
            "explanation": indicator.explanation, "limitations": indicator.limitations,
            "suppressed": indicator.suppressed,
        });
        if let Err(error) = host::record(state, "events.jsonl", record) {
            eprintln!("Behaviour indicator not recorded: {error:#}");
        }
    }
}

fn written_path(event: &Event) -> Option<&Path> {
    use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
    match event.kind {
        EventKind::Access(AccessKind::Close(AccessMode::Write)) => event.paths.first(),
        EventKind::Modify(
            ModifyKind::Name(RenameMode::To | RenameMode::Both) | ModifyKind::Data(_),
        )
        | EventKind::Create(_) => event.paths.last(),
        _ => None,
    }
    .map(PathBuf::as_path)
}

fn enqueue(
    pending: &mut BTreeMap<PathBuf, Instant>,
    event: Event,
    state: &Path,
    watched: &BTreeMap<PathBuf, (u64, u64)>,
    exclusions: &[PathBuf],
) -> bool {
    let candidate = written_path(&event);
    if let Some(path) = candidate
        && path
            .parent()
            .is_some_and(|parent| watched.contains_key(parent))
        && eligible(path, state, exclusions)
        && path.symlink_metadata().is_ok_and(|md| md.is_file())
        && !schedule(pending, path.to_owned())
    {
        eprintln!("Pending scan queue full; coverage gap");
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn subdirectories_are_found_within_bounds_and_skip_hidden_heavy_symlinked_and_excluded_trees() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for path in [
            "a/b/c/d",
            "x",
            "node_modules/pkg",
            ".git/objects",
            "keep/inner",
            "skip/inner",
        ] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        fs::write(root.join("file.txt"), "f").unwrap();
        std::os::unix::fs::symlink("/", root.join("link")).unwrap();
        let (found, cut) = subdirectories(root, &[root.join("skip")]);
        let rel: Vec<_> = found
            .iter()
            .map(|p| p.strip_prefix(root).unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rel,
            ["a", "a/b", "a/b/c", "keep", "keep/inner", "x"],
            "depth 3, no hidden/heavy/symlink/excluded"
        );
        assert!(!cut);
        // the per-root cap bounds the list and reports truncation
        for i in 0..SUBDIRS_PER_ROOT + 20 {
            fs::create_dir(root.join(format!("many-{i:04}"))).unwrap();
        }
        let (found, cut) = subdirectories(root, &[]);
        assert_eq!(found.len(), SUBDIRS_PER_ROOT);
        assert!(cut);
    }

    #[test]
    fn refresh_watches_subdirectories_and_counts_them() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("watch");
        fs::create_dir_all(root.join("sub/deeper")).unwrap();
        let mut watcher = notify::recommended_watcher(|_: notify::Result<Event>| {}).unwrap();
        let mut watched = BTreeMap::new();
        let (added, subdirs, cut) = refresh_with(
            &mut watcher,
            &mut watched,
            std::slice::from_ref(&root),
            &BTreeSet::new(),
            &[],
        );
        assert_eq!((subdirs, cut), (2, false));
        assert!(
            added.contains(&root)
                && added.contains(&root.join("sub"))
                && added.contains(&root.join("sub/deeper"))
        );
        // a directory created later is picked up by the next refresh and only that one is "added"
        fs::create_dir(root.join("sub/new")).unwrap();
        let (added, subdirs, _) = refresh_with(
            &mut watcher,
            &mut watched,
            std::slice::from_ref(&root),
            &BTreeSet::new(),
            &[],
        );
        assert_eq!(subdirs, 3);
        assert_eq!(
            added.into_iter().collect::<Vec<_>>(),
            [root.join("sub/new")]
        );
        // a removed directory is unwatched
        fs::remove_dir(root.join("sub/new")).unwrap();
        refresh_with(
            &mut watcher,
            &mut watched,
            std::slice::from_ref(&root),
            &BTreeSet::new(),
            &[],
        );
        assert!(!watched.contains_key(&root.join("sub/new")));
    }

    #[test]
    fn seeding_a_new_subdirectory_queues_only_its_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.bin"), "a").unwrap();
        fs::create_dir(dir.path().join("inner")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("link")).unwrap();
        let mut pending = BTreeMap::new();
        seed_dir(
            &mut pending,
            dir.path(),
            Path::new("/nonexistent-state"),
            &[],
        );
        assert_eq!(
            pending.keys().collect::<Vec<_>>(),
            [&dir.path().join("a.bin")]
        );
    }

    #[test]
    fn clamd_is_paced_for_bursts_and_the_one_shot_engine_keeps_its_throttle() {
        let one_shot = pacing(scan::Engine::Clamav);
        assert_eq!(
            (one_shot.gap, one_shot.per_pass, one_shot.queue_cap),
            (Duration::from_secs(5), 1, 128)
        );
        let daemon = pacing(scan::Engine::Clamd);
        assert_eq!(daemon.gap, Duration::ZERO);
        // a burst of 300 files must be drainable within a few seconds of scan time, not minutes
        let passes = 300_usize.div_ceil(daemon.per_pass);
        assert!(
            passes as u64 * daemon.pass_budget.as_millis() as u64 <= 4_000,
            "{passes} passes"
        );
        assert!(daemon.queue_cap >= 2048 && daemon.queue_cap > one_shot.queue_cap);
    }

    use super::*;

    #[test]
    fn duplicate_scan_identity_changes_when_contents_or_inode_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample");
        fs::write(&path, b"one").unwrap();
        let version = file_version(&path).unwrap();
        assert_eq!(file_version(&path), Some(version));
        fs::write(&path, b"longer").unwrap();
        assert_ne!(file_version(&path), Some(version));
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.path(), &path).unwrap();
        assert_eq!(file_version(&path), None);
    }

    #[test]
    fn watcher_refreshes_when_a_directory_is_replaced_at_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("watch");
        fs::create_dir(&path).unwrap();
        let mut watcher = notify::recommended_watcher(|_: notify::Result<Event>| {}).unwrap();
        let mut watched = BTreeMap::new();
        let paths = std::slice::from_ref(&path);
        let empty = BTreeSet::new();
        assert!(refresh(&mut watcher, &mut watched, paths, &empty, &[]).contains(&path));
        let before = watched[&path];
        fs::rename(&path, dir.path().join("old")).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(refresh(&mut watcher, &mut watched, paths, &empty, &[]).contains(&path));
        assert_ne!(watched[&path], before);
    }

    #[test]
    fn decodes_mount_paths_without_treating_unmounted_directories_as_media() {
        let text = "12 1 0:22 / /run/media/user/My\\040Disk rw - vfat /dev/sdb1 rw\n\
                    13 1 0:23 / /run/media/other/Disk rw - vfat /dev/sdc1 rw\n\
                    14 1 0:24 / /run/media/user/parent/child rw - vfat /dev/sdd1 rw";
        assert_eq!(
            removable_mounts(text, &[PathBuf::from("/run/media/user")]),
            BTreeSet::from([PathBuf::from("/run/media/user/My Disk")])
        );
    }

    #[test]
    fn inventories_media_without_following_symlinks_or_scanning_exclusions() {
        let tmp = tempfile::tempdir().unwrap();
        let excluded = tmp.path().join("exclude");
        fs::create_dir(&excluded).unwrap();
        fs::write(excluded.join("no"), b"x").unwrap();
        let included = tmp.path().join("yes");
        fs::write(&included, b"x").unwrap();
        std::os::unix::fs::symlink(&included, tmp.path().join("link")).unwrap();
        let mut pending = BTreeMap::new();
        seed_mount(
            &mut pending,
            tmp.path(),
            &tmp.path().join("state"),
            &[excluded],
        );
        assert_eq!(pending.into_keys().collect::<Vec<_>>(), [included]);
    }
}
