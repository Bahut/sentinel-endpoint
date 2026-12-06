use crate::{health, host, incidents, integrity, privacy, scan};
use anyhow::{Context, Result};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[derive(Default, Deserialize, Serialize)]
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
}

pub fn read_heartbeat(state: &Path) -> Result<Option<Heartbeat>> {
    let lock_path = state.join("collector.lock");
    if !lock_path.try_exists()? {
        return Ok(None);
    }
    let gate = host::private_file(&lock_path)?;
    match host::lock(&gate, true) {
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
    let (send, receive) = mpsc::sync_channel::<notify::Result<Event>>(128);
    let overflow = Arc::clone(&dropped);
    let mut watcher = notify::recommended_watcher(move |event| {
        if send.try_send(event).is_err() {
            overflow.store(true, Ordering::Relaxed);
        }
    })?;
    let mut watched = BTreeSet::new();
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
    let mut prior_integrity = Vec::new();
    let mut prior_incidents = BTreeSet::new();
    let mut prior_privacy = BTreeSet::new();
    let mut pending = BTreeMap::new();
    let mut last_scan = Instant::now();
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
            refresh(&mut watcher, &mut watched, downloads, &media, exclusions);
            for mount in media
                .difference(&mounts)
                .filter(|mount| watched.contains(*mount))
            {
                seed_mount(&mut pending, mount, state, exclusions);
            }
            mounts = media.intersection(&watched).cloned().collect();
            next_refresh = now + Duration::from_secs(5);
        }
        if now >= next_engine_probe {
            heartbeat.engine_error = engine
                .probe()
                .err()
                .map(|error| host::safe(&error.to_string()));
            next_engine_probe = now + Duration::from_secs(30);
        }
        if now >= next_heartbeat {
            heartbeat.timestamp = host::now();
            heartbeat.watched = watched.len();
            heartbeat.removable = mounts.len();
            heartbeat.queued = pending.len();
            let mut stage = tempfile::NamedTempFile::new_in(state)?;
            serde_json::to_writer(stage.as_file_mut(), &heartbeat)?;
            stage.persist(state.join("collector-status.json"))?;
            next_heartbeat = now + Duration::from_secs(10);
        }
        if now >= next_health {
            host::record(state, "telemetry.jsonl", health::snapshot())?;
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
        if heartbeat.engine_error.is_none()
            && last_scan.elapsed() >= Duration::from_secs(5)
            && let Some(path) = pending
                .iter()
                .find(|(_, due)| now >= **due)
                .map(|(path, _): (&PathBuf, &Instant)| path.clone())
        {
            pending.remove(&path);
            if watched.iter().any(|root| path.starts_with(root)) {
                match scan::scan_event(state, &path, engine, rules, isolation) {
                    Ok(detected) => {
                        heartbeat.completed_scans += 1;
                        heartbeat.detections += u64::from(detected);
                        heartbeat.last_scan_error = None;
                    }
                    Err(error) => {
                        eprintln!("Automatic scan: {error:#}");
                        heartbeat.last_scan_error = Some(host::safe(&error.to_string()));
                    }
                }
            }
            last_scan = Instant::now();
        }
        match receive.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(event)) => {
                heartbeat.coverage_loss +=
                    u64::from(enqueue(&mut pending, event, state, &watched, exclusions));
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

fn refresh(
    watcher: &mut impl Watcher,
    watched: &mut BTreeSet<PathBuf>,
    downloads: &[PathBuf],
    media: &BTreeSet<PathBuf>,
    exclusions: &[PathBuf],
) {
    let roots: BTreeSet<PathBuf> = downloads
        .iter()
        .chain(media)
        .filter(|path| path.symlink_metadata().is_ok_and(|md| md.is_dir()))
        .filter(|path| !exclusions.iter().any(|excluded| path.starts_with(excluded)))
        .cloned()
        .collect();
    for stale in watched.difference(&roots).cloned().collect::<Vec<_>>() {
        let _ = watcher.unwatch(&stale);
        watched.remove(&stale);
    }
    for root in roots.difference(watched).cloned().collect::<Vec<_>>() {
        match watcher.watch(&root, RecursiveMode::NonRecursive) {
            Ok(()) => {
                watched.insert(root);
            }
            Err(error) => eprintln!(
                "Cannot watch {}: {error}",
                host::safe(&root.to_string_lossy())
            ),
        }
    }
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

fn schedule(pending: &mut BTreeMap<PathBuf, Instant>, path: PathBuf) -> bool {
    if pending.len() >= 128 && !pending.contains_key(&path) {
        return false;
    }
    pending.insert(path, Instant::now() + Duration::from_secs(3));
    true
}

fn enqueue(
    pending: &mut BTreeMap<PathBuf, Instant>,
    event: Event,
    state: &Path,
    watched: &BTreeSet<PathBuf>,
    exclusions: &[PathBuf],
) -> bool {
    use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
    let candidate = match event.kind {
        EventKind::Access(AccessKind::Close(AccessMode::Write)) => event.paths.first(),
        EventKind::Modify(
            ModifyKind::Name(RenameMode::To | RenameMode::Both) | ModifyKind::Data(_),
        )
        | EventKind::Create(_) => event.paths.last(),
        _ => None,
    };
    if let Some(path) = candidate
        && path.parent().is_some_and(|parent| watched.contains(parent))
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
    use super::*;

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
