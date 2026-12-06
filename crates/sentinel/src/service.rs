use crate::{health, host, integrity, privacy, scan};
use anyhow::{Context, Result};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

pub fn run(
    state: &Path,
    downloads: &[PathBuf],
    engine: scan::Engine,
    rules: Option<&Path>,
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
    let mut next_refresh = Instant::now();
    let mut next_privacy = next_refresh;
    let mut next_health = next_refresh;
    let mut next_integrity = next_refresh;
    let mut prior_integrity = Vec::new();
    let mut prior_privacy = BTreeSet::new();
    let mut pending = BTreeMap::new();
    let mut last_scan = Instant::now();
    if let Ok(report) = health::diagnose(true) {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let marker = state.join("last-boot");
        if std::fs::read_to_string(&marker).ok().as_deref() != Some(&boot) {
            host::record(
                state,
                "events.jsonl",
                serde_json::json!({
                    "category": "previous_boot_report", "timestamp_epoch": host::now(), "evidence": report,
                }),
            )?;
            let mut temporary = tempfile::NamedTempFile::new_in(state)?;
            std::io::Write::write_all(&mut temporary, boot.as_bytes())?;
            temporary.persist(&marker)?;
        }
    }
    while !stop.load(Ordering::Relaxed) {
        if dropped.swap(false, Ordering::Relaxed) {
            eprintln!("Filesystem event queue overflow; coverage gap");
        }
        let now = Instant::now();
        if now >= next_refresh {
            refresh(&mut watcher, &mut watched, downloads);
            next_refresh = now + Duration::from_secs(30);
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
        if last_scan.elapsed() >= Duration::from_secs(5)
            && let Some(path) = pending
                .iter()
                .find(|(_, due)| now >= **due)
                .map(|(path, _): (&PathBuf, &Instant)| path.clone())
        {
            pending.remove(&path);
            if path.is_file()
                && let Err(error) = scan::scan(state, &path, engine, rules)
            {
                eprintln!("Automatic scan: {error:#}");
            }
            last_scan = Instant::now();
        }
        match receive.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(event)) => enqueue(&mut pending, event, state, &watched),
            Ok(Err(error)) => {
                eprintln!("Filesystem monitor reported missed or inaccessible events: {error}")
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                anyhow::bail!("filesystem monitor disconnected")
            }
        }
    }
    Ok(())
}

fn refresh(watcher: &mut impl Watcher, watched: &mut BTreeSet<PathBuf>, downloads: &[PathBuf]) {
    let mut roots: BTreeSet<PathBuf> = downloads
        .iter()
        .filter(|path| path.is_dir())
        .cloned()
        .collect();
    if let Some(user) = std::env::var_os("USER") {
        for base in ["/run/media", "/media"] {
            let parent = Path::new(base).join(&user);
            for mount in std::fs::read_dir(parent).into_iter().flatten().flatten() {
                if mount.file_type().is_ok_and(|kind| kind.is_dir()) {
                    roots.insert(mount.path());
                }
            }
        }
    }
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

fn enqueue(
    pending: &mut BTreeMap<PathBuf, Instant>,
    event: Event,
    state: &Path,
    watched: &BTreeSet<PathBuf>,
) {
    use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
    let candidate = match event.kind {
        EventKind::Access(AccessKind::Close(AccessMode::Write)) => event.paths.first(),
        EventKind::Modify(ModifyKind::Name(RenameMode::To | RenameMode::Both))
        | EventKind::Create(_) => event.paths.last(),
        _ => None,
    };
    if let Some(path) = candidate
        && path.parent().is_some_and(|parent| watched.contains(parent))
        && !path.starts_with(state)
        && !matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("part" | "crdownload")
        )
        && (pending.len() < 128 || pending.contains_key(path))
    {
        pending.insert(path.to_owned(), Instant::now() + Duration::from_secs(3));
    }
}
