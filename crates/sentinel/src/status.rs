use crate::{host, scan, service};
use std::{fs, io::Read, path::Path};

pub fn report(state: &Path) -> Vec<String> {
    let mut lines = vec![format!("SENTINEL {}", env!("CARGO_PKG_VERSION"))];
    // Weaknesses the collector heartbeat cannot show (stale/unreadable signatures, inactive on-access scanner).
    let degraded = crate::desktop::protection(state).degraded;
    match service::read_heartbeat(state) {
        Ok(Some(beat)) => {
            let age = host::now().saturating_sub(beat.timestamp);
            let status = if age > 90 {
                "stale heartbeat"
            } else if beat.watched == 0 {
                "no watched directories"
            } else if beat.engine_error.is_some() {
                "scanner unavailable"
            } else if beat.coverage_loss > 0 || beat.last_scan_error.is_some() {
                "running with coverage gaps"
            } else if !degraded.is_empty() {
                "watching with a reachable scanner, but protection is DEGRADED (see below)"
            } else {
                "watching with a reachable scanner"
            };
            lines.push(format!("SENTINEL inotify: {status} | heartbeat {age}s | {} watches, {} isolation roots, {} removable mounts, {} queued",
                beat.watched, beat.isolation_roots, beat.removable, beat.queued));
            lines.push(format!("{}: {} scans completed, {} detections/observations, {} coverage-loss notifications",
                host::safe(&beat.engine), beat.completed_scans, beat.detections, beat.coverage_loss));
            for problem in [beat.engine_error, beat.last_scan_error].iter().flatten() {
                lines.push(format!("Collector error: {}", host::safe(problem)));
            }
        }
        Ok(None) => lines.push("SENTINEL inotify: collector not running".into()),
        Err(error) => lines.push(format!("SENTINEL inotify: health unknown ({error})")),
    }
    lines.extend(
        degraded
            .into_iter()
            .map(|reason| format!("Degraded: {reason}")),
    );
    for engine in [scan::Engine::Clamd, scan::Engine::Clamav] {
        let message = match engine.probe() {
            Ok(version) => version,
            Err(error) => format!("unavailable ({error})"),
        };
        lines.push(format!("{engine:?}: {message}"));
    }
    let build = ["daily.cld", "daily.cvd"]
        .iter()
        .filter_map(|name| {
            let path = Path::new("/var/lib/clamav").join(name);
            daily_header(&path)
        })
        .max_by_key(|(version, _)| *version);
    lines.push(match build {
        Some((version, built)) if built <= host::now() => {
            let hours = (host::now() - built) / 3600;
            let freshness = if hours >= 72 {
                "stale (72h or older)"
            } else {
                "recent"
            };
            format!("Daily database on disk: version {version}; built {hours}h ago ({freshness})")
        }
        Some((version, _)) => {
            format!("Daily database on disk: version {version}; build timestamp is in the future")
        }
        None => "Daily database build time unavailable".into(),
    });
    lines.extend(units(
        false,
        &[
            "clamd@scan.service",
            "clamav-clamonacc.service",
            "clamav-freshclam.service",
            "clamav-freshclam-once.timer",
            "sentinel-system.timer",
        ],
    ));
    lines.extend(units(true, &["sentinel.service"]));
    let mode = fanotify_mode();
    lines.push(format!(
        "Fanotify: {mode}; a running unit alone does not verify every mark."
    ));
    let size = |p: &Path| {
        walkdir::WalkDir::new(p)
            .follow_links(false)
            .max_depth(4)
            .into_iter()
            .flatten()
            .filter_map(|e| e.metadata().ok().filter(|m| m.is_file()).map(|m| m.len()))
            .sum::<u64>()
    };
    lines.push(format!(
        "Penyimpanan state: {} KiB total (telemetri dibatasi ±2 MiB; arsip event {} KiB tidak dihapus otomatis, karantina {} KiB)",
        size(state) / 1024,
        size(&state.join("events-archive")) / 1024,
        size(&state.join("quarantine")) / 1024
    ));
    lines.push(String::new());
    lines.extend(crate::health::summary());
    lines
}

pub(crate) fn fanotify_mode() -> &'static str {
    fs::read_to_string("/etc/clamd.d/scan.conf")
        .ok()
        .map(|text| {
            if text
                .lines()
                .filter_map(|line| line.split_once(char::is_whitespace))
                .any(|(key, value)| key == "OnAccessPrevention" && value.trim() == "yes")
            {
                "prevention requested"
            } else {
                "observation configured"
            }
        })
        .unwrap_or("configuration unavailable")
}

pub(crate) fn daily_header(path: &Path) -> Option<(u32, u64)> {
    let mut header = [0_u8; 512];
    fs::File::open(path).ok()?.read_exact(&mut header).ok()?;
    let text = std::str::from_utf8(&header).ok()?;
    let mut fields = text.trim().split(':');
    if fields.next()? != "ClamAV-VDB" {
        return None;
    }
    let version = fields.nth(1)?.parse().ok()?;
    let timestamp = fields.nth(5)?.trim().parse().ok()?;
    Some((version, timestamp))
}

pub fn doctor() -> Vec<String> {
    let mut lines = [
        "pw-dump",
        "ss",
        "journalctl",
        "notify-send",
        "clamscan",
        "clamdscan",
        "clamonacc",
        "freshclam",
        "yara",
        "firewall-cmd",
        "nvidia-smi",
        "curl",
    ]
    .into_iter()
    .map(|tool| {
        let found = ["/usr/bin", "/usr/sbin"]
            .iter()
            .any(|directory| Path::new(directory).join(tool).is_file());
        format!(
            "{tool}: {}",
            if found { "installed" } else { "unavailable" }
        )
    })
    .collect::<Vec<_>>();
    lines.push("GPU metrics depend on the loaded driver. Journal and process coverage depend on permissions.".into());
    lines.push(install_layout(
        std::env::var_os("HOME").as_deref().map(Path::new),
        Path::new("/usr/bin/sentinel").is_file(),
    ));
    lines
}

/// Describe which install layouts are present. Two layouts at once is reported, never changed here.
fn install_layout(home: Option<&Path>, packaged: bool) -> String {
    let user = home.is_some_and(|home| {
        home.join(".local/lib/sentinel/installed-by-sentinel")
            .is_file()
    });
    match (user, packaged) {
        (true, true) => "install layout: BOTH a user-level install (~/.local) and a packaged install (/usr/bin) exist; ~/.local/bin wins in PATH and the user unit overrides the packaged one. Keep one: see the migration guide".into(),
        (true, false) => "install layout: user-level (~/.local)".into(),
        (false, true) => "install layout: packaged (/usr/bin)".into(),
        (false, false) => "install layout: not installed by SENTINEL packaging (development build)".into(),
    }
}

fn units(user: bool, names: &[&str]) -> Vec<String> {
    let mut args = vec![
        "show",
        "--no-pager",
        "--property=Id,ActiveState,SubState,Result,UnitFileState",
    ];
    if user {
        args.insert(0, "--user");
    }
    args.extend_from_slice(names);
    match host::text("/usr/bin/systemctl", &args, 4) {
        Ok(output) => output
            .trim()
            .split("\n\n")
            .filter(|block| !block.is_empty())
            .map(|block| host::safe(&block.lines().collect::<Vec<_>>().join(" | ")))
            .collect(),
        Err(error) => vec![format!("Service health unavailable: {error}")],
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn install_layout_reports_each_combination() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(".local/lib/sentinel");
        assert!(super::install_layout(Some(dir.path()), false).contains("development build"));
        assert!(super::install_layout(Some(dir.path()), true).contains("packaged (/usr/bin)"));
        std::fs::create_dir_all(&marker).unwrap();
        std::fs::write(marker.join("installed-by-sentinel"), "x").unwrap();
        assert!(super::install_layout(Some(dir.path()), false).contains("user-level"));
        assert!(super::install_layout(Some(dir.path()), true).contains("BOTH"));
        assert!(super::install_layout(None, false).contains("development build"));
    }

    use super::*;

    #[test]
    fn reads_database_build_age_from_header_not_file_mtime() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut bytes = b"ClamAV-VDB:06 Dec 2026 06-28 +0000:28203:355834:90:X:X:svc.clamav-publisher:1796538527".to_vec();
        bytes.resize(512, b' ');
        fs::write(tmp.path(), bytes).unwrap();
        assert_eq!(daily_header(tmp.path()), Some((28203, 1796538527)));
    }
}
