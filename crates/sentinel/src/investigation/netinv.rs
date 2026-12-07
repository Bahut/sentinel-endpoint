//! Read-only network investigation built on `/proc/net` and the existing audit helpers.
//!
//! No scanning, no probing of remote hosts, no traffic capture. Only sockets that exist on this
//! machine are listed, and process attribution is limited to what the current user may read.
use super::store;
use crate::{audit, host};
use anyhow::Result;
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeSet, fs, path::Path};

const SNAPSHOTS: &str = "investigation-listeners.jsonl";
const FLIP_THRESHOLD: usize = 3;

#[derive(Clone, Debug, Serialize)]
pub struct Listener {
    pub key: String,
    pub proto: &'static str,
    pub port: u16,
    /// `loopback`, `exposed` (bound beyond loopback) or `docker-published`.
    pub scope: &'static str,
    pub process: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct NetworkReport {
    pub listeners: Vec<Listener>,
    pub exposed: usize,
    pub unattributed: usize,
    /// Keys added or removed since the previous recorded snapshot.
    pub changed_since_last: Vec<String>,
    /// Keys that appeared and disappeared at least [`FLIP_THRESHOLD`] times in recent snapshots.
    pub unstable: Vec<String>,
    pub related_incidents: Vec<String>,
    pub limitations: Vec<String>,
}

/// Number of presence transitions of each key across ordered snapshots.
pub fn flips(snapshots: &[BTreeSet<String>]) -> std::collections::BTreeMap<String, usize> {
    let mut count = std::collections::BTreeMap::new();
    for pair in snapshots.windows(2) {
        for key in pair[0].symmetric_difference(&pair[1]) {
            *count.entry(key.clone()).or_insert(0) += 1;
        }
    }
    count
}

fn snapshot_sets(state: &Path) -> Vec<BTreeSet<String>> {
    host::history_tail(state, SNAPSHOTS, 200)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| {
            Some(
                v["keys"]
                    .as_array()?
                    .iter()
                    .filter_map(|k| k.as_str().map(str::to_owned))
                    .collect(),
            )
        })
        .collect()
}

/// Inventory the listeners now. With `record`, also store a snapshot so later runs can see change.
pub fn investigate(state: &Path, record: bool, now: u64) -> Result<NetworkReport> {
    let mut all = Vec::new();
    for (file, tcp) in [
        ("tcp", true),
        ("tcp6", true),
        ("udp", false),
        ("udp6", false),
    ] {
        if let Ok(text) = fs::read_to_string(format!("/proc/net/{file}")) {
            all.extend(audit::parse_listeners(&text, tcp));
        }
    }
    let (owners, docker, unreadable) = audit::process_names();
    let docker_ports: BTreeSet<u16> = docker.iter().map(|d| d.1).collect();
    let mut seen = BTreeSet::new();
    let mut listeners = Vec::new();
    for l in &all {
        let proto = if l.tcp { "tcp" } else { "udp" };
        let scope = if docker_ports.contains(&l.port) && !l.local {
            "docker-published"
        } else if l.local {
            "loopback"
        } else {
            "exposed"
        };
        let process = owners.get(&l.inode).cloned();
        let key = format!(
            "{proto}/{}/{scope}/{}",
            l.port,
            process
                .as_deref()
                .unwrap_or("?")
                .split(" (")
                .next()
                .unwrap_or("?")
        );
        if seen.insert(key.clone()) {
            listeners.push(Listener {
                key,
                proto,
                port: l.port,
                scope,
                process,
            });
        }
    }
    listeners.sort_by(|a, b| {
        (a.scope != "exposed", a.port, a.proto).cmp(&(b.scope != "exposed", b.port, b.proto))
    });
    let keys: BTreeSet<String> = listeners.iter().map(|l| l.key.clone()).collect();
    let history = snapshot_sets(state);
    let changed_since_last = history
        .last()
        .map(|prev| prev.symmetric_difference(&keys).cloned().collect())
        .unwrap_or_default();
    let mut with_now = history.clone();
    with_now.push(keys.clone());
    let unstable: Vec<String> = flips(&with_now)
        .into_iter()
        .filter(|(_, n)| *n >= FLIP_THRESHOLD)
        .map(|(k, _)| k)
        .collect();
    if record {
        host::record(
            state,
            SNAPSHOTS,
            json!({"category": "listener_snapshot", "keys": keys, "timestamp_epoch": now}),
        )?;
    }
    let related_incidents = store::load(state)
        .map(|s| {
            s.incidents
                .iter()
                .filter(|i| i.category == "network_activity")
                .take(10)
                .map(|i| format!("{} {}", i.id, i.summary))
                .collect()
        })
        .unwrap_or_default();
    let mut limitations = vec![
        "Only sockets on this machine are listed; no remote scanning or traffic inspection is performed.".to_owned(),
        "Process names are shown only for processes this user can read; root-owned and docker-proxy listeners are unattributed.".to_owned(),
        "'exposed' means bound beyond loopback; firewall reachability is not evaluated.".to_owned(),
    ];
    if unreadable > 0 {
        limitations.push(format!(
            "{unreadable} process(es) could not be inspected for socket ownership."
        ));
    }
    if history.is_empty() {
        limitations.push(
            "No earlier snapshot exists, so change and instability detection start from this run."
                .to_owned(),
        );
    }
    Ok(NetworkReport {
        exposed: listeners.iter().filter(|l| l.scope != "loopback").count(),
        unattributed: listeners.iter().filter(|l| l.process.is_none()).count(),
        listeners,
        changed_since_last,
        unstable,
        related_incidents,
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn flip_counting_finds_unstable_listeners_only() {
        let snaps = [
            set(&["a", "b"]),
            set(&["a"]),
            set(&["a", "b"]),
            set(&["a"]),
            set(&["a", "b"]),
        ];
        let counts = flips(&snaps);
        assert_eq!(counts.get("b"), Some(&4));
        assert_eq!(
            counts.get("a"),
            None,
            "a stable listener has no transitions"
        );
    }

    #[test]
    fn snapshots_are_recorded_only_on_request_and_changes_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let first = investigate(dir.path(), false, 1_800_000_000).unwrap();
        assert!(
            first
                .listeners
                .iter()
                .any(|l| l.port == port && l.scope == "loopback")
        );
        assert!(
            host::history_tail(dir.path(), SNAPSHOTS, 10)
                .unwrap()
                .is_empty(),
            "no snapshot without record=true"
        );
        investigate(dir.path(), true, 1_800_000_001).unwrap();
        drop(listener);
        let after = investigate(dir.path(), false, 1_800_000_002).unwrap();
        assert!(
            after
                .changed_since_last
                .iter()
                .any(|k| k.contains(&format!("/{port}/loopback")))
        );
        assert!(
            after
                .limitations
                .iter()
                .any(|l| l.contains("no remote scanning"))
        );
    }
}
