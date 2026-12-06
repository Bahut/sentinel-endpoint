use crate::{host, network, privacy};
use anyhow::Result;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
struct Finding {
    key: String,
    confidence: &'static str,
    detail: String,
}

fn finding(key: String, confidence: &'static str, detail: String) -> Finding {
    Finding {
        key,
        confidence,
        detail: host::safe(&detail),
    }
}

fn ssh_findings(entries: &[host::JournalEntry]) -> Vec<Finding> {
    let mut attempts: BTreeMap<IpAddr, Vec<(u64, bool)>> = BTreeMap::new();
    for entry in entries {
        let Some(message) = entry.message.as_str() else {
            continue;
        };
        let accepted = message.starts_with("Accepted ");
        if !accepted && !message.starts_with("Failed ") {
            continue;
        }
        let Some(peer) = message
            .rsplit_once(" from ")
            .and_then(|(_, peer)| peer.split_whitespace().next())
            .and_then(|peer| peer.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
        else {
            continue;
        };
        let Ok(timestamp) = entry.timestamp.parse::<u64>() else {
            continue;
        };
        if !peer.is_loopback() {
            attempts
                .entry(peer)
                .or_default()
                .push((timestamp, accepted));
        }
    }
    let mut signals = Vec::new();
    for (peer, mut events) in attempts {
        events.sort_unstable();
        let mut failures = std::collections::VecDeque::new();
        let mut peak = 0;
        for (time, accepted) in events {
            failures.retain(|earlier| time - earlier <= 600_000_000);
            if accepted {
                let when = time / 1_000_000;
                let count = failures.len();
                signals.push(finding(format!("ssh:{peer}:{time}"), if count >= 3 { "suspicious" } else { "observed" },
                    format!("SSH login accepted from {peer} at epoch {when}; {count} preceding failures from the same peer within 10 min. Check whether the login was expected.")));
                failures.clear();
            } else {
                failures.push_back(time);
                peak = peak.max(failures.len());
            }
        }
        if peak >= 3 {
            signals.push(finding(format!("ssh-failures:{peer}"), "suspicious",
                format!("{peak} SSH authentication failures from {peer} in a 10 min window. This does not establish intrusion.")));
        }
    }
    signals
}

fn process_hint(path: &Path) -> bool {
    path.starts_with("/tmp")
        || path.starts_with("/dev/shm")
        || path.starts_with("/var/tmp")
        || path.as_os_str().as_encoded_bytes().ends_with(b" (deleted)")
}

fn proc_executables(allow: &BTreeSet<PathBuf>) -> BTreeMap<u32, PathBuf> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .take(4096)
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            let exe = fs::read_link(entry.path().join("exe")).ok()?;
            (process_hint(&exe) && !allow.contains(&exe)).then_some((pid, exe))
        })
        .collect()
}

fn socket_findings(
    sockets: &str,
    baseline: Option<&BTreeSet<String>>,
    watch: &BTreeSet<IpAddr>,
    processes: &BTreeMap<u32, PathBuf>,
) -> Vec<Finding> {
    let mut signals = Vec::new();
    for line in sockets.lines() {
        if let Some(key) = network::listener_key(line)
            && baseline.is_some_and(|entries| !entries.contains(&key))
        {
            signals.push(finding(
                format!("listener:{key}"),
                "observed",
                format!("Listener outside baseline: {key}. Verify service ownership."),
            ));
        }
        let mut fields = line.split_whitespace();
        let Some(protocol) = fields.next() else {
            continue;
        };
        let Some(connection) = fields.next() else {
            continue;
        };
        let Some(peer) = fields.nth(3).and_then(network::address) else {
            continue;
        };
        if !watch.contains(&peer) {
            continue;
        }
        let pid = fields
            .flat_map(|field| field.split("pid=").skip(1))
            .filter_map(|pid| pid.split(',').next()?.parse::<u32>().ok())
            .find(|pid| processes.contains_key(pid));
        let direction = if protocol == "tcp" && connection == "SYN-SENT" {
            "outbound attempt"
        } else {
            "direction unknown"
        };
        let process = pid
            .and_then(|pid| processes.get(&pid))
            .map(|exe| format!("; associated executable {}", exe.display()))
            .unwrap_or_default();
        signals.push(finding(format!("peer:{peer}:{direction}:{pid:?}"), "suspicious",
            format!("Configured watchlist peer {peer} ({direction}){process}. Review the application before taking action.")));
    }
    signals
}

fn current(state: &Path, persistence: &[String]) -> (Vec<Finding>, Vec<String>) {
    let mut signals = Vec::new();
    let mut coverage = vec!["SSH journal and socket attribution depend on caller permissions; brief connections may be missed.".into()];
    let allow = privacy::allowlist(state).unwrap_or_else(|error| {
        coverage.push(format!("Executable allowlist unavailable: {error}"));
        BTreeSet::new()
    });
    let processes = proc_executables(&allow);
    match (network::sockets(), network::policy(state)) {
        (Ok(sockets), Ok((baseline, watch))) => {
            if baseline.is_none() {
                coverage.push("Listener baseline not configured.".into());
            }
            if watch.is_empty() {
                coverage.push("Peer watchlist is empty.".into());
            }
            signals.extend(socket_findings(
                &sockets,
                baseline.as_ref(),
                &watch,
                &processes,
            ));
        }
        (Err(error), _) | (_, Err(error)) => {
            coverage.push(format!("Network evidence unavailable: {error}"))
        }
    }
    match network::ssh("--since=-15min") {
        Ok(entries) => {
            if entries.is_empty() {
                coverage.push("No SSH authentication entries visible in this window.".into());
            }
            signals.extend(ssh_findings(&entries));
        }
        Err(error) => coverage.push(format!("SSH journal unavailable: {error}")),
    }
    for (pid, executable) in processes {
        signals.push(finding(format!("process:{pid}:{}", executable.display()), "suspicious",
            format!("PID {pid} runs a temporary or deleted executable: {}. This can be normal after updates or during development.", executable.display())));
    }
    for line in persistence.iter().filter(|line| {
        (line.starts_with("new | ") || line.starts_with("changed | "))
            && !line.contains("match installed RPM metadata")
    }) {
        signals.push(finding(
            format!("integrity:{line}"),
            "suspicious",
            format!(
                "Persistence/identity baseline difference: {line}. Review the change and its owner."
            ),
        ));
    }
    signals.truncate(64);
    (signals, coverage)
}

pub fn record(state: &Path, prior: &mut BTreeSet<String>, persistence: &[String]) -> Result<()> {
    let (findings, _) = current(state, persistence);
    let mut next = BTreeSet::new();
    let history = if prior.is_empty() {
        host::history_raw(state, "events.jsonl")?
    } else {
        Vec::new()
    };
    for item in findings {
        let already_logged = history
            .iter()
            .filter_map(|row| serde_json::from_str::<serde_json::Value>(row).ok())
            .any(|row| row["category"] == "incident" && row["finding"]["key"] == item.key);
        if !prior.contains(&item.key) && !already_logged && !next.contains(&item.key) {
            host::record(
                state,
                "events.jsonl",
                serde_json::json!({
                    "category": "incident", "timestamp_epoch": host::now(), "finding": item,
                }),
            )?;
        }
        next.insert(item.key);
    }
    *prior = next;
    Ok(())
}

/// Korelasi bukti; hasilnya selalu saran tinjauan, tidak pernah memicu tindakan otomatis.
pub struct Correlation {
    pub level: &'static str,
    pub text: String,
}

/// `integrity_at`: waktu pemeriksaan integritas terakhir yang menemukan perbedaan.
/// `signatures`: (epoch, sumber) untuk deteksi tanda tangan terkonfirmasi.
fn correlate(
    findings: &[Finding],
    integrity_at: Option<u64>,
    signatures: &[(u64, String)],
) -> Vec<Correlation> {
    let drift = findings.iter().any(|f| f.key.starts_with("integrity:"));
    let mut out = Vec::new();
    for finding in findings
        .iter()
        .filter(|f| f.key.starts_with("ssh:") && !f.key.starts_with("ssh-failures:"))
    {
        let mut parts = finding.key.splitn(3, ':').skip(1);
        let (Some(peer), Some(time)) = (
            parts.next(),
            parts.next().and_then(|t| t.parse::<u64>().ok()),
        ) else {
            continue;
        };
        let accepted = time / 1_000_000;
        if drift && integrity_at.is_some_and(|at| (accepted..=accepted + 1800).contains(&at)) {
            out.push(Correlation { level: "suspicious", text: format!(
                "Perbedaan baseline persistensi terdeteksi dalam 30 menit setelah login SSH dari {peer} (epoch {accepted}). Korelasi waktu bukan bukti sebab-akibat; periksa apakah keduanya Anda lakukan.") });
        }
    }
    if drift && let Some(at) = integrity_at {
        for (when, source) in signatures
            .iter()
            .filter(|(when, _)| when.abs_diff(at) <= 3600)
        {
            out.push(Correlation { level: "suspicious", text: format!(
                "Tanda tangan antivirus terkonfirmasi ({source}, epoch {when}) berdekatan dalam 1 jam dengan perbedaan baseline persistensi. Periksa apakah berkas tersebut memengaruhi entri persistensi.") });
        }
    }
    for finding in findings
        .iter()
        .filter(|f| f.key.starts_with("peer:") && f.key.ends_with(')') && !f.key.ends_with("None"))
    {
        out.push(Correlation {
            level: "suspicious",
            text: format!(
                "Proses dari lokasi sementara/dihapus berhubungan dengan peer daftar pantau: {}",
                finding.detail
            ),
        });
    }
    out
}

pub fn report(state: &Path) -> Result<Vec<String>> {
    let history = host::history_raw(state, "events.jsonl")?;
    let events = history
        .iter()
        .filter_map(|row| serde_json::from_str::<serde_json::Value>(row).ok())
        .collect::<Vec<_>>();
    let persistence = events
        .iter()
        .rev()
        .find(|row| row["category"] == "integrity_check")
        .and_then(|row| row["evidence"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|line| line.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let (findings, mut lines) = current(state, &persistence);
    let integrity_at = events
        .iter()
        .rev()
        .find(|r| {
            r["category"] == "integrity_check"
                && r["evidence"].as_array().is_some_and(|e| !e.is_empty())
        })
        .and_then(|r| r["timestamp_epoch"].as_u64());
    let signatures = events
        .iter()
        .filter(|r| r["category"] == "antivirus_signature" && r["quarantine_copy"].is_string())
        .filter_map(|r| {
            Some((
                r["timestamp_epoch"]
                    .as_u64()
                    .or(r["evidence"]["timestamp_epoch"].as_u64())?,
                host::safe(r["evidence"]["source_display"].as_str().unwrap_or("?")),
            ))
        })
        .collect::<Vec<_>>();
    if !events.iter().any(|r| r["category"] == "integrity_check") {
        lines.push("Baseline persistensi belum dibuat atau belum dibandingkan: perubahan persistensi tidak terpantau. Jalankan `sentinel integrity baseline` setelah meninjau sistem.".into());
    }
    let correlated = correlate(&findings, integrity_at, &signatures);
    lines.push("== Terkonfirmasi (tanda tangan antivirus; salinan karantina tersimpan) ==".into());
    let confirmed = signatures.len();
    lines.push(format!("{confirmed} deteksi tanda tangan terkonfirmasi dalam riwayat terbaca; heuristik/PUA/allowlist tidak dihitung."));
    lines.push("== Berkorelasi (mencurigakan, perlu tinjauan; bukan bukti kompromi) ==".into());
    if correlated.is_empty() {
        lines.push("Tidak ada korelasi lintas sumber saat ini.".into());
    }
    lines.extend(
        correlated
            .iter()
            .map(|c| format!("[{}] {}", c.level, host::safe(&c.text))),
    );
    lines.push("== Sinyal tunggal ==".into());
    if !persistence.is_empty() {
        lines.push("Persistence findings use the last recorded integrity comparison.".into());
    }
    lines.push(
        "Current evidence (observations and suspicion never trigger automatic actions):".into(),
    );
    lines.extend(
        findings
            .into_iter()
            .map(|item| format!("[{}] {}", item.confidence, item.detail)),
    );
    lines.push("Recent incident/signature history:".into());
    for row in events.iter().rev() {
        if row["category"] == "incident" {
            lines.push(format!(
                "[{}] {}",
                row["finding"]["confidence"].as_str().unwrap_or("unknown"),
                host::safe(row["finding"]["detail"].as_str().unwrap_or("unavailable"))
            ));
        } else if row["category"] == "antivirus_signature" {
            let sig = row["evidence"]["signature"].as_str().unwrap_or("unknown");
            let confidence = if sig.starts_with("Heuristics.")
                || sig.starts_with("PUA.")
                || row["allowlisted"] == true
            {
                "observation"
            } else {
                "signature detected"
            };
            lines.push(format!("[{confidence}] {}", host::safe(sig)));
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_persistence_drift_only_after_the_ssh_login_and_within_the_window() {
        let ssh = finding(
            "ssh:203.0.113.9:1000000000000000".into(),
            "observed",
            "login".into(),
        );
        let drift = finding(
            "integrity:changed | /home/u/.bashrc".into(),
            "suspicious",
            "d".into(),
        );
        let list = [ssh, drift];
        assert_eq!(correlate(&list, Some(1_000_000_000 + 600), &[]).len(), 1);
        assert!(correlate(&list, Some(1_000_000_000 - 5), &[]).is_empty());
        assert!(correlate(&list, Some(1_000_000_000 + 4000), &[]).is_empty());
        assert!(correlate(&list[..1], Some(1_000_000_000 + 60), &[]).is_empty());
        let sig = [(1_000_000_100, "/tmp/x".to_string())];
        assert_eq!(correlate(&list[1..], Some(1_000_000_200), &sig).len(), 1);
    }

    #[test]
    fn correlates_same_peer_and_time_without_confusing_other_peers() {
        let entries = [
            (1, "Failed password for user from 203.0.113.1 port 100 ssh2"),
            (
                30,
                "Failed password for user from 203.0.113.1 port 101 ssh2",
            ),
            (
                70,
                "Failed password for user from 203.0.113.1 port 102 ssh2",
            ),
            (
                80,
                "Accepted publickey for user from 203.0.113.2 port 103 ssh2",
            ),
            (
                120,
                "Accepted publickey for user from 203.0.113.1 port 104 ssh2",
            ),
        ]
        .map(|(time, message)| host::JournalEntry {
            timestamp: (time * 1_000_000).to_string(),
            message: message.into(),
        });
        let found = ssh_findings(&entries);
        assert!(found.iter().any(
            |item| item.key.starts_with("ssh:203.0.113.1:") && item.confidence == "suspicious"
        ));
        assert!(
            found
                .iter()
                .any(|item| item.key.starts_with("ssh:203.0.113.2:")
                    && item.confidence == "observed")
        );
    }

    #[test]
    fn labels_only_syn_sent_as_an_outbound_attempt() {
        let watch = BTreeSet::from(["203.0.113.5".parse().unwrap()]);
        let sockets = "tcp SYN-SENT 0 0 192.0.2.10:5000 203.0.113.5:443 users:((\"app\",pid=7,fd=3))\ntcp ESTAB 0 0 192.0.2.10:5001 203.0.113.5:443";
        let findings = socket_findings(
            sockets,
            None,
            &watch,
            &BTreeMap::from([(7, "/tmp/app".into())]),
        );
        assert!(
            findings[0].detail.contains("outbound attempt")
                && findings[0].detail.contains("/tmp/app")
        );
        assert!(findings[1].detail.contains("direction unknown"));
    }
}
