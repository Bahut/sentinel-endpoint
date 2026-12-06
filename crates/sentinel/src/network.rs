use crate::host;
use anyhow::{Result, bail};
use std::{collections::BTreeSet, io::Read, net::IpAddr, path::Path};

fn rule(ip: IpAddr, zone: &str) -> Result<String> {
    if zone.is_empty()
        || zone.len() > 32
        || !zone
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        bail!("invalid firewalld zone");
    }
    let ip = ip.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        bail!("only non-loopback unicast source IPs are supported");
    }
    let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
    Ok(format!(
        "rule family=\"{family}\" source address=\"{ip}\" drop"
    ))
}

pub fn firewall(state: &Path, ip: IpAddr, zone: &str, seconds: u32) -> Result<String> {
    let rule = rule(ip, zone)?;
    if !(30..=3600).contains(&seconds) {
        bail!("runtime block must expire after 30–3600 seconds");
    }
    let zone_option = format!("--zone={zone}");
    let operation = format!("--add-rich-rule={rule}");
    let timeout = format!("--timeout={seconds}s");
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "firewall_block_request",
            "source": ip, "zone": zone, "expires_after_seconds": seconds,
        }),
    )?;
    let result = host::text(
        "/usr/bin/firewall-cmd",
        &[&zone_option, &operation, &timeout],
        45,
    );
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "firewall_block_result",
            "source": ip, "zone": zone, "success": result.is_ok(),
        }),
    )?;
    result.map(|text| {
        format!(
            "firewalld runtime block result: {}",
            host::safe(text.trim())
        )
    })
}

pub fn sockets() -> Result<String> {
    host::text("/usr/bin/ss", &["-H", "-a", "-n", "-t", "-u", "-p"], 5)
}

pub fn baseline(state: &Path) -> Result<Vec<String>> {
    use anyhow::Context;
    let listeners = sockets()?
        .lines()
        .filter_map(listener_key)
        .collect::<BTreeSet<_>>();
    let mut temporary = tempfile::NamedTempFile::new_in(state)?;
    serde_json::to_writer(temporary.as_file_mut(), &listeners)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(state.join("network-baseline.json"))
        .context("network baseline already exists or cannot be written")?;
    Ok(vec![format!(
        "Baseline saved: {} non-loopback endpoints.",
        listeners.len()
    )])
}

pub fn report(state: &Path) -> Result<Vec<String>> {
    let sockets = sockets()?;
    let (baseline, watch_ips) = policy(state)?;
    let mut lines = vec![
        "Socket snapshot: process attribution may be hidden by permissions.".into(),
        "Non-loopback listeners are exposure observations; firewalld policy is separate.".into(),
    ];
    let mut observations = Vec::new();
    let mut ordinary = Vec::new();
    for line in sockets.lines() {
        let label = socket_label(line, baseline.as_ref(), &watch_ips);
        let formatted = format!("{label}{}", host::safe(line));
        if label.is_empty() {
            if ordinary.len() < 300 {
                ordinary.push(formatted);
            }
        } else if observations.len() < 300 {
            observations.push(formatted);
        }
    }
    lines.extend(observations.into_iter().chain(ordinary).take(300));
    lines.push(format!(
        "Socket baseline: {}; configured peer IPs: {}",
        if baseline.is_some() {
            "loaded"
        } else {
            "not set"
        },
        watch_ips.len()
    ));
    match ssh("--since=-24h") {
        Ok(entries) => {
            lines.push(format!(
                "SSH: {} visible journal entries (last 24h, up to 350)",
                entries.len()
            ));
            for entry in entries
                .iter()
                .filter(|entry| entry.message.as_str().is_some_and(relevant_ssh))
                .take(30)
            {
                lines.push(format!(
                    "{} | {}",
                    host::journal_time(entry),
                    host::safe(entry.message.as_str().unwrap_or_default())
                ));
            }
        }
        Err(error) => lines.push(format!("SSH journal unavailable: {error}")),
    }
    Ok(lines)
}

pub fn ssh(since: &str) -> Result<Vec<host::JournalEntry>> {
    host::journal(&[
        since,
        "_SYSTEMD_UNIT=sshd.service",
        "+",
        "_EXE=/usr/sbin/sshd",
        "+",
        "_EXE=/usr/libexec/openssh/sshd-session",
        "+",
        "_EXE=/usr/libexec/openssh/sshd-auth",
    ])
}

pub fn policy(state: &Path) -> Result<(Option<BTreeSet<String>>, BTreeSet<IpAddr>)> {
    let baseline_file = state.join("network-baseline.json");
    let baseline: Option<BTreeSet<String>> = if baseline_file.try_exists()? {
        Some(serde_json::from_reader(
            host::private_file(&baseline_file)?.take(256 * 1024),
        )?)
    } else {
        None
    };
    let mut watch_ips = BTreeSet::new();
    let watchlist = state.join("watch-ips.txt");
    if watchlist.try_exists()? {
        let mut text = String::new();
        host::private_file(&watchlist)?
            .take(64 * 1024 + 1)
            .read_to_string(&mut text)?;
        if text.len() > 64 * 1024 {
            bail!("watch-ips.txt exceeds the size limit");
        }
        for line in text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            watch_ips.insert(line.parse::<IpAddr>()?.to_canonical());
        }
    }
    Ok((baseline, watch_ips))
}

fn relevant_ssh(message: &str) -> bool {
    [
        "Failed password",
        "Invalid user",
        "Accepted ",
        "authentication failure",
        "maximum authentication attempts",
    ]
    .iter()
    .any(|pattern| message.contains(pattern))
}

pub fn listener_key(line: &str) -> Option<String> {
    let mut fields = line.split_whitespace();
    let protocol = fields.next()?;
    let state = fields.next()?;
    let local = fields.nth(2)?;
    if state != "LISTEN" && !(protocol == "udp" && state == "UNCONN") {
        return None;
    }
    if address(local).is_some_and(|ip| ip.is_loopback()) {
        return None;
    }
    Some(format!("{protocol} {local}"))
}

pub fn address(endpoint: &str) -> Option<IpAddr> {
    endpoint
        .rsplit_once(':')?
        .0
        .trim_matches(['[', ']'])
        .split('%')
        .next()?
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

fn socket_label(
    line: &str,
    baseline: Option<&BTreeSet<String>>,
    watch: &BTreeSet<IpAddr>,
) -> &'static str {
    if let Some(key) = listener_key(line) {
        if baseline.is_some_and(|entries| !entries.contains(&key)) {
            "NEW LISTENER | "
        } else {
            "EXPOSURE | "
        }
    } else if line
        .split_whitespace()
        .nth(5)
        .and_then(address)
        .is_some_and(|peer| watch.contains(&peer))
    {
        "WATCHLIST PEER (direction unknown) | "
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_exposure_from_loopback_and_connected_sockets() {
        let line = "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*";
        assert!(listener_key(line).is_some());
        assert!(listener_key("udp UNCONN 0 0 [::]:5353 [::]:*").is_some());
        assert!(listener_key("tcp LISTEN 0 10 [::ffff:127.0.0.1]:22 *:*").is_none());
        let peer = "tcp ESTAB 0 0 10.0.0.20:22 10.0.0.1:3422";
        assert!(listener_key(peer).is_none());
        assert!(
            socket_label(line, Some(&BTreeSet::new()), &BTreeSet::new())
                .starts_with("NEW LISTENER")
        );
        assert!(
            socket_label(peer, None, &BTreeSet::from(["10.0.0.1".parse().unwrap()]))
                .starts_with("WATCHLIST PEER")
        );
    }

    #[test]
    fn builds_only_a_single_valid_typed_source_rule() {
        assert_eq!(
            rule("203.0.113.4".parse().unwrap(), "FedoraWorkstation").unwrap(),
            r#"rule family="ipv4" source address="203.0.113.4" drop"#
        );
        assert!(rule("::1".parse().unwrap(), "public").is_err());
        assert!(rule("203.0.113.4".parse().unwrap(), "public --permanent").is_err());
    }
}
