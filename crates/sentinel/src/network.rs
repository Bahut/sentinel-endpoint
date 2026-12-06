use crate::host;
use anyhow::{Result, bail};
use std::{net::IpAddr, path::Path};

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

pub fn report() -> Result<Vec<String>> {
    let sockets = host::text("/usr/bin/ss", &["-H", "-a", "-n", "-t", "-u", "-p"], 5)?;
    let mut lines = vec![
        "Socket snapshot: process attribution may be hidden by permissions.".into(),
        "Non-loopback listeners are exposure observations; firewalld policy is separate.".into(),
    ];
    lines.extend(sockets.lines().take(300).map(|line| {
        let label = if exposed(line) { "EXPOSURE | " } else { "" };
        format!("{label}{}", host::safe(line))
    }));
    match host::journal(&[
        "--since=-24h",
        "_COMM=sshd",
        "+",
        "_COMM=sshd-session",
        "+",
        "_COMM=sshd-auth",
    ]) {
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

fn exposed(line: &str) -> bool {
    let mut fields = line.split_whitespace();
    let Some((protocol, state, local)) = fields
        .next()
        .zip(fields.next())
        .zip(fields.nth(2))
        .map(|((protocol, state), local)| (protocol, state, local))
    else {
        return false;
    };
    if state != "LISTEN" && !(protocol == "udp" && state == "UNCONN") {
        return false;
    }
    let Some((host, _)) = local.rsplit_once(':') else {
        return false;
    };
    !host
        .trim_matches(['[', ']'])
        .split('%')
        .next()
        .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_exposure_from_loopback_and_connected_sockets() {
        assert!(exposed("tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*"));
        assert!(exposed("udp UNCONN 0 0 [::]:5353 [::]:*"));
        assert!(!exposed("tcp LISTEN 0 10 [::ffff:127.0.0.1]:22 *:*"));
        assert!(!exposed("tcp ESTAB 0 0 10.0.0.20:22 10.0.0.1:3422"));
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
