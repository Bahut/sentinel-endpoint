use crate::host;
use anyhow::Result;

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
}
