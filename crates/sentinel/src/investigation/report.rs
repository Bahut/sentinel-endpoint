//! Case reports: structured JSON and a self-contained, script-free HTML rendering.
//!
//! Reports stay on this machine until the user exports them. All event text is untrusted: the HTML
//! renderer escapes every dynamic value and the page declares a CSP that forbids scripts, fonts,
//! images and any network access.
use super::{cases, evidence, model::Severity, store};
use crate::host;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

pub const SCHEMA: u32 = 1;

/// Replaces identifying details with stable placeholders.
#[derive(Clone, Debug, Default)]
pub struct Redactor {
    pub user: Option<String>,
    pub home: Option<String>,
    pub host: Option<String>,
}

impl Redactor {
    pub fn from_environment() -> Self {
        let user = fs::read_to_string("/etc/passwd").ok().and_then(|t| {
            t.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.get(2).copied() == Some(&host::uid().to_string())).then(|| f[0].to_owned())
            })
        });
        Self {
            user,
            home: std::env::var("HOME").ok().filter(|h| h.len() > 1),
            host: fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty()),
        }
    }

    pub fn apply(&self, text: &str) -> String {
        let mut out = text.to_owned();
        if let Some(home) = &self.home {
            out = out.replace(home.as_str(), "~");
        }
        for (needle, label) in [(&self.user, "<user>"), (&self.host, "<host>")] {
            if let Some(n) = needle.as_ref().filter(|n| n.len() >= 3) {
                out = out.replace(n.as_str(), label);
            }
        }
        redact_ips(&out)
    }
}

fn is_ip_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == '.' || c == ':'
}

/// Replace IPv4 and IPv6 literals with `<ip>`. Conservative: plain times (`12:30:45`) and versions
/// (`1.2.3`) are left alone.
pub fn redact_ips(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if !is_ip_char(chars[i])
            || (i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_'))
        {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let mut j = i;
        while j < chars.len() && is_ip_char(chars[j]) {
            j += 1;
        }
        let token: String = chars[i..j].iter().collect();
        let trimmed = token.trim_end_matches(['.', ':']);
        let v4 = {
            let parts: Vec<&str> = trimmed.split('.').collect();
            parts.len() == 4
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.len() <= 3
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && p.parse::<u16>().is_ok_and(|n| n <= 255)
                })
        };
        let v6 = trimmed.matches(':').count() >= 2
            && (trimmed.contains("::") || trimmed.matches(':').count() >= 5)
            && trimmed.chars().any(|c| c.is_ascii_hexdigit())
            && !trimmed.contains(' ');
        let after_ok = j >= chars.len() || !(chars[j].is_ascii_alphanumeric() || chars[j] == '_');
        if (v4 || v6) && after_ok {
            out.push_str("<ip>");
            out.push_str(&token[trimmed.len()..]);
        } else {
            out.push_str(&token);
        }
        i = j;
    }
    out
}

pub fn redact_value(value: &mut Value, redactor: &Redactor) {
    match value {
        Value::String(s) => *s = redactor.apply(s),
        Value::Array(items) => items.iter_mut().for_each(|v| redact_value(v, redactor)),
        Value::Object(map) => map.values_mut().for_each(|v| redact_value(v, redactor)),
        _ => (),
    }
}

fn system_info() -> Value {
    let os = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_owned())
            })
        })
        .unwrap_or_default();
    json!({
        "sentinel_version": env!("CARGO_PKG_VERSION"),
        "os": host::safe(&os),
        "kernel": host::safe(fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim()),
        "hostname": host::safe(fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim()),
    })
}

/// Assemble the report for one case from stored incidents and evidence.
pub fn build(state: &Path, case_id: &str, now: u64) -> Result<Value> {
    let case_store = cases::load(state)?;
    let case = case_store
        .cases
        .iter()
        .find(|c| c.id == case_id)
        .with_context(|| format!("no case {case_id}; run `sentinel cases list`"))?;
    let incident_store = store::load(state)?;
    let incidents: Vec<&super::model::Incident> = case
        .incident_ids
        .iter()
        .filter_map(|id| incident_store.incidents.iter().find(|i| &i.id == id))
        .collect();
    let missing: Vec<&String> = case
        .incident_ids
        .iter()
        .filter(|id| !incidents.iter().any(|i| &i.id == *id))
        .collect();
    let manifest = evidence::list(state)?;
    let mut wanted: Vec<String> = case.evidence_refs.clone();
    wanted.extend(
        incidents
            .iter()
            .flat_map(|i| i.evidence_refs.iter().cloned()),
    );
    wanted.sort();
    wanted.dedup();
    let checks = evidence::verify(state, None).unwrap_or_default();
    let evidence_rows: Vec<Value> = wanted
        .iter()
        .map(|id| {
            let entry = manifest.iter().find(|e| &e.id == id);
            let status = checks.iter().find(|c| &c.id == id).map(|c| c.status).unwrap_or("unknown");
            json!({"id": id, "source": entry.map(|e| e.source.clone()), "subject": entry.map(|e| e.subject.clone()), "sha256": entry.map(|e| e.sha256.clone()), "bytes": entry.map(|e| e.bytes), "created": entry.map(|e| e.created), "integrity": status})
        })
        .collect();
    let top_severity = incidents.iter().map(|i| i.severity).max();
    let top_confidence = incidents.iter().map(|i| i.confidence).max();
    let mut limitations: Vec<String> = vec![
        "This report summarises observations collected by SENTINEL on one machine. It is not a forensic examination and carries no certification or guarantee of legal admissibility.".into(),
        "Evidence hashes show that a stored record has not changed since it was written; they do not prove the original observation was authentic.".into(),
        "Severity (how serious the observation could be) and confidence (how well the evidence supports it) are assessed separately. A high severity with low confidence is a lead, not a finding.".into(),
    ];
    for incident in &incidents {
        for l in &incident.limitations {
            if !limitations.contains(l) {
                limitations.push(l.clone());
            }
        }
    }
    if !missing.is_empty() {
        limitations.push(format!(
            "{} linked incident(s) are no longer in the incident store and are omitted.",
            missing.len()
        ));
    }
    let mut recommended: Vec<String> = Vec::new();
    for incident in &incidents {
        for r in &incident.recommended {
            if !recommended.contains(r) {
                recommended.push(r.clone());
            }
        }
    }
    let summary = format!(
        "Case \"{}\" ({}) links {} incident(s); highest severity {}, highest confidence {}. {}",
        case.title,
        case.status.as_str(),
        incidents.len(),
        top_severity.map_or("none", |s| severity_label(s)),
        top_confidence.map_or("none", store::confidence_label),
        if incidents.iter().any(|i| i
            .explanations
            .iter()
            .any(|e| e.kind == super::model::LinkKind::Circumstantial))
        {
            "Some relationships are circumstantial and should be verified."
        } else {
            "All relationships rest on direct identifiers."
        }
    );
    Ok(json!({
        "schema_version": SCHEMA,
        "generated": now,
        "case": {"id": case.id, "title": case.title, "status": case.status, "created": case.created, "updated": case.updated, "notes": case.notes, "resolution": case.resolution},
        "executive_summary": summary,
        "risk_assessment": {"highest_severity": top_severity, "highest_confidence": top_confidence, "note": "Severity and confidence are independent. Correlation never raises severity."},
        "incidents": incidents,
        "evidence": evidence_rows,
        "system": system_info(),
        "recommended_actions": recommended,
        "limitations": limitations,
    }))
}

pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn s(value: &Value) -> String {
    match value {
        Value::Null => "-".to_owned(),
        Value::String(t) => esc(t),
        other => esc(other.to_string().trim_matches('"')),
    }
}

fn when(value: &Value) -> String {
    value
        .as_u64()
        .map_or_else(|| "-".to_owned(), |t| esc(&super::cli::format_time(t)))
}

fn list_items(value: &Value) -> String {
    let items: Vec<String> = value
        .as_array()
        .into_iter()
        .flatten()
        .map(|v| format!("<li>{}</li>", s(v)))
        .collect();
    if items.is_empty() {
        "<p class=\"muted\">None.</p>".to_owned()
    } else {
        format!("<ul>{}</ul>", items.join(""))
    }
}

/// Self-contained HTML. No scripts, no external resources; every dynamic value is escaped.
pub fn render_html(report: &Value) -> String {
    let mut body = String::new();
    body.push_str(&format!(
        "<h1>Investigation report: {}</h1>",
        s(&report["case"]["title"])
    ));
    body.push_str(&format!(
        "<p class=\"muted\">Case {} · status {} · generated {} (UTC) · SENTINEL {}</p>",
        s(&report["case"]["id"]),
        s(&report["case"]["status"]),
        when(&report["generated"]),
        s(&report["system"]["sentinel_version"])
    ));
    body.push_str(&format!(
        "<h2>Executive summary</h2><p>{}</p>",
        s(&report["executive_summary"])
    ));
    body.push_str(&format!("<h2>Risk and confidence assessment</h2><p>Highest severity: <b>{}</b>. Highest confidence: <b>{}</b>.</p><p class=\"muted\">{}</p>", s(&report["risk_assessment"]["highest_severity"]), s(&report["risk_assessment"]["highest_confidence"]), s(&report["risk_assessment"]["note"])));
    body.push_str("<h2>Incident overview</h2><table><tr><th>ID</th><th>Category</th><th>Severity</th><th>Confidence</th><th>Status</th><th>First observed</th><th>Last observed</th><th>Events</th></tr>");
    for i in report["incidents"].as_array().into_iter().flatten() {
        body.push_str(&format!("<tr><td>{}</td><td>{}</td><td class=\"sev-{}\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", s(&i["id"]), s(&i["category"]), esc(i["severity"].as_str().unwrap_or("info")), s(&i["severity"]), s(&i["confidence"]), s(&i["status"]), when(&i["first_observed"]), when(&i["last_observed"]), s(&i["events_total"])));
    }
    body.push_str("</table>");
    for i in report["incidents"].as_array().into_iter().flatten() {
        body.push_str(&format!(
            "<h2>Incident {}</h2><p>{}</p>",
            s(&i["id"]),
            s(&i["summary"])
        ));
        body.push_str("<h3>Timeline</h3><table><tr><th>Time (UTC)</th><th>Source</th><th>Category</th><th>Observed</th><th>Severity</th><th>Confidence</th><th>Why linked</th></tr>");
        for e in i["timeline"].as_array().into_iter().flatten() {
            body.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", when(&e["ts"]), s(&e["source"]), s(&e["category"]), s(&e["summary"]), s(&e["severity"]), s(&e["confidence"]), s(&e["why"])));
        }
        body.push_str("</table><h3>Correlation explanation</h3>");
        let rows: Vec<String> = i["explanations"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| {
                format!(
                    "<li><b>{}</b> ({}): {}</li>",
                    s(&x["rule"]),
                    s(&x["kind"]),
                    s(&x["text"])
                )
            })
            .collect();
        body.push_str(&if rows.is_empty() {
            "<p class=\"muted\">Single observation; nothing was correlated.</p>".to_owned()
        } else {
            format!("<ul>{}</ul>", rows.join(""))
        });
        body.push_str(&format!("<h3>Notes</h3>{}", {
            let notes: Vec<String> = i["notes"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|n| format!("<li>{}: {}</li>", when(&n["at"]), s(&n["text"])))
                .collect();
            if notes.is_empty() {
                "<p class=\"muted\">None.</p>".to_owned()
            } else {
                format!("<ul>{}</ul>", notes.join(""))
            }
        }));
    }
    body.push_str("<h2>Evidence integrity manifest</h2><table><tr><th>ID</th><th>Source</th><th>Subject</th><th>SHA-256</th><th>Integrity</th></tr>");
    for e in report["evidence"].as_array().into_iter().flatten() {
        body.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
            s(&e["id"]),
            s(&e["source"]),
            s(&e["subject"]),
            s(&e["sha256"]),
            s(&e["integrity"])
        ));
    }
    body.push_str("</table>");
    body.push_str(&format!(
        "<h2>Relevant system information</h2><p>{} · kernel {} · host {}</p>",
        s(&report["system"]["os"]),
        s(&report["system"]["kernel"]),
        s(&report["system"]["hostname"])
    ));
    body.push_str(&format!(
        "<h2>Recommended defensive actions</h2>{}<h2>Investigation limitations</h2>{}",
        list_items(&report["recommended_actions"]),
        list_items(&report["limitations"])
    ));
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><meta name=\"referrer\" content=\"no-referrer\"><title>SENTINEL investigation report</title><style>body{{font:14px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#1f2328}}table{{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}}th,td{{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#f6f8fa}}.muted{{color:#59636e}}.mono{{font-family:ui-monospace,monospace;font-size:12px}}.sev-high,.sev-critical{{color:#b42318;font-weight:600}}.sev-medium{{color:#9a6700;font-weight:600}}</style></head><body>{body}</body></html>"
    )
}

/// Write a report file: must not exist, 0600, no symlink at the final component.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("the directory {} does not exist", parent.display());
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| {
            format!(
                "cannot create {} (it must not already exist)",
                path.display()
            )
        })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const NOW: u64 = 1_800_000_000;

    fn seeded() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        host::record(dir.path(), "events.jsonl", json!({"category":"antivirus_signature","isolated":true,"quarantine_copy":"q-rep","evidence":{"signature":"<script>alert(1)</script>","sha256":"c".repeat(64),"source_display":"/home/alice/Downloads/\"><img src=x onerror=alert(1)>","timestamp_epoch":NOW - 10,"original":{"device":1,"inode":1}}})).unwrap();
        store::refresh(dir.path(), NOW).unwrap();
        let inc = store::load(dir.path()).unwrap().incidents[0].id.clone();
        store::add_note(dir.path(), &inc, "<b>owner</b> at 192.168.1.20", NOW).unwrap();
        let case = cases::create(dir.path(), "Title <i>x</i>", NOW).unwrap();
        cases::add_incident(dir.path(), &case, &inc, NOW).unwrap();
        (dir, case)
    }

    #[test]
    fn html_escapes_untrusted_event_data_and_loads_nothing_external() {
        let (dir, case) = seeded();
        let html = render_html(&build(dir.path(), &case, NOW).unwrap());
        for danger in [
            "<script",
            "<img",
            "onerror=alert(1)>",
            "<b>owner",
            "<i>x</i>",
        ] {
            assert!(!html.contains(danger), "unescaped markup leaked: {danger}");
        }
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        for external in [
            "http://", "https://", "<link", "<iframe", "<img", "<source", "<base", "@import",
            "url(",
        ] {
            assert!(!html.contains(external), "external reference: {external}");
        }
        assert!(html.contains("default-src 'none'") && !html.contains("<script"));
    }

    #[test]
    fn json_report_separates_severity_from_confidence_and_states_limits() {
        let (dir, case) = seeded();
        let report = build(dir.path(), &case, NOW).unwrap();
        assert_eq!(report["schema_version"], SCHEMA);
        assert_eq!(report["incidents"][0]["severity"], "high");
        assert_eq!(report["incidents"][0]["confidence"], "confirmed");
        assert!(
            report["limitations"]
                .to_string()
                .contains("not a forensic examination")
        );
        assert!(
            report["executive_summary"]
                .as_str()
                .unwrap()
                .contains("highest severity high")
        );
        assert!(build(dir.path(), "case-none", NOW).is_err());
    }

    #[test]
    fn redaction_replaces_user_home_host_and_ip_addresses() {
        let r = Redactor {
            user: Some("alice".into()),
            home: Some("/home/alice".into()),
            host: Some("workstation".into()),
        };
        assert_eq!(r.apply("/home/alice/Downloads on workstation by alice from 192.168.1.20 and fe80::1ff:fe23:4567:890a"), "~/Downloads on <host> by <user> from <ip> and <ip>");
        assert_eq!(
            redact_ips("time 12:30:45 version 1.2.3 build 10.0.0 ok 8.8.8.8."),
            "time 12:30:45 version 1.2.3 build 10.0.0 ok <ip>."
        );
        assert_eq!(redact_ips("v6 ::1 end"), "v6 <ip> end");
        let (dir, case) = seeded();
        let mut value = build(dir.path(), &case, NOW).unwrap();
        redact_value(
            &mut value,
            &Redactor {
                user: Some("alice".into()),
                home: Some("/home/alice".into()),
                host: None,
            },
        );
        let text = value.to_string();
        assert!(!text.contains("alice") && !text.contains("192.168.1.20"));
    }

    #[test]
    fn report_files_are_created_private_and_never_overwrite() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("r.json");
        write_new(&path, b"{}").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(
            write_new(&path, b"x").is_err(),
            "existing files must not be overwritten"
        );
        std::os::unix::fs::symlink("/tmp/should-not-be-written", work.path().join("link")).unwrap();
        assert!(
            write_new(&work.path().join("link"), b"x").is_err(),
            "symlink destinations are refused"
        );
        assert!(write_new(&work.path().join("missing/dir/r"), b"x").is_err());
    }

    #[test]
    fn escape_handles_all_markup_characters_and_control_bytes() {
        assert_eq!(
            esc("<a href=\"x\">'&'\u{1b}"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39; "
        );
    }
}
