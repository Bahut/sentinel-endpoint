//! Text rendering and command handlers for the investigation CLI. All output is plain text.
use super::{
    cases, evidence,
    model::{Incident, Severity, Source, Status},
    netinv, normalize, process, report, store,
};
use crate::{audit, host, integrity, scan};
use anyhow::{Context, Result, bail};
use std::{collections::BTreeSet, path::Path};

/// `YYYY-MM-DD HH:MM:SS` in UTC (civil-from-days algorithm; no time zone database needed).
pub fn format_time(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs = ts % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn when(ts: Option<u64>) -> String {
    ts.map_or_else(|| "unknown time".to_owned(), format_time)
}

fn sev(s: Severity) -> &'static str {
    report::severity_label(s)
}

fn trim(text: &str, n: usize) -> String {
    if text.chars().count() <= n {
        text.to_owned()
    } else {
        format!(
            "{}…",
            text.chars().take(n.saturating_sub(1)).collect::<String>()
        )
    }
}

pub fn parse_epoch_or_days(text: &str, now: u64) -> Result<u64> {
    if let Some(days) = text.strip_suffix('d').and_then(|d| d.parse::<u64>().ok()) {
        return Ok(now.saturating_sub(days * 86_400));
    }
    text.parse::<u64>()
        .with_context(|| format!("'{text}' is neither an epoch second nor a duration like 7d"))
}

pub struct ListArgs {
    pub filter: store::IncidentFilter,
    pub offset: usize,
    pub limit: usize,
}

pub fn incidents_list(state: &Path, args: &ListArgs, now: u64) -> Result<Vec<String>> {
    let refreshed = store::refresh(state, now)?;
    let incidents = store::load(state)?;
    let (page, total) = store::list(&incidents, &args.filter, args.offset, args.limit);
    let mut lines = vec![format!(
        "{total} incident(s) match; showing {}. Severity and confidence are separate: confidence says how well the evidence supports the observation, not how bad it is.",
        page.len()
    )];
    if refreshed.rejected > 0 {
        lines.push(format!(
            "{} unreadable event record(s) were skipped.",
            refreshed.rejected
        ));
    }
    for i in page {
        lines.push(format!(
            "{}  {:<8} {:<14} {:<13} {}  {}",
            i.id,
            sev(i.severity),
            store::confidence_label(i.confidence),
            i.status.as_str(),
            when(i.last_observed),
            trim(&i.summary, 90)
        ));
    }
    if total > args.offset + args.limit {
        lines.push(format!(
            "… {} more; use --offset {}",
            total - args.offset - args.limit,
            args.offset + args.limit
        ));
    }
    Ok(lines)
}

fn find<'a>(incidents: &'a [Incident], id: &str) -> Result<&'a Incident> {
    incidents
        .iter()
        .find(|i| i.id == id)
        .with_context(|| format!("no incident {id}; run `sentinel incidents list`"))
}

pub fn incident_show(state: &Path, id: &str) -> Result<Vec<String>> {
    let store = store::load(state)?;
    let i = find(&store.incidents, id)?;
    let mut lines = vec![
        format!("{}  [{}]  {}", i.id, i.category, i.status.as_str()),
        format!("Summary:    {}", i.summary),
        format!(
            "Severity:   {}   Confidence: {}",
            sev(i.severity),
            store::confidence_label(i.confidence)
        ),
        format!(
            "Observed:   {} → {}   ({} event(s))",
            when(i.first_observed),
            when(i.last_observed),
            i.events_total
        ),
    ];
    if let Some(r) = &i.resolution {
        lines.push(format!(
            "Resolution: {} at {} — {}",
            r.status.as_str(),
            format_time(r.at),
            r.text
        ));
    }
    lines.push("Why these events are linked:".into());
    if i.explanations.is_empty() {
        lines.push("  (single observation; nothing was correlated)".into());
    }
    for x in &i.explanations {
        lines.push(format!("  - [{:?}] {}: {}", x.kind, x.rule, x.text));
    }
    lines.push("Limitations:".into());
    lines.extend(i.limitations.iter().map(|l| format!("  - {l}")));
    lines.push("Recommended actions (none are performed automatically):".into());
    lines.extend(i.recommended.iter().map(|l| format!("  - {l}")));
    if !i.evidence_refs.is_empty() {
        lines.push(format!("Evidence: {}", i.evidence_refs.join(", ")));
    }
    for n in &i.notes {
        lines.push(format!("Note {}: {}", format_time(n.at), n.text));
    }
    Ok(lines)
}

pub fn incident_timeline(
    state: &Path,
    id: &str,
    filter: &store::TimelineFilter,
    offset: usize,
    limit: usize,
) -> Result<Vec<String>> {
    let incidents = store::load(state)?;
    let i = find(&incidents.incidents, id)?;
    let (page, total) = store::timeline(i, filter, offset, limit);
    let mut lines = vec![format!(
        "{total} event(s) in the timeline (UTC); {} stored of {} observed.",
        i.timeline.len(),
        i.events_total
    )];
    for e in page {
        lines.push(format!(
            "{}  {:<10} {:<8} {:<14} {}",
            when(e.ts),
            format!("{:?}", e.source).to_lowercase(),
            sev(e.severity),
            store::confidence_label(e.confidence),
            e.summary
        ));
        if !e.why.is_empty() {
            lines.push(format!("{:22}linked because: {}", "", e.why));
        }
        if !e.flags.is_empty() {
            lines.push(format!("{:22}flags: {}", "", e.flags.join(", ")));
        }
    }
    if total > offset + limit {
        lines.push(format!("… more events; use --offset {}", offset + limit));
    }
    Ok(lines)
}

/// Read-only deep dive: processes, files, integrity and network context for one incident.
pub fn incident_investigate(state: &Path, id: &str, now: u64) -> Result<Vec<String>> {
    let store_data = store::load(state)?;
    let incident = find(&store_data.incidents, id)?.clone();
    let wanted: BTreeSet<&str> = incident.event_ids.iter().map(String::as_str).collect();
    let events: Vec<normalize::NormEvent> = host::history_tail(state, "events.jsonl", 4096)?
        .iter()
        .filter_map(|l| normalize::normalize(l, now).ok())
        .collect();
    let members: Vec<&normalize::NormEvent> = events
        .iter()
        .filter(|e| wanted.contains(e.id.as_str()))
        .collect();
    let mut lines = incident_show(state, id)?;
    lines.push(String::new());
    lines.push(format!(
        "== Investigation (read-only; {} of {} member event(s) still in the log window)",
        members.len(),
        incident.events_total
    ));
    let mut seen_pids = BTreeSet::new();
    for e in members.iter().filter(|e| e.entities.pid.is_some()).take(20) {
        let pid = e.entities.pid.unwrap_or(0);
        if !seen_pids.insert(pid) || seen_pids.len() > 5 {
            continue;
        }
        let p = process::investigate(pid, e.ts, &events);
        lines.push(format!(
            "-- Process {pid}: {}",
            if p.found { "running" } else { "not running" }
        ));
        let mut field = |name: &str, value: Option<String>| {
            lines.push(format!(
                "   {name:<12}{}",
                value.unwrap_or_else(|| "unavailable".into())
            ))
        };
        field("name", p.comm.clone());
        field("parent pid", p.ppid.map(|v| v.to_string()));
        field("started", p.start_epoch.map(format_time));
        field(
            "executable",
            p.exe.clone().map(|e| {
                if p.exe_deleted {
                    format!("{e} (deleted)")
                } else {
                    e
                }
            }),
        );
        field(
            "exe owner",
            p.exe_owner
                .map(|(u, g)| format!("{u}:{g} mode {}", p.exe_mode.clone().unwrap_or_default())),
        );
        field("exe sha256", p.exe_sha256.clone());
        field("package", p.package.clone());
        for parent in &p.parents {
            lines.push(format!(
                "   parent      {} {} {}",
                parent.pid,
                parent.comm,
                parent.exe.clone().unwrap_or_default()
            ));
        }
        lines.extend(p.limitations.iter().map(|l| format!("   note: {l}")));
    }
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    for e in &members {
        paths.extend(e.entities.paths.iter().map(String::as_str));
    }
    for path in paths.iter().take(10) {
        lines.push(format!("-- File {path}"));
        let expected = members
            .iter()
            .find(|e| e.entities.paths.iter().any(|p| p == path))
            .and_then(|e| e.entities.sha256.clone());
        match std::fs::symlink_metadata(path) {
            Err(_) => lines.push(
                "   no longer present at this path (it may have been isolated or removed)".into(),
            ),
            Ok(m) if !m.is_file() => lines.push("   exists but is not a regular file".into()),
            Ok(m) => {
                let current =
                    if m.len() <= 64 * 1024 * 1024 && !evidence::is_sensitive(Path::new(path)) {
                        scan::open_regular(Path::new(path), 64 * 1024 * 1024)
                            .ok()
                            .and_then(|mut f| scan::hash(&mut f).ok())
                    } else {
                        None
                    };
                lines.push(format!(
                    "   present, {} bytes; sha256 {}",
                    m.len(),
                    current.clone().unwrap_or_else(|| "not computed".into())
                ));
                if let (Some(a), Some(b)) = (&expected, &current) {
                    lines.push(format!(
                        "   {} the hash recorded at detection time",
                        if a == b { "matches" } else { "DIFFERS from" }
                    ));
                }
            }
        }
    }
    if members.iter().any(|e| e.source == Source::Integrity) {
        match integrity::investigate(state) {
            Ok(inv) => {
                lines.push(format!(
                    "-- Integrity: {} difference(s) from the baseline now ({} unavailable)",
                    inv.total, inv.unavailable
                ));
                let relevant: Vec<_> = inv
                    .differences
                    .iter()
                    .filter(|d| paths.is_empty() || paths.contains(d.path.as_str()))
                    .take(15)
                    .collect();
                for d in relevant {
                    lines.push(format!(
                        "   {} {} [{}] {}{}",
                        d.kind,
                        d.path,
                        d.changes.join(", "),
                        d.assessment,
                        d.package
                            .as_ref()
                            .map(|p| format!(" (package {p})"))
                            .unwrap_or_default()
                    ));
                }
            }
            Err(error) => lines.push(format!("-- Integrity unavailable: {error}")),
        }
    }
    if incident.category == "network_activity" {
        let n = netinv::investigate(state, false, now)?;
        lines.push(format!(
            "-- Network: {} listener(s), {} beyond loopback, {} unattributed",
            n.listeners.len(),
            n.exposed,
            n.unattributed
        ));
        lines.extend(n.limitations.iter().map(|l| format!("   note: {l}")));
    }
    Ok(lines)
}

pub fn evidence_list(state: &Path) -> Result<Vec<String>> {
    let entries = evidence::list(state)?;
    let mut lines = vec![format!(
        "{} evidence record(s); limit {}",
        entries.len(),
        evidence::config(state).max_records
    )];
    lines.extend(entries.iter().map(|e| {
        format!(
            "{}  {}  {:<9} {}  {}",
            e.id,
            format_time(e.created),
            e.source,
            trim(&e.sha256, 12),
            trim(&e.subject, 70)
        )
    }));
    Ok(lines)
}

pub fn evidence_verify(state: &Path, id: Option<&str>) -> Result<Vec<String>> {
    let results = evidence::verify(state, id)?;
    let bad = results.iter().filter(|v| v.status != "ok").count();
    let mut lines = vec![format!(
        "{} record(s) checked; {} problem(s). Hashes show records are unchanged since collection, not that the source was authentic.",
        results.len(),
        bad
    )];
    lines.extend(
        results
            .iter()
            .map(|v| format!("{}  {}", v.id, v.status.to_uppercase())),
    );
    if bad > 0 { bail_with(lines) } else { Ok(lines) }
}

/// Verification problems are reported on stdout and then fail the command (non-zero exit).
fn bail_with(lines: Vec<String>) -> Result<Vec<String>> {
    for l in &lines {
        println!("{l}");
    }
    bail!("evidence verification found problems")
}

pub fn cases_list(state: &Path) -> Result<Vec<String>> {
    let store_data = cases::load(state)?;
    let mut lines = vec![format!("{} case(s)", store_data.cases.len())];
    lines.extend(store_data.cases.iter().map(|c| {
        format!(
            "{}  {:<13} {} incident(s)  {}  {}",
            c.id,
            c.status.as_str(),
            c.incident_ids.len(),
            format_time(c.updated),
            trim(&c.title, 60)
        )
    }));
    Ok(lines)
}

pub fn case_show(state: &Path, id: &str) -> Result<Vec<String>> {
    let store_data = cases::load(state)?;
    let c = store_data
        .cases
        .iter()
        .find(|c| c.id == id)
        .with_context(|| format!("no case {id}; run `sentinel cases list`"))?;
    let mut lines = vec![
        format!("{}  {}  {}", c.id, c.status.as_str(), c.title),
        format!(
            "Created {}; updated {}",
            format_time(c.created),
            format_time(c.updated)
        ),
        format!("Incidents: {}", c.incident_ids.join(", ")),
        format!("Evidence:  {}", c.evidence_refs.join(", ")),
    ];
    if let Some(r) = &c.resolution {
        lines.push(format!("Resolution: {} — {}", r.status.as_str(), r.text));
    }
    lines.extend(
        c.notes
            .iter()
            .map(|n| format!("Note {}: {}", format_time(n.at), n.text)),
    );
    Ok(lines)
}

pub fn refresh(state: &Path, with_audit: bool, now: u64) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    if with_audit {
        let written = store::record_audit_observations(state, &audit::run(state), now)?;
        lines.push(format!(
            "Recorded {written} configuration audit observation(s)."
        ));
    }
    let r = store::refresh(state, now)?;
    lines.push(format!("{} incident(s) total: {} created, {} updated; {} event(s) read, {} rejected, {} duplicate(s).", r.total, r.created, r.updated, r.events_read, r.rejected, r.duplicates));
    lines.push(format!("Correlation guards: {} PID reuse(s) and {} boot change(s) refused; {} time-based comparison(s) skipped for untrusted timestamps.", r.pid_reuse_refused, r.boot_change_refused, r.untrusted_time_skipped));
    if !r.reopened.is_empty() {
        lines.push(format!(
            "Reopened after new related events: {}",
            r.reopened.join(", ")
        ));
    }
    Ok(lines)
}

pub fn network_report(state: &Path, record: bool, now: u64) -> Result<Vec<String>> {
    let n = netinv::investigate(state, record, now)?;
    let mut lines = vec![format!(
        "{} listener(s); {} beyond loopback; {} without a visible process.{}",
        n.listeners.len(),
        n.exposed,
        n.unattributed,
        if record { " Snapshot recorded." } else { "" }
    )];
    lines.extend(n.listeners.iter().map(|l| {
        format!(
            "{:<4} {:<6} {:<17} {}",
            l.proto,
            l.port,
            l.scope,
            l.process.clone().unwrap_or_else(|| "(not visible)".into())
        )
    }));
    if !n.changed_since_last.is_empty() {
        lines.push(format!(
            "Changed since the last snapshot: {}",
            n.changed_since_last.join(", ")
        ));
    }
    if !n.unstable.is_empty() {
        lines.push(format!(
            "Repeatedly appearing and disappearing: {}",
            n.unstable.join(", ")
        ));
    }
    lines.extend(
        n.related_incidents
            .iter()
            .map(|i| format!("Related incident: {i}")),
    );
    lines.extend(n.limitations.iter().map(|l| format!("Limit: {l}")));
    Ok(lines)
}

pub fn parse_status(text: &str) -> Result<Status> {
    Status::parse(text).with_context(|| {
        format!(
            "unknown status '{text}'; use new, investigating, resolved, false-positive or archived"
        )
    })
}

/// Plain-text summary of a case (the `report generate` command).
pub fn report_text(state: &Path, case_id: &str, now: u64) -> Result<Vec<String>> {
    let r = report::build(state, case_id, now)?;
    let mut lines = vec![
        format!(
            "Investigation report for {} ({})",
            r["case"]["title"].as_str().unwrap_or(""),
            case_id
        ),
        String::new(),
        r["executive_summary"].as_str().unwrap_or("").to_owned(),
        String::new(),
    ];
    for i in r["incidents"].as_array().into_iter().flatten() {
        lines.push(format!(
            "{}  severity {}  confidence {}  {}",
            i["id"].as_str().unwrap_or(""),
            i["severity"].as_str().unwrap_or(""),
            i["confidence"].as_str().unwrap_or(""),
            i["summary"].as_str().unwrap_or("")
        ));
    }
    lines.push(format!(
        "Evidence records: {}",
        r["evidence"].as_array().map_or(0, Vec::len)
    ));
    lines.push("Limitations:".into());
    lines.extend(
        r["limitations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| l.as_str())
            .map(|l| format!("  - {l}")),
    );
    lines.push(format!(
        "Export with: sentinel report export {case_id} --format html --output FILE"
    ));
    Ok(lines)
}

pub fn report_export(
    state: &Path,
    case_id: &str,
    format: &str,
    redact: bool,
    output: Option<&Path>,
    now: u64,
) -> Result<Vec<String>> {
    let mut value = report::build(state, case_id, now)?;
    if redact {
        report::redact_value(&mut value, &report::Redactor::from_environment());
    }
    let bytes = match format {
        "json" => serde_json::to_vec_pretty(&value)?,
        "html" => report::render_html(&value).into_bytes(),
        other => bail!("unknown format '{other}'; use json or html"),
    };
    match output {
        Some(path) => {
            report::write_new(path, &bytes)?;
            store::audit_log(
                state,
                "report_exported",
                case_id,
                &format!("{format}{}", if redact { " redacted" } else { "" }),
            )?;
            Ok(vec![format!(
                "Wrote {} ({} bytes, mode 0600){}",
                path.display(),
                bytes.len(),
                if redact {
                    "; usernames, home paths, host names and IP addresses were redacted"
                } else {
                    "; not redacted: it contains local paths and identifiers"
                }
            )])
        }
        None => Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_owned)
            .collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_formatting_matches_known_instants() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00");
        assert_eq!(format_time(1_800_000_000), "2027-01-15 08:00:00");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(format_time(4_102_444_799), "2099-12-31 23:59:59");
    }

    #[test]
    fn duration_arguments_accept_days_or_epoch_seconds_and_reject_garbage() {
        assert_eq!(
            parse_epoch_or_days("7d", 1_000_000).unwrap(),
            1_000_000 - 7 * 86_400
        );
        assert_eq!(parse_epoch_or_days("123", 9).unwrap(), 123);
        assert!(
            parse_epoch_or_days("yesterday", 9)
                .unwrap_err()
                .to_string()
                .contains("neither")
        );
    }

    #[test]
    fn statuses_parse_with_a_helpful_error() {
        assert_eq!(
            parse_status("false-positive").unwrap(),
            Status::FalsePositive
        );
        assert!(
            parse_status("closed")
                .unwrap_err()
                .to_string()
                .contains("use new")
        );
    }
}
