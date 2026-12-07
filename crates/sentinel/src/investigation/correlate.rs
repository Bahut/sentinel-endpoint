//! Deterministic, explainable correlation of normalized events into incident drafts.
//!
//! Principles:
//! * Time proximity alone never links two events. A link needs a shared identifier.
//! * Every link carries an [`Explanation`] and is either `Direct` or `Circumstantial`.
//! * Correlation can raise *confidence* but never *severity*.
//! * PID-based links require the same executable and the same boot; otherwise they are refused
//!   (PID reuse and reboots are the common sources of false links).
use super::model::{
    Confidence, Explanation, Incident, LinkKind, Severity, Source, Status, TimelineEvent,
};
use super::normalize::NormEvent;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Hard bound on events considered in one run.
pub const MAX_EVENTS: usize = 5000;
pub const MAX_TIMELINE: usize = 60;
const MAX_EXPLANATIONS: usize = 24;
const SAME_FILE_WINDOW: u64 = 86_400;
const PID_WINDOW_KNOWN_BOOT: u64 = 3_600;
const PID_WINDOW_UNKNOWN_BOOT: u64 = 600;
const EXE_WINDOW: u64 = 3_600;
const DRIFT_WINDOW: u64 = 3_600;
const REPEAT_THRESHOLD: usize = 3;

/// Which boot a timestamp belongs to, derived from telemetry samples (`boot_id` + timestamp).
#[derive(Clone, Debug, Default)]
pub struct BootMap {
    spans: Vec<(String, u64, u64)>,
}

impl BootMap {
    pub fn new(spans: Vec<(String, u64, u64)>) -> Self {
        Self { spans }
    }

    /// Build from raw telemetry JSONL lines. Unreadable lines are ignored.
    pub fn from_telemetry(lines: &[String]) -> Self {
        let mut spans: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for line in lines {
            let Ok(value) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let (Some(boot), Some(ts)) =
                (value["boot_id"].as_str(), value["timestamp_epoch"].as_u64())
            else {
                continue;
            };
            let entry = spans.entry(boot.to_owned()).or_insert((ts, ts));
            entry.0 = entry.0.min(ts);
            entry.1 = entry.1.max(ts);
        }
        Self {
            spans: spans.into_iter().map(|(id, (a, b))| (id, a, b)).collect(),
        }
    }

    /// Telemetry is sampled about once a minute; allow a little slack at both ends.
    pub fn boot_of(&self, ts: u64) -> Option<&str> {
        self.spans
            .iter()
            .find(|(_, a, b)| ts + 120 >= *a && ts <= b + 120)
            .map(|(id, _, _)| id.as_str())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub events: usize,
    pub duplicates: usize,
    pub pid_reuse_refused: usize,
    pub boot_change_refused: usize,
    pub untrusted_time_skipped: usize,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct Draft {
    /// Indices into the (deduplicated, sorted) event list returned alongside.
    pub members: Vec<usize>,
    pub explanations: Vec<Explanation>,
    /// All members are connected through `Direct` links alone.
    pub direct_connected: bool,
    pub distinct_sources: usize,
}

pub struct Output {
    pub events: Vec<NormEvent>,
    pub drafts: Vec<Draft>,
    pub stats: Stats,
}

struct Edge {
    a: usize,
    b: usize,
    rule: &'static str,
    kind: LinkKind,
    text: String,
}

struct Dsu(Vec<usize>);
impl Dsu {
    fn find(&mut self, x: usize) -> usize {
        let mut root = x;
        while self.0[root] != root {
            root = self.0[root];
        }
        let mut cur = x;
        while self.0[cur] != root {
            let next = self.0[cur];
            self.0[cur] = root;
            cur = next;
        }
        root
    }
    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            self.0[a.max(b)] = a.min(b);
        }
    }
}

fn gap(a: &NormEvent, b: &NormEvent) -> Option<u64> {
    Some(a.ts?.abs_diff(b.ts?))
}

/// Same known boot, different known boots, or unknown.
fn boots_relation(boots: &BootMap, a: &NormEvent, b: &NormEvent) -> Option<bool> {
    let (ba, bb) = (boots.boot_of(a.ts?)?, boots.boot_of(b.ts?)?);
    Some(ba == bb)
}

fn is_worthy(event: &NormEvent, repeated: &HashSet<String>) -> bool {
    // Resource-usage events are diagnostics, not security observations: only severe ones qualify.
    let threshold = if event.source == Source::Health {
        Severity::High
    } else {
        Severity::Medium
    };
    event.severity >= threshold
        || event.source == Source::Antivirus
        || event
            .entities
            .config_id
            .as_ref()
            .is_some_and(|id| repeated.contains(id))
}

type Describe = dyn Fn(&str) -> (&'static str, LinkKind, String);

/// Chain events sharing `key` (sorted order) with an optional maximum time gap.
fn chain_by(
    events: &[NormEvent],
    key: impl Fn(&NormEvent) -> Option<String>,
    describe: &Describe,
    edges: &mut Vec<Edge>,
    stats: &mut Stats,
    window: Option<u64>,
) {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        if let Some(k) = key(e) {
            groups.entry(k).or_default().push(i);
        }
    }
    for (k, idx) in groups {
        for pair in idx.windows(2) {
            let (a, b) = (&events[pair[0]], &events[pair[1]]);
            if let Some(max) = window {
                match gap(a, b) {
                    Some(g) if g <= max => (),
                    Some(_) => continue,
                    None => {
                        stats.untrusted_time_skipped += 1;
                        continue;
                    }
                }
            }
            let (rule, kind, text) = describe(&k);
            edges.push(Edge {
                a: pair[0],
                b: pair[1],
                rule,
                kind,
                text,
            });
        }
    }
}

/// Run all rules over `raw` events. Input order does not matter; output is deterministic.
pub fn correlate(raw: Vec<NormEvent>, boots: &BootMap) -> Output {
    let mut stats = Stats::default();
    let mut seen = HashSet::new();
    let mut events: Vec<NormEvent> = raw
        .into_iter()
        .filter(|e| {
            let fresh = seen.insert(e.id.clone());
            if !fresh {
                stats.duplicates += 1;
            }
            fresh
        })
        .collect();
    events.sort_by(|a, b| (a.ts.is_none(), a.ts, &a.id).cmp(&(b.ts.is_none(), b.ts, &b.id)));
    if events.len() > MAX_EVENTS {
        // Keep the newest events; the oldest are least likely to matter for open incidents.
        let drop = events.len() - MAX_EVENTS;
        events.drain(..drop);
        stats.truncated = true;
    }
    stats.events = events.len();

    let mut edges: Vec<Edge> = Vec::new();

    // Rule: shared quarantine ID (direct).
    chain_by(
        &events,
        |e| e.entities.qid.clone(),
        &|k| {
            (
                "quarantine_id",
                LinkKind::Direct,
                format!("Same quarantine ID {k}"),
            )
        },
        &mut edges,
        &mut stats,
        None,
    );
    // Rule: same SHA-256 within a day (direct).
    chain_by(
        &events,
        |e| e.entities.sha256.clone(),
        &|k| {
            (
                "same_sha256",
                LinkKind::Direct,
                format!("Same SHA-256 {}…", &k[..k.len().min(16)]),
            )
        },
        &mut edges,
        &mut stats,
        Some(SAME_FILE_WINDOW),
    );
    // Rule: same device+inode within a day (direct).
    chain_by(
        &events,
        |e| e.entities.file_identity.map(|(d, i)| format!("{d}:{i}")),
        &|k| {
            (
                "same_file_identity",
                LinkKind::Direct,
                format!("Same file identity (device:inode {k})"),
            )
        },
        &mut edges,
        &mut stats,
        Some(SAME_FILE_WINDOW),
    );
    // Rule: same exact path (direct), one entry per path an event mentions.
    let mut by_path: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        for p in &e.entities.paths {
            by_path.entry(p.as_str()).or_default().push(i);
        }
    }
    for (path, idx) in &by_path {
        for pair in idx.windows(2) {
            let (a, b) = (&events[pair[0]], &events[pair[1]]);
            match gap(a, b) {
                Some(g) if g <= SAME_FILE_WINDOW => edges.push(Edge {
                    a: pair[0],
                    b: pair[1],
                    rule: "same_path",
                    kind: LinkKind::Direct,
                    text: format!("Both events name the path {path}"),
                }),
                Some(_) => (),
                None => stats.untrusted_time_skipped += 1,
            }
        }
    }
    // Rule: same PID (direct only with the same executable and the same boot).
    let mut by_pid: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        if let Some(pid) = e.entities.pid {
            by_pid.entry(pid).or_default().push(i);
        }
    }
    for (pid, idx) in &by_pid {
        for pair in idx.windows(2) {
            let (a, b) = (&events[pair[0]], &events[pair[1]]);
            let Some(g) = gap(a, b) else {
                stats.untrusted_time_skipped += 1;
                continue;
            };
            let (Some(ea), Some(eb)) = (&a.entities.exe, &b.entities.exe) else {
                continue;
            };
            if ea != eb {
                stats.pid_reuse_refused += 1; // same PID, different program: the PID was reused
                continue;
            }
            match boots_relation(boots, a, b) {
                Some(false) => stats.boot_change_refused += 1,
                Some(true) if g <= PID_WINDOW_KNOWN_BOOT => edges.push(Edge { a: pair[0], b: pair[1], rule: "same_process", kind: LinkKind::Direct, text: format!("Same PID {pid} and executable {ea} within one boot, {g}s apart") }),
                None if g <= PID_WINDOW_UNKNOWN_BOOT => edges.push(Edge { a: pair[0], b: pair[1], rule: "same_process_unverified_boot", kind: LinkKind::Circumstantial, text: format!("Same PID {pid} and executable {ea}, {g}s apart; boot identity unknown, so a PID reuse cannot be excluded") }),
                _ => (),
            }
        }
    }
    // Rule: same executable path, different PID (circumstantial).
    let mut by_exe: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        if let Some(exe) = &e.entities.exe {
            by_exe.entry(exe.as_str()).or_default().push(i);
        }
    }
    for (exe, idx) in &by_exe {
        for pair in idx.windows(2) {
            let (a, b) = (&events[pair[0]], &events[pair[1]]);
            if a.entities.pid == b.entities.pid {
                continue;
            }
            match gap(a, b) {
                Some(g) if g <= EXE_WINDOW && boots_relation(boots, a, b) != Some(false) => edges
                    .push(Edge {
                        a: pair[0],
                        b: pair[1],
                        rule: "same_executable",
                        kind: LinkKind::Circumstantial,
                        text: format!(
                            "Different processes ran the same executable {exe} within {g}s"
                        ),
                    }),
                Some(_) => (),
                None => stats.untrusted_time_skipped += 1,
            }
        }
    }
    // Rule: integrity difference near an antivirus detection (circumstantial, nearest one only).
    for (i, e) in events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.source == Source::Integrity && e.severity >= Severity::Low)
    {
        let nearest = events
            .iter()
            .enumerate()
            .filter(|(_, d)| d.source == Source::Antivirus)
            .filter_map(|(j, d)| Some((gap(e, d)?, j)))
            .filter(|(g, j)| {
                *g <= DRIFT_WINDOW && boots_relation(boots, e, &events[*j]) != Some(false)
            })
            .min();
        if let Some((g, j)) = nearest {
            edges.push(Edge { a: i, b: j, rule: "integrity_near_detection", kind: LinkKind::Circumstantial, text: format!("Integrity difference observed {g}s from an antivirus detection; timing alone does not show the file affected persistence") });
        }
    }
    // Rule: configuration finding repeated across observations (direct, same finding ID).
    let mut by_config: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        if let Some(id) = &e.entities.config_id {
            by_config.entry(id.as_str()).or_default().push(i);
        }
    }
    let mut repeated: HashSet<String> = HashSet::new();
    for (id, idx) in &by_config {
        if idx.len() >= REPEAT_THRESHOLD {
            repeated.insert((*id).to_owned());
            for pair in idx.windows(2) {
                edges.push(Edge {
                    a: pair[0],
                    b: pair[1],
                    rule: "repeated_configuration_finding",
                    kind: LinkKind::Direct,
                    text: format!(
                        "Configuration finding {id} was observed {} times",
                        idx.len()
                    ),
                });
            }
        }
    }

    // Group into components.
    let mut all = Dsu((0..events.len()).collect());
    let mut direct = Dsu((0..events.len()).collect());
    for edge in &edges {
        all.union(edge.a, edge.b);
        if edge.kind == LinkKind::Direct {
            direct.union(edge.a, edge.b);
        }
    }
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..events.len() {
        components.entry(all.find(i)).or_default().push(i);
    }
    let mut drafts = Vec::new();
    for members in components.into_values() {
        if !members.iter().any(|&i| is_worthy(&events[i], &repeated)) {
            continue;
        }
        let set: BTreeSet<usize> = members.iter().copied().collect();
        // One explanation per distinct (rule, text): different quarantine IDs or paths stay separate.
        let mut by_rule: BTreeMap<(&'static str, String), (LinkKind, BTreeSet<String>)> =
            BTreeMap::new();
        for edge in edges.iter().filter(|e| set.contains(&e.a)) {
            let entry = by_rule
                .entry((edge.rule, edge.text.clone()))
                .or_insert_with(|| (edge.kind, BTreeSet::new()));
            entry.1.insert(events[edge.a].id.clone());
            entry.1.insert(events[edge.b].id.clone());
        }
        let explanations = by_rule
            .into_iter()
            .take(MAX_EXPLANATIONS)
            .map(|((rule, text), (kind, ids))| Explanation {
                rule: rule.to_owned(),
                kind,
                text,
                events: ids.into_iter().take(12).collect(),
            })
            .collect();
        let root = direct.find(members[0]);
        let direct_connected = members.iter().all(|&i| direct.find(i) == root);
        let distinct_sources = members
            .iter()
            .map(|&i| events[i].source)
            .collect::<HashSet<_>>()
            .len();
        drafts.push(Draft {
            members,
            explanations,
            direct_connected,
            distinct_sources,
        });
    }
    Output {
        events,
        drafts,
        stats,
    }
}

fn category_of(events: &[&NormEvent]) -> &'static str {
    let best = events.iter().max_by_key(|e| {
        (
            e.severity,
            match e.source {
                Source::Antivirus => 7,
                Source::Integrity => 6,
                Source::Process => 5,
                Source::Privacy => 4,
                Source::Network => 3,
                Source::Health => 2,
                Source::Audit => 1,
                _ => 0,
            },
        )
    });
    match best.map(|e| e.source) {
        Some(Source::Antivirus) => "signature_detection",
        Some(Source::Integrity) => "integrity_drift",
        Some(Source::Process) => "suspicious_process",
        Some(Source::Privacy) => "privacy_access",
        Some(Source::Network) => "network_activity",
        Some(Source::Health) => "performance",
        Some(Source::Audit) => "configuration_risk",
        _ => "other",
    }
}

fn recommended(category: &str) -> Vec<String> {
    let list: &[&str] = match category {
        "signature_detection" => &[
            "Review `sentinel quarantine list`; keep the file isolated unless you know it is benign.",
            "Identify how the file arrived (download source, application) before restoring or deleting anything.",
            "Check whether other files with the same SHA-256 exist under your monitored directories.",
        ],
        "integrity_drift" => &[
            "Compare each changed path with `sentinel integrity check` and recent package updates.",
            "Do not replace the baseline until every difference is explained.",
        ],
        "suspicious_process" => &[
            "Inspect the process with `sentinel incidents investigate`; many development builds run from temporary or replaced files.",
            "If it is unexpected, review how it was started before stopping it yourself.",
        ],
        "privacy_access" => &[
            "Confirm the application is expected to use the device; add it to the trusted list only if it is.",
        ],
        "network_activity" => &[
            "Review the listener or connection owner and your firewall zone; block only sources you have verified.",
        ],
        "performance" => &[
            "Use `sentinel report` for the diagnostic breakdown; this is a resource observation, not a security finding.",
        ],
        "configuration_risk" => {
            &["Follow the recommendation printed by `sentinel audit` for the repeated finding."]
        }
        _ => &["Review the timeline and decide whether the observation is expected."],
    };
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// Turn a draft into an incident. `now` is the creation time; IDs derive from the earliest member.
pub fn build_incident(output: &Output, draft: &Draft, now: u64) -> Incident {
    let members: Vec<&NormEvent> = draft.members.iter().map(|&i| &output.events[i]).collect();
    let seed = members.first().map(|e| e.id.as_str()).unwrap_or("none");
    let hash = Sha256::digest(seed.as_bytes());
    let id = format!(
        "inc-{}",
        hash.iter()
            .take(5)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let severity = members
        .iter()
        .map(|e| e.severity)
        .max()
        .unwrap_or(Severity::Info);
    let strongest = members
        .iter()
        .map(|e| e.confidence)
        .max()
        .unwrap_or(Confidence::Signal);
    let confidence = if members.len() == 1 {
        strongest
    } else if !draft.direct_connected {
        Confidence::Circumstantial // several observations tied only by indirect evidence
    } else if draft.distinct_sources >= 2 {
        strongest.max(Confidence::Corroborated)
    } else {
        strongest
    };
    let category = category_of(&members);
    let headline = members
        .iter()
        .max_by_key(|e| (e.severity, e.confidence))
        .map(|e| e.summary.clone())
        .unwrap_or_default();
    let summary = if members.len() > 1 {
        format!("{headline} (+{} related event(s))", members.len() - 1)
    } else {
        headline
    };
    let times: Vec<u64> = members.iter().filter_map(|e| e.ts).collect();
    let why_for = |event: &NormEvent| -> String {
        draft
            .explanations
            .iter()
            .filter(|x| x.events.contains(&event.id))
            .map(|x| x.text.clone())
            .take(2)
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut limitations = vec![
        "An observation is not proof of compromise; verify with the evidence before acting."
            .to_owned(),
    ];
    if draft
        .explanations
        .iter()
        .any(|x| x.kind == LinkKind::Circumstantial)
    {
        limitations.push("Some links are circumstantial (shared timing or executable name). They suggest, and do not demonstrate, a relationship.".to_owned());
    }
    if members
        .iter()
        .any(|e| e.flags.iter().any(|f| f.starts_with("timestamp_")))
    {
        limitations.push("At least one event has a missing or untrusted timestamp and was excluded from time-based rules.".to_owned());
    }
    if output.stats.truncated {
        limitations.push(format!(
            "Only the newest {MAX_EVENTS} events were analysed; older history may add context."
        ));
    }
    let mut timeline: Vec<&NormEvent> = members.clone();
    timeline.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.ts.cmp(&b.ts)));
    timeline.truncate(MAX_TIMELINE);
    timeline.sort_by(|a, b| (a.ts.is_none(), a.ts, &a.id).cmp(&(b.ts.is_none(), b.ts, &b.id)));
    Incident {
        id,
        created: now,
        updated: now,
        first_observed: times.iter().min().copied(),
        last_observed: times.iter().max().copied(),
        category: category.to_owned(),
        severity,
        confidence,
        status: Status::New,
        summary,
        event_ids: members.iter().map(|e| e.id.clone()).collect(),
        events_total: members.len() as u32,
        timeline: timeline
            .iter()
            .map(|e| TimelineEvent {
                id: e.id.clone(),
                ts: e.ts,
                source: e.source,
                category: e.category.clone(),
                severity: e.severity,
                confidence: e.confidence,
                summary: e.summary.clone(),
                flags: e.flags.iter().map(|f| (*f).to_owned()).collect(),
                why: why_for(e),
            })
            .collect(),
        evidence_refs: Vec::new(),
        explanations: draft.explanations.clone(),
        limitations,
        recommended: recommended(category),
        notes: Vec::new(),
        resolution: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::normalize::{Entities, NormEvent};

    fn ev(
        id: &str,
        ts: Option<u64>,
        source: Source,
        severity: Severity,
        entities: Entities,
    ) -> NormEvent {
        NormEvent {
            id: id.into(),
            ts,
            source,
            category: "t".into(),
            severity,
            confidence: Confidence::Signal,
            summary: format!("event {id}"),
            entities,
            flags: vec![],
        }
    }
    fn av(id: &str, ts: u64, qid: &str) -> NormEvent {
        let mut e = ev(
            id,
            Some(ts),
            Source::Antivirus,
            Severity::High,
            Entities {
                qid: Some(qid.into()),
                ..Default::default()
            },
        );
        e.confidence = Confidence::Confirmed;
        e
    }
    fn proc(id: &str, ts: Option<u64>, pid: u32, exe: &str, sev: Severity) -> NormEvent {
        ev(
            id,
            ts,
            Source::Process,
            sev,
            Entities {
                pid: Some(pid),
                exe: Some(exe.into()),
                ..Default::default()
            },
        )
    }
    const T: u64 = 1_800_000_000;
    fn boots() -> BootMap {
        BootMap::new(vec![
            ("boot-a".into(), T - 100, T + 10_000),
            ("boot-b".into(), T + 20_000, T + 30_000),
        ])
    }

    #[test]
    fn shared_quarantine_id_links_detection_and_restore_directly_without_raising_severity() {
        let restore = ev(
            "r",
            Some(T + 60),
            Source::Quarantine,
            Severity::Low,
            Entities {
                qid: Some("q-1".into()),
                ..Default::default()
            },
        );
        let out = correlate(vec![restore, av("a", T, "q-1")], &boots());
        assert_eq!(out.drafts.len(), 1);
        let incident = build_incident(&out, &out.drafts[0], T + 100);
        assert_eq!(
            incident.severity,
            Severity::High,
            "severity is the maximum of its members, never higher"
        );
        assert_eq!(incident.confidence, Confidence::Confirmed);
        assert_eq!(incident.explanations[0].rule, "quarantine_id");
        assert!(
            incident.explanations[0].text.contains("q-1")
                && incident.explanations[0].kind == LinkKind::Direct
        );
        assert_eq!(incident.event_ids.len(), 2);
    }

    #[test]
    fn time_proximity_alone_never_links_unrelated_events() {
        let a = av("a", T, "q-1");
        let b = ev(
            "b",
            Some(T + 5),
            Source::Network,
            Severity::Medium,
            Entities::default(),
        );
        let c = proc("c", Some(T + 7), 10, "/usr/bin/x", Severity::Medium);
        let out = correlate(vec![a, b, c], &boots());
        assert_eq!(
            out.drafts.len(),
            3,
            "three separate incidents; nothing shares an identifier"
        );
        assert!(out.drafts.iter().all(|d| d.members.len() == 1));
    }

    #[test]
    fn pid_reuse_with_a_different_executable_is_refused() {
        let out = correlate(
            vec![
                proc("a", Some(T), 42, "/tmp/first", Severity::Medium),
                proc("b", Some(T + 30), 42, "/tmp/second", Severity::Medium),
            ],
            &boots(),
        );
        assert_eq!(out.drafts.len(), 2);
        assert_eq!(out.stats.pid_reuse_refused, 1);
    }

    #[test]
    fn same_pid_and_executable_in_one_boot_links_directly_but_across_boots_is_refused() {
        let same = correlate(
            vec![
                proc("a", Some(T), 42, "/tmp/x", Severity::Medium),
                proc("b", Some(T + 300), 42, "/tmp/x", Severity::Medium),
            ],
            &boots(),
        );
        assert_eq!(same.drafts.len(), 1);
        assert_eq!(same.drafts[0].explanations[0].rule, "same_process");
        let across = correlate(
            vec![
                proc("a", Some(T + 9_000), 42, "/tmp/x", Severity::Medium),
                proc("b", Some(T + 20_500), 42, "/tmp/x", Severity::Medium),
            ],
            &boots(),
        );
        assert_eq!(across.drafts.len(), 2, "different boots must not be linked");
        assert_eq!(across.stats.boot_change_refused, 1);
    }

    #[test]
    fn unknown_boot_downgrades_a_pid_link_to_circumstantial_and_caps_confidence() {
        let none = BootMap::default();
        let mut a = proc("a", Some(T), 7, "/tmp/x", Severity::Medium);
        let mut b = proc("b", Some(T + 100), 7, "/tmp/x", Severity::Medium);
        a.confidence = Confidence::Confirmed;
        b.confidence = Confidence::Confirmed;
        let out = correlate(vec![a, b], &none);
        let incident = build_incident(&out, &out.drafts[0], T);
        assert_eq!(out.drafts[0].explanations[0].kind, LinkKind::Circumstantial);
        assert_eq!(incident.confidence, Confidence::Circumstantial);
        assert!(
            incident
                .limitations
                .iter()
                .any(|l| l.contains("circumstantial"))
        );
        let far = correlate(
            vec![
                proc("a", Some(T), 7, "/tmp/x", Severity::Medium),
                proc("b", Some(T + 5_000), 7, "/tmp/x", Severity::Medium),
            ],
            &none,
        );
        assert_eq!(
            far.drafts.len(),
            2,
            "outside the unverified-boot window nothing is linked"
        );
    }

    #[test]
    fn same_executable_with_different_pids_is_only_circumstantial() {
        let out = correlate(
            vec![
                proc("a", Some(T), 1, "/tmp/x", Severity::Medium),
                proc("b", Some(T + 60), 2, "/tmp/x", Severity::Medium),
            ],
            &boots(),
        );
        assert_eq!(out.drafts.len(), 1);
        assert_eq!(out.drafts[0].explanations[0].rule, "same_executable");
        assert_eq!(
            build_incident(&out, &out.drafts[0], T).confidence,
            Confidence::Circumstantial
        );
    }

    #[test]
    fn duplicates_collapse_and_untrusted_timestamps_do_not_participate_in_time_rules() {
        let dup = av("a", T, "q-1");
        let out = correlate(
            vec![
                dup.clone(),
                dup,
                proc("p", None, 9, "/tmp/z", Severity::Medium),
                proc("q", Some(T), 9, "/tmp/z", Severity::Medium),
            ],
            &boots(),
        );
        assert_eq!(out.stats.duplicates, 1);
        assert!(out.stats.untrusted_time_skipped >= 1);
        assert_eq!(out.drafts.iter().filter(|d| d.members.len() > 1).count(), 0);
    }

    #[test]
    fn integrity_difference_near_a_detection_is_circumstantial_and_explained() {
        let drift = ev(
            "d",
            Some(T + 600),
            Source::Integrity,
            Severity::Medium,
            Entities::default(),
        );
        let out = correlate(vec![drift, av("a", T, "q-1")], &boots());
        assert_eq!(out.drafts.len(), 1);
        let incident = build_incident(&out, &out.drafts[0], T + 700);
        let link = incident
            .explanations
            .iter()
            .find(|x| x.rule == "integrity_near_detection")
            .unwrap();
        assert_eq!(link.kind, LinkKind::Circumstantial);
        assert!(link.text.contains("timing alone"));
        assert_eq!(
            incident.confidence,
            Confidence::Circumstantial,
            "circumstantial links cap confidence for the combined incident"
        );
        assert_eq!(incident.severity, Severity::High);
        let far = correlate(
            vec![
                ev(
                    "d",
                    Some(T + 90_000),
                    Source::Integrity,
                    Severity::Medium,
                    Entities::default(),
                ),
                av("a", T, "q-1"),
            ],
            &boots(),
        );
        assert_eq!(far.drafts.len(), 2);
    }

    #[test]
    fn direct_links_across_independent_sources_are_corroborated() {
        let sha = "a".repeat(64);
        let mut a = ev(
            "a",
            Some(T),
            Source::Antivirus,
            Severity::High,
            Entities {
                sha256: Some(sha.clone()),
                ..Default::default()
            },
        );
        a.confidence = Confidence::Signal;
        let b = ev(
            "b",
            Some(T + 60),
            Source::Integrity,
            Severity::Medium,
            Entities {
                sha256: Some(sha),
                ..Default::default()
            },
        );
        let out = correlate(vec![a, b], &boots());
        let incident = build_incident(&out, &out.drafts[0], T);
        assert_eq!(incident.confidence, Confidence::Corroborated);
        assert_eq!(incident.severity, Severity::High);
    }

    #[test]
    fn repeated_configuration_findings_need_three_observations() {
        let obs = |id: &str, ts| {
            ev(
                id,
                Some(ts),
                Source::Audit,
                Severity::Low,
                Entities {
                    config_id: Some("ld_library_path".into()),
                    ..Default::default()
                },
            )
        };
        assert!(
            correlate(vec![obs("a", T), obs("b", T + 10)], &boots())
                .drafts
                .is_empty()
        );
        let out = correlate(
            vec![obs("a", T), obs("b", T + 10), obs("c", T + 20)],
            &boots(),
        );
        assert_eq!(out.drafts.len(), 1);
        assert_eq!(
            build_incident(&out, &out.drafts[0], T).category,
            "configuration_risk"
        );
    }

    #[test]
    fn info_only_components_never_become_incidents_and_ids_are_stable() {
        let quiet = ev(
            "q",
            Some(T),
            Source::Filesystem,
            Severity::Info,
            Entities::default(),
        );
        assert!(correlate(vec![quiet], &boots()).drafts.is_empty());
        let one = correlate(vec![av("a", T, "q-1"), av("b", T + 5, "q-1")], &boots());
        let two = correlate(vec![av("b", T + 5, "q-1"), av("a", T, "q-1")], &boots());
        assert_eq!(
            build_incident(&one, &one.drafts[0], 1).id,
            build_incident(&two, &two.drafts[0], 2).id,
            "input order must not change the ID"
        );
    }

    #[test]
    fn moderate_performance_events_are_diagnostics_not_incidents() {
        let health = |id: &str, sev| ev(id, Some(T), Source::Health, sev, Entities::default());
        assert!(
            correlate(vec![health("a", Severity::Medium)], &boots())
                .drafts
                .is_empty()
        );
        assert_eq!(
            correlate(vec![health("b", Severity::High)], &boots())
                .drafts
                .len(),
            1
        );
    }

    #[test]
    fn processing_is_bounded() {
        let many: Vec<NormEvent> = (0..MAX_EVENTS + 50)
            .map(|i| {
                ev(
                    &format!("e{i}"),
                    Some(T + i as u64),
                    Source::Health,
                    Severity::Medium,
                    Entities::default(),
                )
            })
            .collect();
        let out = correlate(many, &boots());
        assert!(out.stats.truncated && out.events.len() == MAX_EVENTS);
    }

    #[test]
    fn boot_map_assigns_timestamps_to_boots_with_slack() {
        let map = BootMap::from_telemetry(&[
            format!(r#"{{"boot_id":"x","timestamp_epoch":{T}}}"#),
            format!(r#"{{"boot_id":"x","timestamp_epoch":{}}}"#, T + 600),
            "garbage".into(),
        ]);
        assert_eq!(map.boot_of(T + 300), Some("x"));
        assert_eq!(map.boot_of(T + 10_000), None);
    }
}
