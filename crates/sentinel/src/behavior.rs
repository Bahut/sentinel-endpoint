//! Lightweight, explainable behavioural indicators over telemetry the collector already receives: inotify write and
//! create events inside the directories the user asked SENTINEL to watch.
//!
//! What this is: a recorded observation ("many distinct files were written in a short time", "several files were created
//! already executable") with a confidence level, an explanation and its limits. What this is not: detection of
//! ransomware or any specific malware, and never a response. An indicator only appends an event; it does not block,
//! quarantine, kill or modify anything. Legitimate activity (archive extraction, builds, sync clients, photo imports)
//! produces the same pattern, so confidence is never above "medium".
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BehaviorConfig {
    pub enabled: bool,
    /// Distinct files written or created within `burst_secs` that raise a file-activity burst.
    pub burst_files: usize,
    pub burst_secs: u64,
    /// Files created already executable within `exec_secs` that raise an executable-creation indicator.
    pub exec_files: usize,
    pub exec_secs: u64,
    /// After an indicator of a kind, further indicators of that kind are suppressed (and counted) for this long.
    pub cooldown_secs: u64,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            burst_files: 200,
            burst_secs: 30,
            exec_files: 5,
            exec_secs: 120,
            cooldown_secs: 600,
        }
    }
}

impl BehaviorConfig {
    /// Parse the value of a `behavior` line in monitor.conf: `off`, or `key=value` pairs
    /// (`burst-files`, `burst-secs`, `exec-files`, `exec-secs`, `cooldown-secs`). Out-of-range values are rejected.
    pub fn apply(&mut self, value: &str) -> Result<(), String> {
        if value == "off" {
            self.enabled = false;
            return Ok(());
        }
        let mut next = *self;
        for pair in value.split_whitespace() {
            let (key, number) = pair.split_once('=').ok_or("expected key=value")?;
            let n: u64 = number.parse().map_err(|_| "value must be a number")?;
            let within = |low: u64, high: u64| {
                (low..=high)
                    .contains(&n)
                    .then_some(n)
                    .ok_or_else(|| format!("{key} must be {low}–{high}"))
            };
            match key {
                "burst-files" => next.burst_files = within(20, 100_000)? as usize,
                "burst-secs" => next.burst_secs = within(5, 600)?,
                "exec-files" => next.exec_files = within(2, 1_000)? as usize,
                "exec-secs" => next.exec_secs = within(10, 3_600)?,
                "cooldown-secs" => next.cooldown_secs = within(30, 86_400)?,
                _ => return Err(format!("unknown setting {key}")),
            }
        }
        next.enabled = true;
        *self = next;
        Ok(())
    }

    pub fn render(&self) -> String {
        if !self.enabled {
            return "behavior off\n".into();
        }
        format!(
            "behavior burst-files={} burst-secs={} exec-files={} exec-secs={} cooldown-secs={}\n",
            self.burst_files, self.burst_secs, self.exec_files, self.exec_secs, self.cooldown_secs
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Indicator {
    pub kind: &'static str,
    /// "low", or "medium" when the activity kept going through the cooldown; there is deliberately no "high".
    pub confidence: &'static str,
    pub count: usize,
    pub window_secs: u64,
    /// Up to three directories with the most files, never file names or contents.
    pub directories: Vec<String>,
    pub explanation: String,
    pub limitations: &'static str,
    /// Events of this kind suppressed by the cooldown since the previous indicator.
    pub suppressed: u64,
}

const LIMITATIONS: &str = "Based on inotify write/create events in watched directories only; it cannot tell benign bulk activity (extraction, builds, sync, imports) from malicious activity, does not see content, and misses files in excluded or unwatched directories and events lost to queue overflow. Not a verdict.";
const KEEP: usize = 4096;

#[derive(Default)]
struct Kind {
    seen: VecDeque<(u64, PathBuf)>,
    /// Occurrences of each path inside `seen`; its length is the distinct-file count, kept incrementally so that one
    /// event costs O(log n) instead of rebuilding a set (a rebuild per event made heavy file activity burn CPU).
    counts: HashMap<PathBuf, usize>,
    last: Option<u64>,
    suppressed: u64,
}

pub struct Detector {
    config: BehaviorConfig,
    writes: Kind,
    execs: Kind,
}

impl Detector {
    pub fn new(config: BehaviorConfig) -> Self {
        Self {
            config,
            writes: Kind::default(),
            execs: Kind::default(),
        }
    }

    pub fn set_config(&mut self, config: BehaviorConfig) {
        self.config = config;
    }

    /// Record one write/create event at `now` (seconds). `executable` means the file already has an execute bit.
    pub fn observe(&mut self, now: u64, path: &Path, executable: bool) -> Vec<Indicator> {
        if !self.config.enabled {
            return Vec::new();
        }
        let c = self.config;
        let mut found = Vec::new();
        found.extend(Self::push(
            &mut self.writes,
            now,
            path,
            (c.burst_secs, c.burst_files, c.cooldown_secs),
            "file_activity_burst",
        ));
        if executable {
            found.extend(Self::push(
                &mut self.execs,
                now,
                path,
                (c.exec_secs, c.exec_files, c.cooldown_secs),
                "executable_creation_burst",
            ));
        }
        found
    }

    fn push(
        kind: &mut Kind,
        now: u64,
        path: &Path,
        (window, threshold, cooldown): (u64, usize, u64),
        name: &'static str,
    ) -> Option<Indicator> {
        // Events arrive in time order; an older timestamp (clock step back) is treated as "now" so state stays bounded.
        let now = kind.seen.back().map_or(now, |(last, _)| now.max(*last));
        kind.seen.push_back((now, path.to_owned()));
        *kind.counts.entry(path.to_owned()).or_default() += 1;
        while kind
            .seen
            .front()
            .is_some_and(|(t, _)| now.saturating_sub(*t) > window)
            || kind.seen.len() > KEEP
        {
            if let Some((_, old)) = kind.seen.pop_front()
                && let Some(n) = kind.counts.get_mut(&old)
            {
                *n -= 1;
                if *n == 0 {
                    kind.counts.remove(&old);
                }
            }
        }
        if kind.counts.len() < threshold {
            return None;
        }
        if kind
            .last
            .is_some_and(|last| now.saturating_sub(last) < cooldown)
        {
            kind.suppressed += 1;
            return None;
        }
        let count = kind.counts.len();
        let mut per_dir: BTreeMap<&Path, usize> = BTreeMap::new();
        for p in kind.counts.keys() {
            *per_dir
                .entry(p.parent().unwrap_or(Path::new("/")))
                .or_default() += 1;
        }
        let mut dirs: Vec<_> = per_dir.into_iter().collect();
        dirs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let directories: Vec<String> = dirs
            .iter()
            .take(3)
            .map(|(d, n)| format!("{} ({n})", d.display()))
            .collect();
        let suppressed = std::mem::take(&mut kind.suppressed);
        // Medium only when activity of the same kind kept exceeding the threshold through the whole cooldown.
        let confidence = if suppressed as usize >= threshold {
            "medium"
        } else {
            "low"
        };
        let what = if name == "file_activity_burst" {
            "written or created"
        } else {
            "created already executable"
        };
        let explanation = format!(
            "{count} distinct files were {what} within {window} s (threshold {threshold}) in {}.",
            directories.join(", ")
        );
        kind.last = Some(now);
        kind.seen.clear();
        kind.counts.clear();
        Some(Indicator {
            kind: name,
            confidence,
            count,
            window_secs: window,
            directories,
            explanation,
            limitations: LIMITATIONS,
            suppressed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> BehaviorConfig {
        BehaviorConfig {
            burst_files: 20,
            burst_secs: 10,
            exec_files: 3,
            exec_secs: 60,
            cooldown_secs: 300,
            ..Default::default()
        }
    }

    fn feed(
        d: &mut Detector,
        start: u64,
        n: usize,
        step: u64,
        dir: &str,
        exec: bool,
    ) -> Vec<Indicator> {
        (0..n)
            .flat_map(|i| {
                d.observe(
                    start + i as u64 * step,
                    &PathBuf::from(format!("{dir}/f{i}")),
                    exec,
                )
            })
            .collect()
    }

    #[test]
    fn a_burst_over_the_threshold_is_reported_with_an_explanation_and_limits() {
        let mut d = Detector::new(cfg());
        let found = feed(&mut d, 1000, 25, 0, "/home/u/Documents", false);
        assert_eq!(found.len(), 1);
        let i = &found[0];
        assert_eq!(
            (i.kind, i.confidence, i.count),
            ("file_activity_burst", "low", 20)
        );
        assert!(
            i.explanation.contains("20 distinct files")
                && i.explanation.contains("/home/u/Documents (20)")
        );
        assert!(i.limitations.contains("Not a verdict"));
        assert!(!i.explanation.to_lowercase().contains("ransomware"));
    }

    #[test]
    fn slow_or_small_activity_is_never_reported() {
        let mut d = Detector::new(cfg());
        assert!(feed(&mut d, 1000, 19, 0, "/a", false).is_empty());
        // 1000 files at one per second: at most 11 fall inside any 10 s window
        assert!(feed(&mut d, 2000, 1000, 1, "/b", false).is_empty());
    }

    #[test]
    fn repeated_writes_to_the_same_file_count_once() {
        let mut d = Detector::new(cfg());
        let p = PathBuf::from("/home/u/log.txt");
        assert!((0..5000).all(|i| d.observe(1000 + i / 1000, &p, false).is_empty()));
    }

    #[test]
    fn cooldown_deduplicates_and_sustained_activity_raises_confidence_to_medium() {
        let mut d = Detector::new(cfg());
        assert_eq!(feed(&mut d, 1000, 20, 0, "/x", false).len(), 1);
        // 100 more distinct files inside the cooldown: no new indicators, but they are counted
        assert!(feed(&mut d, 1100, 100, 0, "/y", false).is_empty());
        let later = feed(&mut d, 1400, 20, 0, "/z", false);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].confidence, "medium");
        assert!(later[0].suppressed >= 20);
        // quiet after the cooldown: back to low
        let quiet = feed(&mut d, 5000, 20, 0, "/q", false);
        assert_eq!(
            (quiet.len(), quiet[0].confidence, quiet[0].suppressed),
            (1, "low", 0)
        );
    }

    #[test]
    fn executables_are_counted_separately_and_need_the_execute_bit() {
        let mut d = Detector::new(cfg());
        assert!(feed(&mut d, 1000, 2, 0, "/dl", true).is_empty());
        assert!(feed(&mut d, 1002, 5, 0, "/plain", false).is_empty());
        let found = feed(&mut d, 1010, 3, 1, "/dl2", true);
        assert!(
            found
                .iter()
                .any(|i| i.kind == "executable_creation_burst" && i.count == 3)
        );
    }

    #[test]
    fn clock_going_backwards_stays_bounded_and_does_not_panic() {
        let mut d = Detector::new(cfg());
        for i in 0..20_000u64 {
            d.observe(
                5000 - (i % 50),
                &PathBuf::from(format!("/t/{i}")),
                i % 2 == 0,
            );
        }
        assert!(d.writes.seen.len() <= KEEP && d.execs.seen.len() <= KEEP);
    }

    #[test]
    fn disabled_detector_records_nothing_and_config_parses_strictly() {
        let mut off = Detector::new(BehaviorConfig {
            enabled: false,
            ..cfg()
        });
        assert!(feed(&mut off, 1000, 500, 0, "/x", true).is_empty());
        let mut c = BehaviorConfig::default();
        assert!(
            c.apply("burst-files=50 burst-secs=20").is_ok()
                && c.burst_files == 50
                && c.burst_secs == 20
        );
        for bad in [
            "burst-files=5",
            "burst-secs=9999",
            "exec-files=x",
            "bogus=1",
            "burst-files",
            "cooldown-secs=1",
        ] {
            let mut target = BehaviorConfig::default();
            assert!(target.apply(bad).is_err(), "{bad}");
            assert_eq!(
                target,
                BehaviorConfig::default(),
                "a rejected line changes nothing"
            );
        }
        let mut c = BehaviorConfig::default();
        c.apply("off").unwrap();
        assert!(!c.enabled && c.render() == "behavior off\n");
        let mut round = BehaviorConfig {
            burst_files: 77,
            ..Default::default()
        };
        let text = round.render();
        let mut parsed = BehaviorConfig::default();
        parsed
            .apply(text.trim().trim_start_matches("behavior "))
            .unwrap();
        round.enabled = true;
        assert_eq!(parsed, round);
    }
}
