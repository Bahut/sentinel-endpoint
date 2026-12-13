//! Bounded, deterministic malformed-input tests: every parser that reads data from outside SENTINEL's own trusted
//! code (state files, kernel text, tool output, release metadata) is fed mutated and random input. The property tested is
//! "no panic, no unbounded time"; each parser also keeps its own correctness tests. This is not coverage-guided fuzzing.
use crate::{audit, config, health, investigation, privacy, service, update};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Mutate a seed: flip bytes, truncate, splice, duplicate and inject boundary values.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..=rng.below(6) {
        match rng.below(7) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.next() as u8;
            }
            1 if !data.is_empty() => data.truncate(rng.below(data.len())),
            2 => data.extend_from_slice(&seed[..rng.below(seed.len() + 1)]),
            3 if !data.is_empty() => {
                let i = rng.below(data.len());
                data.insert(i, [b'"', b'\\', b'{', b'}', 0, b'\n', 0xff][rng.below(7)]);
            }
            4 => data.extend_from_slice(b"18446744073709551616"),
            5 if data.len() > 2 => {
                let i = rng.below(data.len() - 1);
                data.drain(i..i + 1 + rng.below(data.len() - i - 1));
            }
            _ => data.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
        }
    }
    data
}

/// `SENTINEL_FUZZ_SCALE=N` multiplies every iteration count (default 1) for longer local runs.
fn corpus(seeds: &[&str], n: usize) -> Vec<Vec<u8>> {
    let n = n * std::env::var("SENTINEL_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, 100);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out: Vec<Vec<u8>> = seeds.iter().map(|s| s.as_bytes().to_vec()).collect();
    out.push(Vec::new());
    for i in 0..n {
        let seed = seeds[i % seeds.len()].as_bytes();
        out.push(mutate(&mut rng, seed));
    }
    out
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn release_metadata_checksums_and_versions_never_panic() {
    let seeds = [
        r#"{"tag_name":"v1.2.3","draft":false,"prerelease":false,"html_url":"https://github.com/Bahut/sentinel-endpoint/releases/tag/v1.2.3","body":"n","assets":[{"name":"SHA256SUMS","size":3,"browser_download_url":"https://github.com/Bahut/sentinel-endpoint/releases/download/v1.2.3/SHA256SUMS"}]}"#,
        "v1.2.3-rc.1+build",
        "0000000000000000000000000000000000000000000000000000000000000000  sentinel-1.2.3-linux-x86_64.tar.gz\n",
    ];
    for bytes in corpus(&seeds, 4000) {
        let _ = update::evaluate("0.9.0", &bytes);
        let _ = update::parse_release(&bytes);
        let text = lossy(&bytes);
        let _ = update::Version::parse(&text);
        let _ = update::parse_sums(&text);
    }
}

#[test]
fn monitor_configuration_never_panics_and_never_accepts_system_paths() {
    let seeds = [
        "watch /home/u/Documents\nexclude /home/u/skip\nquick-scan 6\nbehavior burst-files=50\n",
        "watch /etc\nwatch relative/path\nquick-scan off\nbehavior off\n",
    ];
    for bytes in corpus(&seeds, 4000) {
        let parsed = config::parse(&lossy(&bytes));
        assert!(parsed.watch.len() <= config::MAX_ROOTS);
        assert!(
            parsed.watch.iter().all(|p| p.is_absolute()
                && !p.starts_with("/etc")
                && !p.starts_with("/usr")
                && !p.starts_with("/proc")),
            "{:?}",
            parsed.watch
        );
        assert!(parsed.quick_hours.is_none_or(|h| (1..=168).contains(&h)));
        let _ = config::parse(&config::render(&parsed)); // render output is itself parseable
    }
}

#[test]
fn event_normalization_never_panics_and_bounds_every_field() {
    let seeds = [
        r#"{"category":"antivirus_signature","timestamp_epoch":1800000000,"evidence":{"signature":"Eicar-Test-Signature","source_display":"/home/u/x","sha256":"aa","original":{"device":1,"inode":2}},"isolated":true,"quarantine_copy":"/s/quarantine/q-abc"}"#,
        r#"{"category":"privacy_observation","timestamp_epoch":1800000000,"access":{"pid":4242,"executable":"/usr/bin/x","kind":"camera"}}"#,
        r#"{"category":"behavior_indicator","timestamp_epoch":1800000000,"kind":"file_activity_burst","count":210,"window_secs":30,"confidence":"low","directories":["/home/u/Documents (210)"]}"#,
        r#"{"category":"integrity_check","timestamp_epoch":1800000000,"differences":3}"#,
    ];
    for bytes in corpus(&seeds, 5000) {
        let line = lossy(&bytes);
        if let Ok(event) = investigation::normalize::normalize(&line, 1_800_000_100) {
            assert!(
                event.summary.chars().count() <= 400,
                "summary stays bounded"
            );
            assert!(event.category.chars().count() <= 64);
        }
    }
}

#[test]
fn kernel_and_tool_text_parsers_never_panic() {
    let proc_net = [
        "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A\n",
    ];
    let ss = [
        "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\nLISTEN 0 128 [::]:80 [::]:*\n",
    ];
    let mountinfo = ["36 35 98:0 /mnt1 /run/media/u/USB rw,noatime master:1 - ext3 /dev/sda1 rw\n"];
    for bytes in corpus(&proc_net, 3000) {
        let _ = privacy::parse_proc_net_for_test(&lossy(&bytes));
    }
    for bytes in corpus(&ss, 3000) {
        let text = lossy(&bytes);
        let _ = audit::parse_listeners(&text, true);
        let _ = audit::parse_listeners(&text, false);
    }
    for bytes in corpus(&mountinfo, 3000) {
        let _ = service::removable_mounts_for_test(&lossy(&bytes));
    }
    for bytes in corpus(
        &[r#"{"critical_warning":0,"temperature":310,"percentage_used":3,"power_on_hours":100}"#],
        3000,
    ) {
        let _ = health::parse_nvme_smart("nvme0", &lossy(&bytes));
    }
}

#[test]
fn state_files_with_corrupt_content_are_errors_not_panics() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    crate::host::private_dir(&state).unwrap();
    let heartbeat_seed = r#"{"timestamp":1800000000,"engine":"Clamd","engine_error":null,"watched":1,"isolation_roots":0,"removable":0,"queued":0,"coverage_loss":0,"completed_scans":1,"detections":0,"last_scan_error":null,"roots":[],"exclusions":[],"config_warnings":[],"quick_scan":"idle","last_quick_scan":0,"quick_scan_files":0}"#;
    for (i, bytes) in corpus(&[heartbeat_seed, r#"{"incidents":[],"schema":1}"#], 600)
        .into_iter()
        .enumerate()
    {
        std::fs::write(state.join("collector-status.json"), &bytes).unwrap();
        std::fs::write(state.join("investigation-incidents.json"), &bytes).unwrap();
        let _ = service::read_heartbeat(&state);
        let _ = investigation::store::load(&state);
        let _ = investigation::store::refresh(&state, 1_800_000_000 + i as u64);
    }
}
