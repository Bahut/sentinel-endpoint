use std::{
    fs,
    path::Path,
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

const EICAR: &str = concat!(
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}",
    "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
);

#[test]
#[ignore = "requires host clamd for the desktop scan boundary"]
fn desktop_scan_reports_progress_and_preserves_manual_scan_scope() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    sentinel::host::private_dir(&state).unwrap();
    let watched = root.path().join("inputs");
    std::fs::create_dir(&watched).unwrap();
    fs::write(watched.join("clean.txt"), "safe test input").unwrap();
    let fixture = watched.join("eicar.txt");
    fs::write(&fixture, EICAR).unwrap();
    let mut visits = Vec::new();
    let summary = sentinel::scan::scan_interactive(&state, &watched, |progress| {
        let gate = sentinel::host::private_file(&state.join("scan.lock")).unwrap();
        sentinel::host::lock(&gate, true).unwrap();
        visits.push(progress.visited);
    })
    .unwrap();
    assert!(summary.complete());
    assert_eq!((summary.clean, summary.detections), (1, 1));
    assert!(visits.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(fs::read_to_string(&fixture).unwrap(), EICAR);
    assert_eq!(
        sentinel::scan::quarantine_entries(&state).unwrap()[0].disposition,
        "copy"
    );
}

fn sentinel(state: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .env("XDG_STATE_HOME", state)
        .args(args)
        .output()
        .unwrap()
}

#[test]
#[ignore = "requires installed ClamAV with a readable signature database and YARA"]
fn detects_eicar_scans_clean_files_and_reports_yara_matches() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let clean = root.path().join("clean.txt");
    let eicar = root.path().join("eicar.txt");
    let rules = root.path().join("test.yar");
    fs::write(&eicar, EICAR).unwrap();
    fs::write(&clean, "sentinel benign test marker").unwrap();
    fs::write(
        &rules,
        "rule Sentinel_Test { strings: $x = \"sentinel benign test marker\" condition: $x }",
    )
    .unwrap();

    let result = sentinel(&state, &["scan", clean.to_str().unwrap()]);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("NO MATCH"));

    let result = sentinel(&state, &["scan", eicar.to_str().unwrap()]);
    assert_eq!(
        result.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("protected copy"));
    assert!(
        eicar.exists(),
        "the original EICAR was unexpectedly changed"
    );
    let quarantine = sentinel(&state, &["quarantine", "list"]);
    assert!(quarantine.status.success());
    assert!(String::from_utf8_lossy(&quarantine.stdout).contains("SHA-256"));

    let result = sentinel(
        &state,
        &[
            "scan",
            clean.to_str().unwrap(),
            "--yara-rules",
            rules.to_str().unwrap(),
        ],
    );
    assert_eq!(
        result.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("YARA OBSERVATION"));
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(65);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the monitor"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore = "requires the host Fedora clamd service and access to its Unix socket"]
fn isolates_a_watched_eicar_with_clamd_and_safely_restores_it() {
    let home = std::env::var_os("HOME").unwrap();
    let root = tempfile::Builder::new()
        .prefix("sentinel-av-test-")
        .tempdir_in(home)
        .unwrap();
    let state = root.path().join("state");
    let watched = root.path().join("downloads");
    fs::create_dir(&watched).unwrap();
    let mut monitor = Running(
        Command::new(env!("CARGO_BIN_EXE_sentinel"))
            .env("XDG_STATE_HOME", &state)
            .args([
                "monitor",
                "--daemon",
                "--isolate-dir",
                watched.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(|| {
        assert!(monitor.0.try_wait().unwrap().is_none(), "monitor exited");
        state.join("sentinel/telemetry.jsonl").is_file()
    });
    let source = watched.join("eicar.txt");
    fs::write(&source, EICAR).unwrap();
    wait_for(|| {
        assert!(monitor.0.try_wait().unwrap().is_none(), "monitor exited");
        !source.exists()
            && fs::read_to_string(state.join("sentinel/events.jsonl"))
                .is_ok_and(|events| events.contains("\"isolated\":true"))
    });
    let output = sentinel(&state, &["quarantine", "list"]);
    assert!(output.status.success());
    let list = String::from_utf8(output.stdout).unwrap();
    assert!(list.contains(" | isolated"), "{list}");
    let id = list.split_whitespace().next().unwrap();
    let restored = root.path().join("restored.txt");
    let destination = restored.to_str().unwrap();
    let command = ["quarantine", "restore", id, destination, "--confirm"];
    assert!(sentinel(&state, &command).status.success());
    assert!(!sentinel(&state, &command).status.success());
    assert_eq!(fs::read_to_string(restored).unwrap(), EICAR);
    assert!(
        !sentinel(&state, &["quarantine", "delete", id])
            .status
            .success()
    );
    assert!(
        sentinel(&state, &["quarantine", "delete", id, "--confirm"])
            .status
            .success()
    );
}
