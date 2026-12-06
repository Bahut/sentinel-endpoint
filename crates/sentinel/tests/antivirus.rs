use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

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
    fs::write(
        &eicar,
        concat!(
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}",
            "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ),
    )
    .unwrap();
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
