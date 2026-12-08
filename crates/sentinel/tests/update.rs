//! CLI-level update checks using saved metadata only (no network).
use std::process::Command;

fn run(json: &str, extra: &[&str]) -> (bool, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("release.json");
    std::fs::write(&file, json).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(["update", "check", "--from-file"])
        .arg(&file)
        .args(extra)
        .env("XDG_STATE_HOME", dir.path())
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

fn meta(tag: &str) -> String {
    format!(
        r#"{{"tag_name":"{tag}","html_url":"https://github.com/Bahut/sentinel-endpoint/releases/tag/{tag}","body":"n","assets":[]}}"#
    )
}

#[test]
fn newer_release_is_reported_without_downloading() {
    let (ok, out, _) = run(&meta("v99.0.0"), &[]);
    assert!(
        ok && out.contains("Update available") && out.contains("Nothing was downloaded"),
        "{out}"
    );
    let (_, json, _) = run(&meta("v99.0.0"), &["--json"]);
    assert!(json.contains("\"state\": \"available\""), "{json}");
}

#[test]
fn older_release_is_never_offered() {
    let (ok, out, _) = run(&meta("v0.1.0"), &[]);
    assert!(ok && out.contains("No downgrade"), "{out}");
}

#[test]
fn malformed_metadata_fails_cleanly() {
    let (ok, _, err) = run("{\"tag_name\":\"nope\"}", &[]);
    assert!(!ok && err.contains("release tag"), "{err}");
}

#[test]
fn download_requires_confirmation() {
    let out = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(["update", "download"])
        .output()
        .unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--confirm"));
}
