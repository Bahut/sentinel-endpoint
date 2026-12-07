//! End-to-end checks of the investigation CLI against the real binary, an isolated temporary
//! state directory and benign synthetic events. Nothing here touches the user's real state.
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

struct Run {
    ok: bool,
    out: String,
    err: String,
}

fn sentinel(root: &Path, args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .env("XDG_STATE_HOME", root)
        .args(args)
        .output()
        .unwrap();
    Run {
        ok: output.status.success(),
        out: String::from_utf8_lossy(&output.stdout).into_owned(),
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A private state directory with a detection, its quarantine restore, noise, and a broken line.
fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("sentinel");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let t = now() - 600;
    let lines = [
        format!(
            r#"{{"category":"antivirus_signature","isolated":true,"quarantine_copy":"q-cli123","evidence":{{"signature":"Synthetic-Test","sha256":"{}","source_display":"/home/fixture/Downloads/<b>test</b>.txt","timestamp_epoch":{t},"original":{{"device":1,"inode":7}}}}}}"#,
            "d".repeat(64)
        ),
        format!(
            r#"{{"category":"quarantine_restored","id":"q-cli123","timestamp_epoch":{}}}"#,
            t + 60
        ),
        format!(r#"{{"category":"quick_scan","timestamp_epoch":{t}}}"#),
        "this line is not json".to_owned(),
    ];
    let path = state.join("events.jsonl");
    fs::write(&path, lines.join("\n") + "\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    root
}

fn first_incident(root: &Path) -> String {
    let list = sentinel(root, &["incidents", "list"]);
    assert!(list.ok, "{}", list.err);
    list.out
        .split_whitespace()
        .find(|w| w.starts_with("inc-"))
        .expect("an incident id")
        .to_owned()
}

#[test]
fn v060_commands_keep_working_and_help_lists_the_new_workflow() {
    let root = fixture();
    let legacy = sentinel(root.path(), &["incidents"]);
    assert!(
        legacy.ok && legacy.out.contains("SSH journal"),
        "plain `incidents` must keep its v0.6.0 report"
    );
    let help = sentinel(root.path(), &["incidents", "--help"]);
    for word in ["list", "timeline", "investigate", "resolve", "refresh"] {
        assert!(help.out.contains(word), "{word} missing from help");
    }
    assert!(
        sentinel(root.path(), &["report", "--previous"])
            .out
            .contains("boot sebelumnya")
    );
}

#[test]
fn incident_lifecycle_from_refresh_to_resolution_keeps_the_original_events() {
    let root = fixture();
    let refresh = sentinel(root.path(), &["incidents", "refresh"]);
    assert!(
        refresh.ok && refresh.out.contains("1 incident(s) total"),
        "{}",
        refresh.out
    );
    assert!(
        refresh.out.contains("1 rejected"),
        "the malformed line is counted, not fatal"
    );
    let id = first_incident(root.path());
    let list = sentinel(root.path(), &["incidents", "list"]).out;
    assert!(
        list.contains("high") && list.contains("confirmed"),
        "{list}"
    );
    let show = sentinel(root.path(), &["incidents", "show", &id]).out;
    assert!(
        show.contains("[Direct] quarantine_id")
            && show.contains("none are performed automatically"),
        "{show}"
    );
    assert!(
        sentinel(
            root.path(),
            &["incidents", "timeline", &id, "--severity", "high"]
        )
        .out
        .contains("1 event(s) in the timeline")
    );
    assert!(sentinel(root.path(), &["incidents", "status", &id, "investigating"]).ok);
    assert!(sentinel(root.path(), &["incidents", "note", &id, "looked at it"]).ok);
    assert!(
        sentinel(
            root.path(),
            &["incidents", "resolve", &id, "--note", "synthetic"]
        )
        .ok
    );
    assert!(
        sentinel(root.path(), &["incidents", "list"])
            .out
            .contains("0 incident(s) match"),
        "closed incidents are hidden by default"
    );
    assert!(
        sentinel(root.path(), &["incidents", "list", "--all"])
            .out
            .contains(&id)
    );
    let events = fs::read_to_string(root.path().join("sentinel/events.jsonl")).unwrap();
    assert!(
        events.contains("Synthetic-Test"),
        "original events must stay untouched"
    );
    let audit = fs::read_to_string(root.path().join("sentinel/investigation-audit.jsonl")).unwrap();
    assert!(audit.contains("incident_status_changed") && audit.contains("incident_note_added"));
}

#[test]
fn invalid_input_fails_with_actionable_messages_and_changes_nothing() {
    let root = fixture();
    let bad = [
        (vec!["incidents", "show", "inc-nope"], "no incident"),
        (
            vec!["incidents", "list", "--severity", "extreme"],
            "unknown severity",
        ),
        (
            vec!["incidents", "list", "--source", "nonsense"],
            "unknown source",
        ),
        (
            vec!["incidents", "list", "--since", "yesterday"],
            "neither an epoch",
        ),
        (
            vec!["evidence", "collect", "file", "relative/path"],
            "absolute",
        ),
        (vec!["evidence", "prune"], "--confirm"),
        (vec!["evidence", "verify", "evd-nope"], "no evidence record"),
        (vec!["cases", "show", "case-nope"], "no case"),
        (vec!["report", "export", "case-nope"], "no case"),
    ];
    for (args, expect) in bad {
        let run = sentinel(root.path(), &args);
        assert!(!run.ok && run.err.contains(expect), "{args:?}: {}", run.err);
    }
    let id = {
        sentinel(root.path(), &["incidents", "refresh"]);
        first_incident(root.path())
    };
    let status = sentinel(root.path(), &["incidents", "status", &id, "closed"]);
    assert!(!status.ok && status.err.contains("use new, investigating"));
}

#[test]
fn evidence_is_metadata_only_tamper_evident_and_prune_needs_confirmation() {
    let root = fixture();
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("sample.txt");
    fs::write(&file, "SECRET-CONTENT-MUST-NOT-BE-COPIED").unwrap();
    let collected = sentinel(
        root.path(),
        &["evidence", "collect", "file", file.to_str().unwrap()],
    );
    assert!(
        collected.ok && collected.out.contains("no file contents were copied"),
        "{}",
        collected.err
    );
    let id = collected.out.split_whitespace().nth(1).unwrap().to_owned();
    let record =
        fs::read_to_string(root.path().join(format!("sentinel/evidence/{id}.json"))).unwrap();
    assert!(!record.contains("SECRET-CONTENT") && record.contains("sha256"));
    assert!(sentinel(root.path(), &["evidence", "verify"]).ok);
    fs::write(
        root.path().join(format!("sentinel/evidence/{id}.json")),
        record.replace("file", "fiLe"),
    )
    .unwrap();
    let verify = sentinel(root.path(), &["evidence", "verify", &id]);
    assert!(
        !verify.ok && verify.out.contains("MODIFIED"),
        "tampering must fail verification: {}",
        verify.out
    );
    let process = sentinel(
        root.path(),
        &[
            "evidence",
            "collect",
            "process",
            &std::process::id().to_string(),
        ],
    );
    assert!(process.ok);
    let pid = std::process::id().to_string();
    let shown = sentinel(root.path(), &["evidence", "list"]).out;
    assert!(shown.contains("process") && shown.contains(&pid) || shown.contains("pid"));
}

#[test]
fn cases_reports_and_redaction_work_without_deleting_anything() {
    let root = fixture();
    sentinel(root.path(), &["incidents", "refresh"]);
    let id = first_incident(root.path());
    let created = sentinel(root.path(), &["cases", "create", "CLI test case"]);
    let case = created.out.split_whitespace().nth(1).unwrap().to_owned();
    assert!(sentinel(root.path(), &["cases", "add", &case, &id]).ok);
    assert!(sentinel(root.path(), &["cases", "note", &case, "first note"]).ok);
    let text = sentinel(root.path(), &["report", "generate", &case]);
    assert!(
        text.ok && text.out.contains("Limitations:") && text.out.contains(&id),
        "{}",
        text.out
    );
    let dir = tempfile::tempdir().unwrap();
    let html = dir.path().join("r.html");
    let export = sentinel(
        root.path(),
        &[
            "report",
            "export",
            &case,
            "--format",
            "html",
            "--redact",
            "--output",
            html.to_str().unwrap(),
        ],
    );
    assert!(
        export.ok && export.out.contains("redacted"),
        "{}",
        export.err
    );
    let body = fs::read_to_string(&html).unwrap();
    assert!(
        body.contains("&lt;b&gt;test&lt;/b&gt;") && !body.contains("<b>test</b>"),
        "untrusted markup must be escaped"
    );
    assert!(!body.contains("<script") && body.contains("default-src 'none'"));
    assert_eq!(
        fs::metadata(&html).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !sentinel(
            root.path(),
            &[
                "report",
                "export",
                &case,
                "--output",
                html.to_str().unwrap()
            ]
        )
        .ok,
        "existing files are never overwritten"
    );
    assert!(!sentinel(root.path(), &["report", "export", &case, "--format", "pdf"]).ok);
    assert!(
        sentinel(root.path(), &["cases", "archive", &case])
            .out
            .contains("Nothing was deleted")
    );
    assert!(
        sentinel(root.path(), &["incidents", "list"])
            .out
            .contains(&id),
        "archiving a case keeps its incidents"
    );
    assert!(
        sentinel(root.path(), &["cases", "show", &case])
            .out
            .contains("archived")
    );
}

#[test]
fn state_directory_contents_stay_private() {
    let root = fixture();
    sentinel(root.path(), &["incidents", "refresh"]);
    sentinel(root.path(), &["cases", "create", "x"]);
    for item in fs::read_dir(root.path().join("sentinel"))
        .unwrap()
        .flatten()
    {
        let mode = item.metadata().unwrap().permissions().mode() & 0o077;
        assert_eq!(
            mode,
            0,
            "{} must not be accessible to group/others",
            item.path().display()
        );
    }
}
