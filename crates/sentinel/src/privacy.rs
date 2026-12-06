use crate::host;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Observation {
    pub kind: &'static str,
    pub evidence: &'static str,
    pub pid: Option<u32>,
    pub executable: Option<PathBuf>,
    pub source: String,
    pub application_label: Option<String>,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub observations: BTreeSet<Observation>,
    pub graph_status: String,
    pub timestamp: u64,
}

fn number(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|id| id.try_into().ok())
        .or_else(|| value.as_str()?.parse().ok())
}

fn graph(bytes: &[u8], resolve: impl Fn(u32) -> Option<PathBuf>) -> Result<BTreeSet<Observation>> {
    let objects: Vec<Value> = serde_json::from_slice(bytes)?;
    if !objects
        .iter()
        .any(|object| object["type"] == "PipeWire:Interface:Core")
    {
        bail!("PipeWire did not expose a Core in its graph");
    }
    let objects: BTreeMap<u32, Value> = objects
        .into_iter()
        .filter_map(|object| Some((number(&object["id"])?, object)))
        .collect();
    let mut observations = BTreeSet::new();
    for object in objects
        .values()
        .filter(|object| object["type"] == "PipeWire:Interface:Link")
    {
        let info = &object["info"];
        if info["state"] != "active" {
            continue;
        }
        let Some(source) = number(&info["output-node-id"]).and_then(|id| objects.get(&id)) else {
            continue;
        };
        let Some(sink) = number(&info["input-node-id"]).and_then(|id| objects.get(&id)) else {
            continue;
        };
        let source = &source["info"]["props"];
        let sink = &sink["info"]["props"];
        let name = source["node.name"].as_str().unwrap_or("unknown node");
        let api = source["device.api"].as_str().unwrap_or_default();
        let source_pid =
            client(source, &objects).and_then(|props| number(&props["pipewire.sec.pid"]));
        let portal_executable = source_pid.and_then(&resolve);
        let screen = [name, source["media.name"].as_str().unwrap_or_default()]
            .iter()
            .any(|name| name.starts_with("xdph-streaming-"))
            && portal_executable
                .as_deref()
                .and_then(Path::file_name)
                .is_some_and(|name| name == "xdg-desktop-portal-hyprland");
        let kind = match (source["media.class"].as_str(), sink["media.class"].as_str()) {
            (Some("Audio/Source" | "Audio/Sink"), Some("Stream/Input/Audio"))
                if name.ends_with(".monitor")
                    || source["media.class"] == "Audio/Sink"
                    || source["device.class"] == "monitor" =>
            {
                "audio monitor (playback source)"
            }
            (Some("Audio/Source"), Some("Stream/Input/Audio"))
                if matches!(api, "alsa" | "bluez5") =>
            {
                "microphone or hardware audio input"
            }
            (Some("Audio/Source"), Some("Stream/Input/Audio")) => "audio input",
            (Some("Video/Source"), Some("Stream/Input/Video"))
                if matches!(api, "v4l2" | "libcamera") =>
            {
                "camera"
            }
            (Some("Video/Source"), Some("Stream/Input/Video") | None) if screen => {
                "Hyprland screen share"
            }
            (Some("Video/Source"), Some("Stream/Input/Video")) => {
                "video input (screen capture possible)"
            }
            _ => continue,
        };
        // User-controlled application.process.id is not an attribution credential.
        let consumer = client(sink, &objects);
        let pid = consumer.and_then(|props| number(&props["pipewire.sec.pid"]));
        let label = consumer
            .and_then(|props| props["application.name"].as_str())
            .map(|name| host::safe(&name.chars().take(120).collect::<String>()));
        observations.insert(Observation {
            kind,
            evidence: if screen {
                "active portal video link; consumer attribution may be a proxy"
            } else {
                "active PipeWire link; client PID may be a proxy"
            },
            pid,
            executable: pid.and_then(&resolve),
            source: host::safe(name),
            application_label: label,
        });
    }
    Ok(observations)
}

fn client<'a>(node: &Value, objects: &'a BTreeMap<u32, Value>) -> Option<&'a Value> {
    let object = objects.get(&number(&node["client.id"])?)?;
    (object["type"] == "PipeWire:Interface:Client").then_some(&object["info"]["props"])
}

fn executable(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

fn devices() -> BTreeSet<Observation> {
    let mut observations = BTreeSet::new();
    for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        for descriptor in fs::read_dir(process.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let Ok(target) = fs::read_link(descriptor.path()) else {
                continue;
            };
            let path = target.to_string_lossy();
            let kind = if path
                .strip_prefix("/dev/video")
                .is_some_and(|idx| !idx.is_empty() && idx.bytes().all(|byte| byte.is_ascii_digit()))
            {
                "video device"
            } else if path.starts_with("/dev/snd/pcm") && path.ends_with('c') {
                "audio capture device"
            } else {
                continue;
            };
            if !descriptor
                .path()
                .metadata()
                .is_ok_and(|metadata| metadata.file_type().is_char_device())
            {
                continue;
            }
            observations.insert(Observation {
                kind,
                evidence: "open device descriptor; streaming not established",
                pid: Some(pid),
                executable: executable(pid),
                source: host::safe(&path),
                application_label: None,
            });
        }
    }
    observations
}

pub fn snapshot() -> Snapshot {
    let mut observations = devices();
    let graph_status = match host::command("/usr/bin/pw-dump", &[], 4).and_then(|output| {
        if !output.status.success() {
            bail!("pw-dump failed ({})", output.status);
        }
        graph(&output.bytes, executable)
    }) {
        Ok(graph) => {
            observations.extend(graph);
            "PipeWire graph readable".into()
        }
        Err(error) => format!("PipeWire graph unavailable: {error}"),
    };
    Snapshot {
        observations,
        graph_status,
        timestamp: host::now(),
    }
}

pub fn allowlist(state: &Path) -> Result<BTreeSet<PathBuf>> {
    Ok(trusted_text(state)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && Path::new(line).is_absolute())
        .map(PathBuf::from)
        .collect())
}

fn trusted_text(state: &Path) -> Result<String> {
    let path = state.join("trusted-apps.txt");
    if !path.try_exists()? {
        return Ok(String::new());
    }
    let mut text = String::new();
    host::private_file(&path)?
        .take(64 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.len() > 64 * 1024 {
        bail!("trusted-apps.txt is too large");
    }
    Ok(text)
}

pub fn set_trusted(state: &Path, executable: &Path, add: bool) -> Result<()> {
    let line = executable.to_str().context("Jalur aplikasi bukan UTF-8.")?;
    if !executable.is_absolute()
        || line.len() > 4096
        || line.trim() != line
        || line.chars().any(char::is_control)
    {
        bail!("Jalur aplikasi tidak valid.");
    }
    if add {
        let file = host::open_at(libc::AT_FDCWD, executable, libc::O_PATH, 0)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
            bail!("Pilih file program yang dapat dieksekusi.");
        }
    }
    let lock = host::private_file(&state.join("trusted-apps.lock"))?;
    host::lock(&lock, false)?;
    let current = trusted_text(state)?;
    let exists = current.lines().any(|entry| entry.trim() == line);
    if exists == add {
        return Ok(());
    }
    let updated = if add {
        format!(
            "{}{line}\n",
            if current.is_empty() || current.ends_with('\n') {
                current
            } else {
                format!("{current}\n")
            }
        )
    } else {
        current
            .split_inclusive('\n')
            .filter(|entry| entry.trim() != line)
            .collect()
    };
    if updated.len() > 64 * 1024 {
        bail!("Daftar aplikasi tepercaya terlalu besar.");
    }
    let mut staged = tempfile::NamedTempFile::new_in(state)?;
    staged.write_all(updated.as_bytes())?;
    staged.as_file().sync_all()?;
    staged.persist(state.join("trusted-apps.txt"))?;
    fs::File::open(state)?.sync_all()?;
    Ok(())
}

fn trusted(observation: &Observation, allow: &BTreeSet<PathBuf>) -> bool {
    observation
        .executable
        .as_ref()
        .is_some_and(|path| allow.contains(path))
}

#[cfg(test)]
#[test]
fn desktop_trust_preserves_other_rules_and_comments() {
    let state = tempfile::tempdir().unwrap();
    let policy = state.path().join("trusted-apps.txt");
    let executable = Path::new("/usr/bin/true");
    let original = "# Panduan lokal\n/usr/bin/printf\n";
    host::private_file(&policy)
        .unwrap()
        .write_all(original.as_bytes())
        .unwrap();
    set_trusted(state.path(), executable, true).unwrap();
    assert!(allowlist(state.path()).unwrap().contains(executable));
    set_trusted(state.path(), executable, false).unwrap();
    assert_eq!(fs::read_to_string(&policy).unwrap(), original);
    assert!(set_trusted(state.path(), Path::new("relative"), true).is_err());
}

pub fn report(state: &Path) -> Result<Vec<String>> {
    let allow = allowlist(state)?;
    let snapshot = snapshot();
    let mut lines = vec![format!("Observed at Unix epoch {} | {}", snapshot.timestamp, snapshot.graph_status),
        "Only visible processes and graph links are included; polling can miss short sessions. App labels are self-declared metadata.".into(),
        "Wayland capture outside the visible PipeWire graph cannot be inferred.".into()];
    if snapshot.observations.is_empty() {
        lines.push("No matching access was visible in this snapshot.".into());
    }
    lines.extend(
        snapshot
            .observations
            .iter()
            .map(|observation| describe(observation, trusted(observation, &allow))),
    );
    Ok(lines)
}

fn describe(observation: &Observation, trusted: bool) -> String {
    format!(
        "{} | {} | PID {} | {} | {} | {}{}",
        if trusted {
            "allowlisted observation"
        } else {
            "unallowlisted observation"
        },
        observation.kind,
        observation
            .pid
            .map(|pid| pid.to_string())
            .as_deref()
            .unwrap_or("unavailable"),
        observation
            .executable
            .as_ref()
            .map(|path| host::safe(&path.to_string_lossy()))
            .as_deref()
            .unwrap_or("unavailable"),
        observation.source,
        observation.evidence,
        observation
            .application_label
            .as_ref()
            .map(|label| format!(" | app label: {label}"))
            .unwrap_or_default()
    )
}

pub fn alert(state: &Path, previous: &mut BTreeSet<Observation>) -> Result<()> {
    let snapshot = snapshot();
    let allow = allowlist(state)?;
    let mut notification = None;
    for access in snapshot
        .observations
        .difference(previous)
        .filter(|item| !trusted(item, &allow))
        .take(50)
    {
        host::record(
            state,
            "events.jsonl",
            serde_json::json!({
                "timestamp_epoch": snapshot.timestamp, "category": "privacy_observation", "access": access,
            }),
        )?;
        notification.get_or_insert_with(|| describe(access, false));
    }
    *previous = snapshot.observations;
    if let Some(message) = notification {
        let message = message
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        host::text(
            "/usr/bin/notify-send",
            &[
                "--app-name=SENTINEL",
                "--",
                "Privacy access observed",
                &message,
            ],
            3,
        )?;
    }
    Ok(())
}

pub fn stop(state: &Path, pid: u32, expected: &Path) -> Result<()> {
    let protected = [
        "systemd",
        "Hyprland",
        "hyprland",
        "pipewire",
        "pipewire-pulse",
        "wireplumber",
        "xdg-desktop-portal",
        "xdg-desktop-portal-hyprland",
        "dbus-daemon",
        "dbus-broker",
    ];
    if !(2..=i32::MAX as u32).contains(&pid)
        || pid == std::process::id()
        || host::uid() == 0
        || !expected.is_absolute()
        || expected
            .file_name()
            .and_then(|name| name.to_str())
            .is_none_or(|name| protected.contains(&name))
    {
        bail!("protected or invalid process target");
    }

    // Open the pidfd before the final inspection; it cannot signal a recycled PID.
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let process = unsafe { OwnedFd::from_raw_fd(descriptor as i32) };
    if fs::metadata(format!("/proc/{pid}"))?.uid() != host::uid()
        || executable(pid).as_deref() != Some(expected)
    {
        bail!("process ownership or executable no longer matches");
    }
    if !devices()
        .iter()
        .any(|access| access.pid == Some(pid) && access.executable.as_deref() == Some(expected))
    {
        bail!("no current direct camera or capture-device access for this process");
    }
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "privacy_sigterm_requested",
            "pid": pid, "executable": expected,
        }),
    )?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            libc::SIGTERM,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    host::record(
        state,
        "events.jsonl",
        serde_json::json!({
            "timestamp_epoch": host::now(), "category": "privacy_sigterm_sent", "pid": pid,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_playback_monitor_from_microphone_and_does_not_trust_a_portal_name() {
        let fixture = br#"[
            {"id":0,"type":"PipeWire:Interface:Core"},
            {"id":1,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source","node.name":"sink.monitor","device.api":"alsa"}}},
            {"id":2,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Stream/Input/Audio"}}},
            {"id":3,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Video/Source","node.name":"portal","media.name":"xdph-streaming-spoof","client.id":7}}},
            {"id":4,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Stream/Input/Video"}}},
            {"id":5,"type":"PipeWire:Interface:Link","info":{"state":"active","output-node-id":1,"input-node-id":2}},
            {"id":6,"type":"PipeWire:Interface:Link","info":{"state":"active","output-node-id":3,"input-node-id":4}},
            {"id":7,"type":"PipeWire:Interface:Client","info":{"props":{"pipewire.sec.pid":543}}}
        ]"#;
        let matches = graph(fixture, |_| None).unwrap();
        assert!(
            matches
                .iter()
                .any(|item| item.kind == "audio monitor (playback source)")
        );
        assert!(
            matches
                .iter()
                .any(|item| item.kind == "video input (screen capture possible)")
        );
        assert!(
            !matches
                .iter()
                .any(|item| item.kind == "Hyprland screen share")
        );
        let matches = graph(fixture, |pid| {
            (pid == 543).then(|| PathBuf::from("/usr/libexec/xdg-desktop-portal-hyprland"))
        })
        .unwrap();
        assert!(
            matches
                .iter()
                .any(|item| item.kind == "Hyprland screen share")
        );
    }

    #[test]
    fn distinguishes_active_source_links_and_ignores_claimed_pid() {
        let fixture = br#"[
          {"id":0,"type":"PipeWire:Interface:Core"},
          {"id":1,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Audio/Source"}}},
          {"id":2,"type":"PipeWire:Interface:Node","info":{"props":{"media.class":"Stream/Input/Audio","client.id":3,"application.process.id":1}}},
          {"id":3,"type":"PipeWire:Interface:Client","info":{"props":{"pipewire.sec.pid":"777"}}},
          {"id":4,"type":"PipeWire:Interface:Link","info":{"state":"active","output-node-id":1,"input-node-id":2}},
          {"id":5,"type":"PipeWire:Interface:Link","info":{"state":"paused","output-node-id":1,"input-node-id":2}}
        ]"#;
        let observations = graph(fixture, |_| None).unwrap();
        assert_eq!(observations.len(), 1);
        let observation = observations.first().unwrap();
        assert_eq!(observation.kind, "audio input");
        assert_eq!(observation.pid, Some(777));
        assert!(graph(b"[]", |_| None).is_err());
    }
}
