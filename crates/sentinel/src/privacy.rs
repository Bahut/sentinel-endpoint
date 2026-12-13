use crate::host;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
    /// Keyakinan atribusi/indikator: high, medium, atau low. Bukan bukti perekaman.
    pub confidence: &'static str,
    /// Nama proses (comm) bila terbaca.
    pub comm: Option<String>,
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
            confidence: "",
            comm: None,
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
                confidence: "",
                comm: None,
            });
        }
    }
    observations
}

/// Perantara yang meneruskan akses atas nama aplikasi lain; atribusi PID melalui mereka lemah.
const PROXIES: &[&str] = &[
    "pipewire",
    "wireplumber",
    "pipewire-pulse",
    "xdg-desktop-portal",
    "xdg-desktop-portal-hyprland",
    "xdg-desktop-portal-gtk",
];

fn comm(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|name| host::safe(name.trim()))
}

/// Tetapkan keyakinan atribusi dan nama proses; descriptor kernel > tautan PipeWire > tanpa PID.
fn annotate(mut item: Observation) -> Observation {
    item.comm = item.pid.and_then(comm);
    let proxy = item
        .executable
        .as_ref()
        .and_then(|p| p.file_name()?.to_str())
        .is_some_and(|n| PROXIES.contains(&n));
    item.confidence = match (
        item.pid,
        item.executable.is_some(),
        item.evidence.starts_with("open device descriptor"),
        proxy,
    ) {
        (_, _, _, true) | (None, ..) => "low",
        (Some(_), true, true, _) => "high",
        (Some(_), true, false, _) => "medium",
        _ => "low",
    };
    item
}

const REMOTE_PROCESSES: &[&str] = &[
    "xrdp",
    "xrdp-sesman",
    "Xvnc",
    "x11vnc",
    "wayvnc",
    "vncserver",
    "krfb",
    "gnome-remote-de",
    "gnome-remote-desktop-daemon",
    "anydesk",
    "teamviewerd",
    "TeamViewer",
    "rustdesk",
    "nxserver",
    "sunshine",
];
const CAPTURE_TOOLS: &[&str] = &[
    "wf-recorder",
    "wl-screenrec",
    "obs",
    "kooha",
    "gpu-screen-reco",
];

fn remote_port(port: u16) -> bool {
    matches!(port, 3389 | 5800 | 5900..=5910 | 5938 | 7070 | 21115..=21119 | 47984..=47990)
}

struct NetSock {
    proto: &'static str,
    state: u8,
    local: (IpAddr, u16),
    peer: (IpAddr, u16),
    inode: u64,
}

fn proc_net_addr(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    // Byte-index slicing below needs ASCII hex; a multi-byte character used to panic here (found by malformed-input tests).
    if !address.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    // Kernel mencetak setiap kata 32-bit dalam urutan host (little-endian pada x86).
    let word = |chunk: &str| u32::from_str_radix(chunk, 16).ok().map(u32::swap_bytes);
    let ip = match address.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(address)?)),
        32 => {
            let mut bytes = [0_u8; 16];
            for (i, out) in bytes.chunks_mut(4).enumerate() {
                out.copy_from_slice(&word(&address[i * 8..i * 8 + 8])?.to_be_bytes());
            }
            IpAddr::from(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((ip.to_canonical(), port))
}

#[cfg(test)]
pub(crate) fn parse_proc_net_for_test(text: &str) -> usize {
    parse_proc_net(text, "tcp").len() + parse_proc_net(text, "tcp6").len()
}

fn parse_proc_net(text: &str, proto: &'static str) -> Vec<NetSock> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            Some(NetSock {
                proto,
                local: proc_net_addr(fields.get(1)?)?,
                peer: proc_net_addr(fields.get(2)?)?,
                state: u8::from_str_radix(fields.get(3)?, 16).ok()?,
                inode: fields.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

fn pid_of_inode(inode: u64) -> Option<u32> {
    let wanted = format!("socket:[{inode}]");
    fs::read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
        fs::read_dir(entry.path().join("fd"))
            .ok()?
            .flatten()
            .any(|fd| {
                fs::read_link(fd.path())
                    .is_ok_and(|target| target.as_os_str().as_encoded_bytes() == wanted.as_bytes())
            })
            .then_some(pid)
    })
}

/// Indikator remote desktop dari tabel soket kernel; hanya metadata, isi lalu lintas tidak diperiksa.
fn remote_sockets(
    socks: &[NetSock],
    resolve: &dyn Fn(u64) -> Option<u32>,
) -> BTreeSet<Observation> {
    const TCP_ESTABLISHED: u8 = 0x01;
    const TCP_LISTEN: u8 = 0x0A;
    const UDP_UNCONNECTED: u8 = 0x07;
    let mut out = BTreeSet::new();
    for sock in socks.iter().filter(|s| remote_port(s.local.1)) {
        let (kind, evidence, confidence): (&'static str, &'static str, &'static str) = match (
            sock.proto, sock.state,
        ) {
            ("tcp", TCP_LISTEN) | ("udp", UDP_UNCONNECTED) if !sock.local.0.is_loopback() => (
                "remote desktop listener",
                "listener on a remote-desktop port reachable beyond loopback; no evidence of an active session",
                "medium",
            ),
            ("tcp", TCP_ESTABLISHED) if !sock.peer.0.is_loopback() => (
                "possible active remote session",
                "established connection on a remote-desktop port from a non-loopback peer; traffic is not inspected",
                "high",
            ),
            _ => continue,
        };
        let pid = resolve(sock.inode);
        out.insert(Observation {
            kind,
            evidence,
            pid,
            executable: pid.and_then(executable),
            source: host::safe(&format!(
                "{} {}:{} <-> {}:{}",
                sock.proto, sock.local.0, sock.local.1, sock.peer.0, sock.peer.1
            )),
            application_label: None,
            confidence,
            comm: pid.and_then(comm),
        });
    }
    out
}

fn named_processes(root: &Path) -> BTreeSet<Observation> {
    let mut out = BTreeSet::new();
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(name) = fs::read_to_string(entry.path().join("comm"))
            .ok()
            .map(|n| n.trim().to_owned())
        else {
            continue;
        };
        let (kind, evidence) = if REMOTE_PROCESSES.contains(&name.as_str()) {
            (
                "remote desktop software",
                "process name matches known remote-desktop software; presence alone does not show an active session",
            )
        } else if CAPTURE_TOOLS.contains(&name.as_str()) {
            (
                "screen capture tool",
                "process name matches a known screen recorder; capture is not confirmed",
            )
        } else {
            continue;
        };
        out.insert(Observation {
            kind,
            evidence,
            pid: Some(pid),
            executable: executable(pid),
            source: host::safe(&name),
            application_label: None,
            confidence: "medium",
            comm: Some(host::safe(&name)),
        });
    }
    out
}

fn remote_access() -> BTreeSet<Observation> {
    let mut out = named_processes(Path::new("/proc"));
    let socks: Vec<NetSock> = [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ]
    .into_iter()
    .filter_map(|(path, proto)| Some(parse_proc_net(&fs::read_to_string(path).ok()?, proto)))
    .flatten()
    .collect();
    out.extend(remote_sockets(&socks, &pid_of_inode));
    out
}

pub fn snapshot() -> Snapshot {
    let mut observations: BTreeSet<Observation> = devices().into_iter().map(annotate).collect();
    let graph_status = match host::command("/usr/bin/pw-dump", &[], 4).and_then(|output| {
        if !output.status.success() {
            bail!("pw-dump failed ({})", output.status);
        }
        graph(&output.bytes, executable)
    }) {
        Ok(graph) => {
            observations.extend(graph.into_iter().map(annotate));
            "PipeWire graph readable".into()
        }
        Err(error) => format!("PipeWire graph unavailable: {error}"),
    };
    observations.extend(remote_access());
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
        "{} | {} | PID {} | {} | {} | {} [keyakinan {}]{}",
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
        observation.confidence,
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

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0D3D 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 7001 1 0
   1: 0100007F:170C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 7002 1 0
   2: 0201A8C0:170C 097100CB:C350 01 00000000:00000000 00:00000000 00000000  1000        0 7003 1 0
   3: 0100007F:170C 0100007F:C351 01 00000000:00000000 00:00000000 00000000  1000        0 7004 1 0
   4: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 7005 1 0
";

    #[test]
    fn proc_net_addresses_with_non_ascii_bytes_are_rejected_without_panicking() {
        // 32 bytes long but containing a 3-byte character: slicing at byte offsets used to panic
        let bad = format!("{}€{}:0050", "0".repeat(14), "0".repeat(15));
        assert_eq!(bad.len() - 5, 32);
        assert!(proc_net_addr(&bad).is_none());
        assert!(proc_net_addr("0100007F:1F90").is_some());
        assert!(proc_net_addr("+100007F:1F90").is_none());
    }

    #[test]
    fn proc_net_parsing_handles_ipv4_ipv6_and_v4_mapped_addresses() {
        let socks = parse_proc_net(TCP, "tcp");
        assert_eq!(socks.len(), 5);
        assert_eq!(socks[1].local, ("127.0.0.1".parse().unwrap(), 5900));
        assert_eq!(socks[2].local, ("192.168.1.2".parse().unwrap(), 5900));
        assert_eq!(socks[2].peer, ("203.0.113.9".parse().unwrap(), 50000));
        let v6 = "h\n 0: 00000000000000000000000001000000:170C 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 9 1\n 1: 0000000000000000FFFF00000201A8C0:170C 0000000000000000FFFF0000097100CB:C350 01 0:0 0:0 0 0 0 10 1\n";
        let socks = parse_proc_net(v6, "tcp");
        assert_eq!(socks[0].local, ("::1".parse().unwrap(), 5900));
        assert_eq!(socks[1].local, ("192.168.1.2".parse().unwrap(), 5900));
        assert_eq!(socks[1].peer.0, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn remote_indicators_distinguish_listener_from_established_peer_and_ignore_loopback() {
        let found = remote_sockets(&parse_proc_net(TCP, "tcp"), &|inode| match inode {
            7001 => Some(77),
            7003 => Some(88),
            _ => None,
        });
        let kinds: Vec<_> = found
            .iter()
            .map(|o| (o.kind, o.confidence, o.pid))
            .collect();
        assert_eq!(found.len(), 2, "{kinds:?}");
        assert!(kinds.contains(&("remote desktop listener", "medium", Some(77))));
        assert!(kinds.contains(&("possible active remote session", "high", Some(88))));
    }

    #[test]
    fn attribution_confidence_follows_evidence_source_and_proxies() {
        let base = |evidence, pid, exe: Option<&str>| Observation {
            kind: "camera",
            evidence,
            pid,
            executable: exe.map(PathBuf::from),
            source: "s".into(),
            application_label: None,
            confidence: "",
            comm: None,
        };
        let descriptor = "open device descriptor; streaming not established";
        assert_eq!(
            annotate(base(descriptor, Some(1), Some("/usr/bin/app"))).confidence,
            "high"
        );
        assert_eq!(
            annotate(base(
                "active PipeWire link; client PID may be a proxy",
                Some(1),
                Some("/usr/bin/app")
            ))
            .confidence,
            "medium"
        );
        assert_eq!(
            annotate(base(descriptor, Some(1), Some("/usr/bin/pipewire"))).confidence,
            "low"
        );
        assert_eq!(annotate(base(descriptor, None, None)).confidence, "low");
    }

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
