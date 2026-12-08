use anyhow::{Context, Result, bail};
use sentinel::{
    audit, config, desktop, diagnosis, host, incidents, investigation, network, privacy, scan,
    status, update,
};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tauri::{State, WebviewWindow, ipc::Channel};
use tauri_plugin_dialog::{DialogExt, FilePath, MessageDialogButtons, MessageDialogKind};

#[derive(Clone)]
pub struct DesktopState {
    path: Arc<PathBuf>,
    operation: Arc<Mutex<()>>,
}

impl DesktopState {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path: Arc::new(path),
            operation: Arc::new(Mutex::new(())),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    Overview,
    Antivirus,
    Privacy,
    Network,
    Audit,
    Investigation,
    Performance,
    Diagnostics,
    Quarantine,
    Events,
    Settings,
}

#[derive(Serialize)]
pub struct Overview {
    protection: desktop::Protection,
    privacy: privacy::Snapshot,
    performance: Option<desktop::Performance>,
    quarantine_count: Option<usize>,
    recent: Option<Vec<desktop::Event>>,
}

#[derive(Serialize)]
#[serde(tag = "page", content = "data", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // satu nilai sesaat per respons IPC; boxing menambah kode tanpa manfaat
pub enum View {
    Overview(Box<Overview>),
    Antivirus {
        protection: desktop::Protection,
        history: Vec<desktop::Event>,
        monitor: config::MonitorConfig,
    },
    Privacy(desktop::Privacy),
    Network {
        sockets: Option<Vec<String>>,
        socket_error: Option<String>,
        evidence: Vec<String>,
    },
    Audit(audit::Report),
    Investigation(Box<desktop::InvestigationData>),
    Performance(desktop::Performance),
    Diagnostics {
        report: Vec<String>,
        incidents: Vec<desktop::Event>,
    },
    Quarantine(Vec<scan::QuarantineEntry>),
    Events(Vec<desktop::Event>),
    Settings {
        health: Vec<String>,
        dependencies: Vec<String>,
        trusted: Vec<String>,
    },
}

fn load_view(state: &Path, page: Page) -> Result<View> {
    Ok(match page {
        Page::Overview => View::Overview(Box::new(Overview {
            protection: desktop::protection(state),
            privacy: privacy::snapshot(),
            performance: desktop::performance(state).ok(),
            quarantine_count: scan::quarantine_entries(state)
                .ok()
                .map(|entries| entries.len()),
            recent: desktop::events(state)
                .ok()
                .map(|events| events.into_iter().take(6).collect()),
        })),
        Page::Antivirus => View::Antivirus {
            protection: desktop::protection(state),
            monitor: config::load(state),
            history: desktop::events(state)?
                .into_iter()
                .filter(|e| e.category == "antivirus_signature")
                .collect(),
        },
        Page::Privacy => View::Privacy(desktop::privacy(state)?),
        Page::Audit => View::Audit(audit::run(state)),
        Page::Investigation => View::Investigation(Box::new(desktop::investigation(state)?)),
        Page::Network => {
            let (sockets, socket_error) = match network::sockets() {
                Ok(value) => (
                    Some(value.lines().take(300).map(host::safe).collect()),
                    None,
                ),
                Err(error) => (None, Some(error.to_string())),
            };
            View::Network {
                sockets,
                socket_error,
                evidence: incidents::report(state)?,
            }
        }
        Page::Performance => View::Performance(desktop::performance(state)?),
        Page::Diagnostics => View::Diagnostics {
            report: diagnosis::report(state, true),
            incidents: desktop::events(state)?
                .into_iter()
                .filter(|e| {
                    matches!(
                        e.category.as_str(),
                        "performance_incident" | "previous_boot_report"
                    )
                })
                .collect(),
        },
        Page::Quarantine => View::Quarantine(scan::quarantine_entries(state)?),
        Page::Events => View::Events(desktop::events(state)?),
        Page::Settings => View::Settings {
            health: status::report(state),
            dependencies: status::doctor(),
            trusted: privacy::allowlist(state)?
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
        },
    })
}

fn verify_window(label: &str) -> Result<()> {
    if label != "main" {
        bail!("Jendela tidak berwenang.");
    }
    desktop::require_desktop_user()
}

async fn work<T: Send + 'static>(
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
pub async fn read_view(
    window: WebviewWindow,
    state: State<'_, DesktopState>,
    page: Page,
) -> Result<View, String> {
    verify_window(window.label()).map_err(|error| error.to_string())?;
    let path = state.path.clone();
    work(move || load_view(&path, page)).await
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Restore {
        id: String,
    },
    Delete {
        id: String,
    },
    StopPrivacy {
        pid: u32,
        executable: PathBuf,
    },
    Firewall {
        ip: IpAddr,
        zone: String,
        seconds: u32,
    },
    Trust {},
    Untrust {
        executable: PathBuf,
    },
    Export {
        filter: desktop::EventFilter,
    },
    WatchStandard {
        name: String,
    },
    WatchPick {},
    WatchRemove {
        path: PathBuf,
    },
    ExcludePick {},
    ExcludeRemove {
        path: PathBuf,
    },
    QuickScan {
        hours: Option<u32>,
    },
    InvestigationRefresh {
        audit: bool,
    },
    IncidentStatus {
        id: String,
        status: String,
        note: Option<String>,
    },
    IncidentNote {
        id: String,
        text: String,
    },
    CollectEvidence {
        incident: String,
    },
    CaseCreate {
        title: String,
    },
    CaseAddIncident {
        case: String,
        incident: String,
    },
    CaseNote {
        case: String,
        text: String,
    },
    CaseStatus {
        case: String,
        status: String,
        note: Option<String>,
    },
    ExportReport {
        case: String,
        format: String,
        redact: bool,
    },
}

fn valid_id(id: &str) -> bool {
    id.strip_prefix("q-").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.len() <= 62
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

fn confirm(window: &WebviewWindow, title: &str, message: String) -> bool {
    window
        .dialog()
        .message(message)
        .title(title)
        .parent(window)
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancel)
        .blocking_show()
}

/// `prefix` + hex digits only; keeps identifiers from carrying paths or markup.
fn valid_token(prefix: &str, id: &str) -> bool {
    id.strip_prefix(prefix).is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 16 && rest.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

fn require(ok: bool, what: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        bail!("{what} tidak valid.")
    }
}

fn selected(path: Option<FilePath>) -> Result<Option<PathBuf>> {
    path.map(|value| {
        let path = value.into_path()?;
        if !path.is_absolute() || path.parent().is_none() {
            bail!("Pilih jalur lokal absolut selain akar sistem.");
        }
        Ok(path)
    })
    .transpose()
}

fn action(window: &WebviewWindow, state: &Path, request: Action) -> Result<Option<String>> {
    let message = match request {
        Action::Restore { id } => {
            if !valid_id(&id) {
                bail!("ID karantina tidak valid.");
            }
            let target = selected(
                window
                    .dialog()
                    .file()
                    .set_parent(window)
                    .set_title("Tujuan pemulihan")
                    .set_file_name("sentinel-restored.bin")
                    .blocking_save_file(),
            )?;
            let Some(target) = target else {
                return Ok(None);
            };
            if !confirm(
                window,
                "Pulihkan salinan karantina?",
                format!(
                    "{id}\n{}\nFile harus tetap dianggap berbahaya.",
                    target.display()
                ),
            ) {
                return Ok(None);
            }
            scan::restore(state, &id, &target)?;
            "Salinan dipulihkan tanpa menimpa file atau memberi izin eksekusi.".into()
        }
        Action::Delete { id } => {
            if !valid_id(&id) {
                bail!("ID karantina tidak valid.");
            }
            if !confirm(
                window,
                "Hapus permanen?",
                format!("Hapus entri {id} dan salinannya secara permanen?"),
            ) {
                return Ok(None);
            }
            scan::delete(state, &id)?;
            "Entri terpilih dihapus.".into()
        }
        Action::StopPrivacy { pid, executable } => {
            if pid < 2 || !executable.is_absolute() {
                bail!("Target proses tidak valid.");
            }
            if !confirm(
                window,
                "Hentikan proses?",
                format!(
                    "Kirim SIGTERM ke PID {pid} ({}) jika bukti akses langsung masih berlaku?",
                    executable.display()
                ),
            ) {
                return Ok(None);
            }
            privacy::stop(state, pid, &executable)?;
            "SIGTERM dikirim ke proses yang diverifikasi.".into()
        }
        Action::Firewall { ip, zone, seconds } => {
            if !(30..=3600).contains(&seconds)
                || zone.is_empty()
                || zone.len() > 32
                || !zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                bail!("Gunakan zona firewalld valid dan durasi 30–3600 detik.");
            }
            if !confirm(
                window,
                "Blokir sumber untuk sementara?",
                format!(
                    "{ip} · zona {zone} · {seconds} detik\nOtorisasi mengikuti kebijakan firewalld/polkit."
                ),
            ) {
                return Ok(None);
            }
            network::firewall(state, ip, &zone, seconds)?
        }
        Action::Trust {} => {
            let target = selected(
                window
                    .dialog()
                    .file()
                    .set_parent(window)
                    .set_title("Pilih executable tepercaya")
                    .blocking_pick_file(),
            )?;
            let Some(target) = target else {
                return Ok(None);
            };
            if !confirm(
                window,
                "Percayai aplikasi?",
                format!(
                    "Hentikan notifikasi akses baru untuk executable persis ini:\n{}",
                    target.display()
                ),
            ) {
                return Ok(None);
            }
            privacy::set_trusted(state, &target, true)?;
            "Aplikasi ditambahkan ke daftar tepercaya.".into()
        }
        Action::Untrust { executable } => {
            if !executable.is_absolute() {
                bail!("Path aplikasi tidak valid.");
            }
            if !confirm(
                window,
                "Hapus dari daftar tepercaya?",
                executable.display().to_string(),
            ) {
                return Ok(None);
            }
            privacy::set_trusted(state, &executable, false)?;
            "Aturan tepercaya dihapus.".into()
        }
        Action::WatchStandard { name } => {
            let path = config::standard_dir(&name)?;
            config::set_watch(state, &path, true)?;
            format!(
                "{} ditambahkan ke pemantauan; kolektor memuatnya dalam ≤15 detik.",
                path.display()
            )
        }
        Action::WatchPick {} => {
            let target = selected(
                window
                    .dialog()
                    .file()
                    .set_parent(window)
                    .set_title("Pilih direktori untuk dipantau")
                    .blocking_pick_folder(),
            )?;
            let Some(target) = target else {
                return Ok(None);
            };
            config::set_watch(state, &target, true)?;
            format!(
                "{} ditambahkan ke pemantauan (salinan karantina saja, tanpa isolasi otomatis).",
                target.display()
            )
        }
        Action::WatchRemove { path } => {
            if !confirm(
                window,
                "Hentikan pemantauan?",
                format!(
                    "Berkas baru di {} tidak lagi dipindai otomatis.",
                    path.display()
                ),
            ) {
                return Ok(None);
            }
            config::set_watch(state, &path, false)?;
            "Direktori dihapus dari pemantauan.".into()
        }
        Action::ExcludePick {} => {
            let target = selected(
                window
                    .dialog()
                    .file()
                    .set_parent(window)
                    .set_title("Pilih jalur yang dikecualikan")
                    .blocking_pick_folder(),
            )?;
            let Some(target) = target else {
                return Ok(None);
            };
            if !confirm(
                window,
                "Kecualikan dari pemindaian?",
                format!(
                    "{}\nBerkas di jalur ini tidak akan dipindai otomatis.",
                    target.display()
                ),
            ) {
                return Ok(None);
            }
            config::set_exclude(state, &target, true)?;
            "Pengecualian ditambahkan.".into()
        }
        Action::ExcludeRemove { path } => {
            config::set_exclude(state, &path, false)?;
            "Pengecualian dihapus.".into()
        }
        Action::QuickScan { hours } => {
            config::set_quick(state, hours)?;
            match hours {
                Some(h) => format!("Pemindaian cepat setiap {h} jam saat sistem idle."),
                None => "Pemindaian cepat dimatikan.".into(),
            }
        }
        Action::Export { filter } => {
            filter.validate()?;
            let target = selected(
                window
                    .dialog()
                    .file()
                    .set_parent(window)
                    .set_file_name("sentinel-events.jsonl")
                    .add_filter("JSON Lines", &["jsonl"])
                    .blocking_save_file(),
            )?;
            let Some(target) = target else {
                return Ok(None);
            };
            format!(
                "{} peristiwa diekspor ke laporan lokal.",
                desktop::export_events(state, &target, &filter)?
            )
        }
        Action::InvestigationRefresh { audit } => {
            let lines = investigation::cli::refresh(state, audit, host::now())?;
            lines.join(" ")
        }
        Action::IncidentStatus { id, status, note } => {
            require(valid_token("inc-", &id), "ID insiden")?;
            let status = investigation::cli::parse_status(&status)?;
            if status.is_closed()
                && !confirm(
                    window,
                    "Ubah status insiden",
                    format!(
                        "Tandai {id} sebagai {}? Peristiwa asli tetap tersimpan dan status dapat dibuka kembali.",
                        status.as_str()
                    ),
                )
            {
                return Ok(None);
            }
            investigation::store::set_status(state, &id, status, note.as_deref(), host::now())?;
            format!("{id} kini berstatus {}.", status.as_str())
        }
        Action::IncidentNote { id, text } => {
            require(valid_token("inc-", &id), "ID insiden")?;
            investigation::store::add_note(state, &id, &text, host::now())?;
            "Catatan ditambahkan.".into()
        }
        Action::CollectEvidence { incident } => {
            require(valid_token("inc-", &incident), "ID insiden")?;
            let entry = investigation::evidence::collect_timeline(state, &incident, host::now())?;
            investigation::store::attach_evidence(state, &incident, &entry.id, host::now())?;
            format!(
                "Bukti {} disimpan (hanya metadata, SHA-256 {}).",
                entry.id,
                &entry.sha256[..16]
            )
        }
        Action::CaseCreate { title } => {
            format!(
                "Kasus {} dibuat.",
                investigation::cases::create(state, &title, host::now())?
            )
        }
        Action::CaseAddIncident { case, incident } => {
            require(
                valid_token("case-", &case) && valid_token("inc-", &incident),
                "ID kasus atau insiden",
            )?;
            investigation::cases::add_incident(state, &case, &incident, host::now())?;
            format!("{incident} ditautkan ke {case}.")
        }
        Action::CaseNote { case, text } => {
            require(valid_token("case-", &case), "ID kasus")?;
            investigation::cases::add_note(state, &case, &text, host::now())?;
            "Catatan kasus ditambahkan.".into()
        }
        Action::CaseStatus { case, status, note } => {
            require(valid_token("case-", &case), "ID kasus")?;
            let status = investigation::cli::parse_status(&status)?;
            if status.is_closed()
                && !confirm(
                    window,
                    "Ubah status kasus",
                    format!(
                        "Tandai {case} sebagai {}? Insiden dan bukti tidak dihapus.",
                        status.as_str()
                    ),
                )
            {
                return Ok(None);
            }
            investigation::cases::set_status(state, &case, status, note.as_deref(), host::now())?;
            format!("{case} kini berstatus {}.", status.as_str())
        }
        Action::ExportReport {
            case,
            format,
            redact,
        } => {
            require(valid_token("case-", &case), "ID kasus")?;
            require(matches!(format.as_str(), "json" | "html"), "Format laporan")?;
            let target = selected(
                window
                    .dialog()
                    .file()
                    .set_parent(window)
                    .set_title("Simpan laporan investigasi")
                    .set_file_name(format!("sentinel-{case}.{format}"))
                    .blocking_save_file(),
            )?;
            let Some(target) = target else {
                return Ok(None);
            };
            investigation::cli::report_export(
                state,
                &case,
                &format,
                redact,
                Some(&target),
                host::now(),
            )?
            .join(" ")
        }
    };
    Ok(Some(message))
}

#[tauri::command]
pub async fn perform_action(
    window: WebviewWindow,
    state: State<'_, DesktopState>,
    request: Action,
) -> Result<Option<String>, String> {
    verify_window(window.label()).map_err(|error| error.to_string())?;
    let state = state.inner().clone();
    work(move || {
        let _guard = state
            .operation
            .try_lock()
            .map_err(|_| anyhow::anyhow!("Tindakan lain masih berlangsung."))?;
        action(&window, &state.path, request)
    })
    .await
}

/// User-initiated check of the official release page. Never downloads or installs anything.
#[tauri::command]
pub async fn check_update(window: WebviewWindow) -> Result<update::Outcome, String> {
    verify_window(window.label()).map_err(|error| error.to_string())?;
    work(|| update::check(env!("CARGO_PKG_VERSION"))).await
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    File,
    Directory,
}

#[derive(Serialize)]
pub struct ScanResult {
    path: String,
    complete: bool,
    summary: scan::ScanSummary,
}

#[tauri::command]
pub async fn scan_target(
    window: WebviewWindow,
    state: State<'_, DesktopState>,
    target: Target,
    progress: Channel<scan::ScanSummary>,
) -> Result<Option<ScanResult>, String> {
    verify_window(window.label()).map_err(|error| error.to_string())?;
    let state = state.inner().clone();
    work(move || {
        let _guard = state
            .operation
            .try_lock()
            .map_err(|_| anyhow::anyhow!("Tindakan lain masih berlangsung."))?;
        let dialog = window
            .dialog()
            .file()
            .set_parent(&window)
            .set_title("Pilih target pemindaian ClamAV");
        let path = selected(match target {
            Target::File => dialog.blocking_pick_file(),
            Target::Directory => dialog.blocking_pick_folder(),
        })?;
        let Some(path) = path else {
            return Ok(None);
        };
        let mut last = None::<Instant>;
        let summary = scan::scan_interactive(&state.path, &path, |summary| {
            if last.is_none_or(|t| t.elapsed() >= Duration::from_millis(350)) {
                let _ = progress.send(*summary);
                last = Some(Instant::now());
            }
        })
        .context("Pemindaian tidak dapat diselesaikan.")?;
        Ok(Some(ScanResult {
            path: path.to_string_lossy().into_owned(),
            complete: summary.complete(),
            summary,
        }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unmapped_request_extra_arguments_and_non_main_window() {
        assert!(verify_window("other").is_err());
        assert!(!valid_id("q-../../other"));
        assert!(valid_id("q-abcdef"));
        use serde_json::from_str;
        assert!(from_str::<Action>(r#"{"kind":"shell","command":"ls"}"#).is_err());
        assert!(from_str::<Action>(r#"{"kind":"delete","id":"q-abcdef","confirm":true}"#).is_err());
        assert!(matches!(
            from_str::<Action>(r#"{"kind":"delete","id":"q-abcdef"}"#),
            Ok(Action::Delete { .. })
        ));
        for bad in [
            r#"{"kind":"watch_standard","name":"Documents","extra":1}"#,
            r#"{"kind":"watch_remove"}"#,
            r#"{"kind":"quick_scan","hours":"x"}"#,
            r#"{"kind":"watch_pick","path":"/etc"}"#,
            r#"{"kind":"trust","path":"/bin/sh"}"#,
        ] {
            assert!(from_str::<Action>(bad).is_err(), "{bad}");
        }
        assert!(matches!(
            from_str::<Action>(r#"{"kind":"quick_scan","hours":null}"#),
            Ok(Action::QuickScan { hours: None })
        ));
        // Investigation actions are typed, reject unknown fields, and identifiers cannot carry paths.
        for bad in [
            r#"{"kind":"incident_status","id":"inc-ab12","status":"resolved","note":null,"confirm":true}"#,
            r#"{"kind":"export_report","case":"case-ab12","format":"html","redact":true,"path":"/etc/x"}"#,
            r#"{"kind":"collect_evidence","incident":"inc-ab12","path":"/etc/shadow"}"#,
            r#"{"kind":"case_create"}"#,
        ] {
            assert!(from_str::<Action>(bad).is_err(), "{bad}");
        }
        assert!(matches!(
            from_str::<Action>(r#"{"kind":"investigation_refresh","audit":false}"#),
            Ok(Action::InvestigationRefresh { audit: false })
        ));
        assert!(valid_token("inc-", "inc-0123456789abcdef") && valid_token("case-", "case-ab12cd"));
        for bad in [
            "inc-",
            "inc-../../x",
            "inc-0123456789abcdef0",
            "case-ab12",
            "inc-zz",
            "inc-ab12\n",
        ] {
            assert!(!valid_token("inc-", bad), "{bad}");
        }
        let capability: serde_json::Value =
            from_str(include_str!("../capabilities/main.json")).unwrap();
        assert_eq!(capability["windows"], serde_json::json!(["main"]));
        assert_eq!(capability["local"], true);
        assert!(capability.get("remote").is_none());
        assert_eq!(
            capability["permissions"],
            serde_json::json!([
                "allow-read-view",
                "allow-perform-action",
                "allow-scan-target",
                "core:event:allow-listen",
                "core:event:allow-unlisten"
            ])
        );
    }
}
