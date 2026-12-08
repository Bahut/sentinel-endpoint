mod ipc;

use notify::{Event, RecursiveMode, Watcher};
use sentinel::{desktop, host};
use std::sync::Mutex;
use tauri::{Emitter, Manager, WebviewWindowBuilder, webview::NewWindowResponse};

fn local_navigation(url: &tauri::Url) -> bool {
    url.scheme() == "tauri" && url.host_str() == Some("localhost")
}

fn main() -> anyhow::Result<()> {
    desktop::require_desktop_user()?;
    let state = host::state()?;
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(ipc::DesktopState::new(state.clone()))
        .invoke_handler(tauri::generate_handler![
            ipc::read_view,
            ipc::perform_action,
            ipc::scan_target,
            ipc::check_update
        ])
        .setup(move |app| {
            let window = WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
                .on_navigation(local_navigation)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            let handle = app.handle().clone();
            if let Ok(mut watcher) =
                notify::recommended_watcher(move |event: notify::Result<Event>| {
                    if let Ok(event) = event
                        && !event.kind.is_access()
                        && let Some(filename) = event
                            .paths
                            .iter()
                            .filter_map(|path| path.file_name()?.to_str())
                            .find(|name| {
                                matches!(
                                    *name,
                                    "collector-status.json"
                                        | "events.jsonl"
                                        | "telemetry.jsonl"
                                        | "trusted-apps.txt"
                                        | "investigation-incidents.json"
                                        | "investigation-cases.json"
                                )
                            })
                    {
                        let _ = handle.emit_to("main", "sentinel-data", filename);
                    }
                })
                && watcher.watch(&state, RecursiveMode::NonRecursive).is_ok()
            {
                app.manage(Mutex::new(watcher));
            }
            #[cfg(feature = "tray")]
            if let Err(error) = tray(app, &window) {
                eprintln!("Tray opsional tidak tersedia: {error}");
            }
            #[cfg(not(feature = "tray"))]
            let _ = window;
            Ok(())
        })
        .run(tauri::generate_context!())?;
    Ok(())
}

#[cfg(feature = "tray")]
fn tray(app: &tauri::App, window: &tauri::WebviewWindow) -> tauri::Result<()> {
    use tauri::{
        menu::{Menu, MenuItem},
        tray::TrayIconBuilder,
    };
    // The Linux tray dependency panics when its indicator library cannot be loaded.
    if !["/usr/lib64", "/usr/lib"].iter().any(|directory| {
        ["libayatana-appindicator3.so.1", "libappindicator3.so.1"]
            .iter()
            .any(|name| std::path::Path::new(directory).join(name).is_file())
    }) {
        return Ok(());
    }
    let show = MenuItem::with_id(app, "show", "Buka SENTINEL", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Tutup GUI", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    let window = window.clone();
    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("SENTINEL")
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "show" => {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_is_pinned_to_the_bundled_linux_origin() {
        for remote in [
            "https://example.com",
            "http://localhost:1420",
            "file:///etc/passwd",
            "tauri://example.com",
        ] {
            assert!(!local_navigation(&remote.parse().unwrap()));
        }
        assert!(local_navigation(&"tauri://localhost/".parse().unwrap()));
    }
}
