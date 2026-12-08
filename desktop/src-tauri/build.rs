fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&["read_view", "perform_action", "scan_target", "check_update"]),
    ))
    .expect("SENTINEL Tauri build configuration");
}
