# SENTINEL operations notes (Fedora)

> Detailed operational notes, partly in Indonesian. For an overview start with the [README](../README.md).

Local endpoint observation and diagnostics for Fedora/Wayland. The Rust CLI and Ratatui dashboard use live system data. See [verified behavior and open work](../PROGRESS.md) and the [threat model](../tasks/plan.md).

## Build and try it

```bash
cargo build --locked
target/debug/sentinel doctor
target/debug/sentinel dashboard
```

Use left/right to switch views, up/down to scroll, `h`/`l` to pan, `r` to refresh and `q` to quit. Overview, Scanner and Privacy refresh every 15 seconds while visible. Review findings in the dashboard; file actions are explicit CLI commands.

```bash
sentinel status
sentinel health
sentinel processes
sentinel privacy
sentinel network
sentinel diagnose --previous
sentinel scan ~/Downloads/example
sentinel scan --daemon ~/Downloads
sentinel scan --system --daemon
sentinel scan --yara-rules "$HOME/rules.yar" ~/Downloads/example
sentinel quarantine list
sentinel quarantine restore <id> <new-destination> --confirm
sentinel quarantine delete <id> --confirm
sentinel integrity baseline
sentinel integrity check
sentinel audit        # audit konfigurasi keamanan, baca saja
sentinel logs
sentinel monitor
```

Fedora packages: `clamav`, `clamav-data`, `clamav-freshclam`, `clamd`, and `yara`. `--daemon` uses `/etc/clamd.d/scan.conf` and streams only to its local Unix socket; descriptor passing can be blocked by SELinux. Keep `TCPSocket` disabled. See the [clamd configuration example](deploy/clamd-scan.example.conf). Fedora supplies `clamd@scan.service`, `clamav-freshclam.service` (or `clamav-freshclam-once.timer`), and `clamav-clamonacc.service`. Grant only the desktop user access to the Unix socket. `clamonacc --stream` can observe opens without widening permissions to home directories; `OnAccessPrevention no` allows the SENTINEL watcher to stage and isolate detected files. With both enabled, opening a file may trigger extra scans. Scan exit codes: `0` no match, `1` detection or YARA observation, `2` error or incomplete scan.

Regular scans keep the source in place. `sentinel monitor --daemon --isolate-dir "$HOME/Downloads"` opts into automatic isolation of confirmed signatures directly inside that directory. The directory and its ancestors below HOME must be non-hidden, owned by the desktop user, and not writable by other accounts. Only single-link regular files owned by that user are eligible. The vault must be on the same mount. A durable non-executable copy and SHA-256 are checked before the original is renamed into the private vault. Failed identity checks trigger no-clobber rollback; if rollback collides, the original is kept in `<state>/quarantine/<id>/original` and deletion is refused for manual recovery. Moving a file does not revoke already-open descriptors. Restore never overwrites a destination and retains the vault entry; permanent deletion requires confirmation. Heuristic, PUA, YARA and explicitly allowlisted SHA-256 matches leave the source unchanged. Store exact approved digests in `allow-sha256.txt` (mode 0600).

The session collector samples privacy every 15 seconds and health once per minute. It monitors top-level changes in `~/Downloads` by default, or in explicit `--watch` and `--isolate-dir` directories. Supply `--exclude <absolute-path>` repeatedly to skip paths. Newly visible mounts under `/run/media/$USER` or `/media/$USER` get an initial bounded, no-symlink inventory and top-level change monitoring; isolation does not apply unless a scope also passes the HOME and mount checks. Scans are serialized and rate-limited; queue overflow, size limits and restricted permissions cause coverage gaps. `sentinel status` reports scanner reachability, signature build age, collector heartbeat and systemd unit state. No socket traffic, media contents, process arguments or credentials are collected. SSH evidence and previous-boot reports are limited to the visible journal.

`sentinel privacy-stop <PID> --exe <observed-path> --confirm` sends SIGTERM only to a revalidated same-user process currently holding a direct capture device. PipeWire-only and proxy observations do not authorize signaling. SENTINEL does not escalate to SIGKILL.

`sentinel network block <IP> --zone <zone> --seconds <30–3600> --confirm` requests a temporary inbound source-IP block through firewalld's own authorization. The runtime rule expires automatically. No firewall change is triggered by a detection.

`sentinel network baseline` saves currently visible non-loopback listeners and bound UDP endpoints. Later snapshots label new endpoints. Put one exact peer IP per line in `watch-ips.txt` (mode 0600) to flag configured peers. Socket snapshots do not establish which side initiated a connection.

State lives in `$XDG_STATE_HOME/sentinel` or `~/.local/state/sentinel`. Telemetry keeps the current and previous segment, about 1 MiB each. Security events rotate into `events-archive/` without deleting old records. Quarantine is capped and does not age out automatically. [Trusted-app settings](deploy/trusted-apps.example.txt) are opt-in. State belongs to the desktop user; it cannot provide tamper-proof audit history against another process running as that user.

## Optional user service

```bash
bash install.sh
systemctl --user daemon-reload
systemctl --user enable --now sentinel.service
```

The installer only places user files. Service startup on login depends on the desktop activating `graphical-session.target`; confirm that on your session before relying on it. The unit uses clamd and has no elevated privileges. To opt into automatic isolation, review and install the [example user drop-in](deploy/sentinel.service.d/example.conf) in `$XDG_CONFIG_HOME/systemd/user/sentinel.service.d/` (default `$HOME/.config/systemd/user/sentinel.service.d/`) before starting the service. It doesn't change SELinux, firewalld, kernel settings or groups. To roll back:

```bash
systemctl --user disable --now sentinel.service
bash uninstall.sh
systemctl --user daemon-reload
```

Optional system deployment: `deploy/sentinel-system.service` and `.timer` are separate read-only diagnostics units. An administrator must install the release binary as a root-owned, non-user-writable `/usr/local/libexec/sentinel` and install/enable the system units separately. The system sampler uses a dynamic user with journal read access, no Linux capabilities, and separate private state at `/var/lib/sentinel-system/sentinel`. It offers no privileged IPC and does not scan the desktop or change system settings. These units are not enabled by `install.sh`.

The Fedora workstation deployment additionally uses two vendor systemd drop-ins: `clamd@scan.service.d/50-sentinel-socket.conf` to reapply the desktop user's Unix-socket ACL after restart, and `clamav-clamonacc.service.d/50-sentinel-stream.conf` to use local streaming in observation mode. Copies of the previous `/etc/clamd.d/scan.conf` and `/etc/freshclam.conf` are retained alongside them with suffix `.sentinel-0.2.bak`. Rolling back those vendor settings is separate from SENTINEL's user uninstall: stop the three vendor units, review and restore the backups, remove only the two SENTINEL-specific vendor overrides, and reload the system manager. User and vendor journals are independent.

Recent RSS histories flag sustained growth in the largest processes as low-confidence evidence. A cache or normal workload can look like a leak, and a process outside the sampled top 12 is not covered.

Integrity checks annotate up to eight eligible changes per run when SHA-256, mode and ownership match installed RPM metadata. This does not prove when or why the change occurred. Other changes remain observations.

Uninstall preserves local history and quarantine. Vendor blocking mode and Tauri are not part of this deployment. Use `sentinel doctor` for dependencies and `sentinel status` for runtime health.

## Diagnostik freeze/crash (0.4)

`sentinel report [--previous]` membuat laporan berbasis bukti: waktu insiden, pengukuran terakhir (CPU, RAM, swap, disk, suhu, PSI, baterai, status GPU), proses relevan, bukti kernel/jurnal, kemungkinan penyebab berperingkat, tindakan yang disarankan, dan daftar informasi yang hilang. Penyebab diberi label **bukti langsung di log** (mis. pesan OOM kernel) atau **korelasi telemetri** (ambang CPU/RAM/swap/I/O/suhu); peristiwa log tidak otomatis berarti penyebab freeze, dan data yang hilang tidak pernah dipakai sebagai bukti. Tidak ada tindakan yang dijalankan otomatis.

Sumber data: telemetri kolektor sesi (`telemetry.jsonl`, dibatasi ±2 MiB) dan, bila timer sistem terpasang, satu baris `SENTINEL_TELEMETRY` per menit di jurnal (`journalctl -u sentinel-system.service`). Jurnal dipakai karena state DynamicUser tidak dapat dibaca pengguna desktop. Jurnal kernel, core dump (`systemd-coredump`, termasuk Hyprland), dan laporan crash Hyprland dibaca bila tersedia. Suhu paket CPU (`coretemp`) dan komposit NVMe (`hwmon`) ditampilkan terpisah dari suhu zona tertinggi. Suhu dan statistik I/O SSD tidak menggantikan pembacaan SMART/NVMe. Utilisasi/VRAM/suhu GPU tidak tersedia pada driver nouveau dan dilaporkan sebagai keterbatasan.

Kolektor mencatat `performance_incident` (maks. satu per penyebab per 30 menit) ke `events.jsonl` bila skor ≥5. Tab **Performance** pada dashboard menampilkan grafik teks CPU, RAM, swap, disk, suhu, PSI dari sampel nyata, proses terbesar, baterai, GPU, dan insiden terbaru.

### Timer diagnostik sistem (opsional, perlu sudo)

```bash
sudo install -o root -g root -m 755 target/release/sentinel /usr/local/libexec/sentinel
sudo install -m 644 deploy/sentinel-system.service deploy/sentinel-system.timer /etc/systemd/system/
sudo restorecon -v /usr/local/libexec/sentinel /etc/systemd/system/sentinel-system.*
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-system.timer
# rollback
sudo systemctl disable --now sentinel-system.timer
sudo rm /etc/systemd/system/sentinel-system.{service,timer} /usr/local/libexec/sentinel && sudo systemctl daemon-reload
```
Unit: DynamicUser, tanpa capability, PrivateNetwork, CPUQuota 25%, MemoryMax 192M, LimitFSIZE 8M, W^X. `systemd-analyze security` memberi skor 1,6 (OK).

## Cakupan perlindungan diperluas (0.6)

`sentinel config` mengelola `monitor.conf` (mode 0600) tanpa restart layanan; kolektor memuat ulang dalam ≤15 detik.

```bash
sentinel config                       # tampilkan konfigurasi
sentinel config watch Documents       # atau Desktop, atau jalur absolut milik Anda
sentinel config watch --remove Documents
sentinel config exclude "$HOME/Documents/cache"
sentinel config quick 6               # pemindaian cepat tiap 6 jam, atau: off
```

- Direktori tambahan hanya **diamati dan dipindai** (tingkat atas, non-rekursif); deteksi disimpan sebagai salinan karantina dan berkas asli **tidak dipindahkan atau dihapus**. Isolasi otomatis tetap hanya untuk `--isolate-dir` pada unit layanan.
- Direktori sistem (`/`, `/etc`, `/usr`, `/var`, `/proc`, `/sys`, `/dev`, `/run` kecuali `/run/media/$USER`, dll.), symlink, dan direktori state SENTINEL ditolak.
- Pemindaian cepat memasukkan berkas yang berubah dalam 7 hari (kedalaman ≤3, maks. 64) ke antrean yang sama dengan pemindaian event, sehingga deduplikasi dan batas laju berlaku. Hanya berjalan saat beban < 0,6 per CPU, PSI CPU < 20%, dan daya AC atau baterai ≥ 40%; bila tidak, dicoba lagi 10 menit kemudian. Pemindaian penuh manual tersedia di GUI ("Pindai penuh home", hanya salinan karantina) atau lewat `sentinel scan`.
- Heartbeat melaporkan root yang benar-benar dipantau, pengecualian aktif, peringatan konfigurasi, dan status pemindaian cepat; GUI menampilkannya di halaman Antivirus.
- Media lepas di `/run/media/$USER` dipantau otomatis (diverifikasi dengan flash drive USB fisik).

### Privasi dan insiden

Pengamatan privasi kini memuat **keyakinan atribusi** (high: deskriptor kernel dengan PID dan executable; medium: tautan PipeWire; low: perantara portal/PipeWire atau PID tak terlihat) dan nama proses. Indikator tambahan, semuanya hanya metadata dan **bukan bukti perekaman**: perangkat lunak remote desktop dikenal (nama proses), listener pada port remote desktop selain loopback, koneksi ESTAB dari peer non-loopback pada port tersebut (`possible active remote session`), dan perekam layar dikenal. Sesi portal RemoteDesktop/ScreenCast di luar graf PipeWire tidak dapat diamati. Tindakan hentikan proses tetap hanya untuk proses dengan akses perangkat langsung yang terverifikasi dan memerlukan konfirmasi; tidak ada pemantauan administratif yang dimatikan.

`sentinel incidents` memisahkan **terkonfirmasi** (tanda tangan antivirus), **berkorelasi** (mis. perbedaan persistensi ≤30 menit setelah login SSH, atau tanda tangan berdekatan dengan perbedaan persistensi) dan **sinyal tunggal**. Korelasi adalah saran tinjauan, tidak pernah memicu tindakan otomatis. Deteksi persistensi memerlukan baseline: jalankan `sentinel integrity baseline` setelah meninjau sistem (mencakup `/etc`, unit systemd, cron, autostart, rc shell, `~/.config/hypr`, `~/.ssh`).

### Kesehatan SSD dan GPU

SMART NVMe dibaca dari `udisks2` (properti tersimpan; tidak memicu pembaruan dan tanpa hak istimewa): peringatan kritis, jam hidup, suhu controller, hasil self-test. Peringatan kritis menjadi bukti langsung pada laporan diagnosis. Log error dan persentase keausan tidak tersedia. Untuk GPU, iGPU Intel (i915) dilaporkan dari frekuensi aktual dan residensi RC6 (utilisasi perkiraan); dGPU nouveau tidak menyediakan utilisasi, VRAM, atau suhu.

Rencana portabilitas (Windows, mode penilaian risiko read-only): [docs/PORTABILITY.md](PORTABILITY.md).

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
# Only after ClamAV signatures and YARA are available:
cargo test --locked --test antivirus -- --ignored
```

## Desktop Tauri (0.5)

GUI memakai state dan backend Rust yang sama dengan CLI. `sentinel-desktop` adalah proses terpisah; meluncurkan, meminimalkan, dan menutupnya tidak mengelola layanan proteksi. Tidak ada server web pada build produksi.

Build Fedora memerlukan Node.js ≥22.12, Rust ≥1.94, toolchain C, GTK 3/WebKitGTK 4.1 dan header D-Bus (`gtk3-devel`, `webkit2gtk4.1-devel`, `dbus-devel`). Dialog menggunakan portal desktop; tray opsional (`--features tray`) bergantung pada indikator sesi. Periksa transaksi RPM terlebih dahulu karena penyelesaian dependensi dapat ikut memperbarui library sistem.

```bash
cd desktop
npm ci --ignore-scripts
npm run typecheck && npm run lint && npm test
npm run tauri -- build --no-bundle -- --locked
./src-tauri/target/release/sentinel-desktop
```

Untuk memasang GUI pengguna dari root repo: `python3 deploy/sentinel-desktop.py install`. Peluncur bernama **SENTINEL**, dengan alternatif `sentinel-desktop` dari terminal. Untuk menghapusnya: `python3 deploy/sentinel-desktop.py uninstall`. Installer menolak penimpaan; uninstaller memeriksa hash dan lokasi agar hanya artefak instalasi GUI yang dihapus. Keduanya tidak mengubah konfigurasi, log, vault, biner CLI, atau unit proteksi.

Halaman Performa membaca sampel tersimpan boot berjalan; penggunaan CPU/disk memerlukan dua sampel valid. Log GUI mencakup hingga 500 entri terbaca terakhir dari segmen aktif dan satu arsip terbaru, sementara arsip keamanan asli tetap utuh. Tindakan mutasi memakai dialog native; firewalld tetap melalui otorisasi host.
