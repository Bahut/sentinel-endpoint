# Arsitektur portabilitas — persiapan SENTINEL Portable (Windows)

Status: **dokumen desain saja**. Rilis 0.6.0 tidak berisi kode Windows, dan pemisahan kode di bawah belum dilakukan pada modul; tabel ini memetakan batas yang akan dipakai.

## 1. Klasifikasi modul saat ini

| Modul | Bagian lintas-platform | Bagian khusus Linux | Rencana |
| --- | --- | --- | --- |
| `diagnosis` | `rank`, `rates`, `series`, `parse_sample`, `render`, kriteria ambang | `journal_samples`, `journal_events`, pesan kernel, `hyprland_reports` | Pecah menjadi `diagnosis-core` (murni, tanpa I/O) dan adaptor sumber bukti |
| `config` | parser/validator `monitor.conf`, `quick_candidates`, `resources_allow` | daftar prefiks sistem, `/proc`/`/sys` di `system_resources_allow`, `openat2` | Ekstrak daftar jalur terlindungi dan pembaca sumber daya ke trait |
| `privacy` | model `Observation`, `annotate`, aturan keyakinan, `remote_sockets` (parser baris) | PipeWire, `/proc/*/fd`, `/dev/video*`, pidfd | Trait `AccessSource` per OS |
| `incidents` | `correlate`, klasifikasi, `Finding` | journalctl SSH, `ss`, `/proc/*/exe` | Trait `EvidenceSource` |
| `integrity` | pembanding baseline | jalur `/etc`, `~/.config`, metadata RPM | Daftar persistensi per OS (Windows: Run keys, Scheduled Tasks, Services, Startup folder) |
| `scan` | `ScanSummary`, kebijakan karantina, hash | ClamAV via clamd, `openat2`/`renameat2`, vault 0700 | Trait `Scanner` dan `QuarantineStore` |
| `service` | antrean, dedup, gerbang sumber daya | inotify (`notify`), `/proc/self/mountinfo` | Trait `FileEvents` (Windows: `ReadDirectoryChangesW`) |
| `health` | `Sample`/snapshot sebagai JSON | procfs, sysfs, udisks2 | Trait `HostMetrics` |
| `host` | – | seluruhnya (syscall, flock, journal) | Ganti dengan `platform::fs` per OS |
| `desktop` | model baca untuk GUI | memanggil modul di atas | Tetap; bergantung pada trait |
| Frontend React/Tauri | seluruhnya (CSP, IPC bertipe) | peluncur `.desktop`, portal dialog | Dapat dipakai ulang di Windows |

Aturan penentu: modul murni (aturan, parser, korelasi, peringkat bukti, model data serial) dapat dipakai ulang; apa pun yang membuka `/proc`, `/sys`, D-Bus, systemd, atau memakai `libc` tetap di belakang trait.

## 2. Bentuk antarmuka yang diusulkan

```text
platform::HostMetrics   -> snapshot() -> Sample (JSON skema yang sama)
platform::FileEvents    -> subscribe(roots) -> stream<Path>, melaporkan overflow sebagai celah cakupan
platform::Scanner       -> scan(handle) -> Verdict {Clean, Signature, Error}
platform::Quarantine    -> save / isolate / restore / delete, tanpa menimpa, verifikasi hash
platform::AccessSource  -> observations() -> Set<Observation>  (kamera, mikrofon, tangkap layar, remote)
platform::Persistence   -> entries() -> map<id, state>
platform::Evidence      -> auth_events(), network_sockets(), processes()
```

Invarian yang harus dijaga lintas OS: data tidak pernah meninggalkan perangkat; tidak ada isi sensor yang dibaca; data yang hilang dilaporkan sebagai keterbatasan, bukan nol; heuristik tidak pernah memicu tindakan destruktif otomatis; isolasi hanya pada root yang dipilih eksplisit.

## 3. Kebutuhan backend Windows (belum diimplementasikan)

- **Pemindai**: Microsoft Defender via antarmuka resmi (mis. `MpCmdRun.exe -Scan -ScanType 3 -File`) sebagai titik awal, atau ClamAV for Windows; tanpa memasang driver minifilter sendiri pada edisi pertama.
- **Event berkas**: `ReadDirectoryChangesW` dengan penanganan overflow buffer; tanpa pengikutan reparse point/junction (setara larangan symlink).
- **Kamera/mikrofon**: nilai registri `CapabilityAccessManager\ConsentStore\{webcam,microphone}\<app>` (`LastUsedTimeStart/Stop`) bersifat baca saja dan menyatakan *aplikasi yang terakhir memakai*, bukan isi; keyakinan lebih rendah daripada deskriptor kernel Linux.
- **Tangkap layar/remote**: nama proses dan soket pendengar (RDP 3389, VNC, AnyDesk, TeamViewer, RustDesk) lewat `GetExtendedTcpTable`; sesi RDP melalui `WTSEnumerateSessions`. Indikasi, bukan bukti.
- **Persistensi**: `Run`/`RunOnce`, Scheduled Tasks, Services, Startup folder, WMI event subscriptions (baca saja).
- **Otentikasi**: Event Log (Security 4624/4625) memerlukan hak Event Log Readers; harus dilaporkan sebagai celah izin bila tidak ada.
- **Penyimpanan**: direktori data per-pengguna (`%LOCALAPPDATA%\SENTINEL`) dengan ACL khusus pemilik; setara mode 0700.
- **Distribusi**: Tauri 2 (WebView2); penandatanganan kode dan pembaruan perlu keputusan terpisah.

## 4. Mode penilaian risiko privasi read-only untuk komputer publik terotorisasi

Tujuan: membantu pengguna menilai apakah komputer umum yang *sah mereka pakai* menunjukkan indikator pemantauan tak terduga sebelum memasukkan data sensitif.

Prinsip desain:
1. **Hanya baca, tanpa instalasi persisten**: biner portabel berjalan dari media lepas, menulis hanya ke direktori sementara pengguna, dan menghapus keluaran saat ditutup atas pilihan pengguna. Laporan hanya disimpan jika pengguna memilih ekspor.
2. **Tanpa intervensi**: tidak menghentikan proses, tidak mengubah konfigurasi, tidak mengakses pengaturan administrator, tidak mencoba mengakali pemantauan, DLP, atau kontrol milik pengelola.
3. **Otorisasi eksplisit**: layar awal menyatakan bahwa mode ini hanya untuk komputer yang boleh pengguna periksa dan tidak mengganggu kebijakan pengelola. Pengamatan yang membutuhkan hak admin dilewati dan dilaporkan sebagai "tidak terlihat".
4. **Indikator, bukan vonis**: setiap temuan berlabel bukti dan keyakinan. Perangkat lunak administratif yang sah (MDM, EDR, perangkat lunak ujian, pemantauan kelas) ditandai "kemungkinan sah/dikelola" dan tidak pernah disebut malware.
5. **Cakupan pengamatan**: proses/layanan pemantauan jarak jauh dikenal, soket remote desktop, keylogger-like hook tidak diamati (tidak terlihat tanpa hak istimewa), akses kamera/mikrofon terkini, sertifikat root tambahan, proxy sistem, dan ekstensi peramban dengan izin luas (hanya manifes izin).
6. **Keluaran**: ringkasan lokal dengan tingkat risiko (rendah/sedang/tinggi/tidak dapat dinilai), daftar bukti dan batasan, saran perilaku (mis. hindari login sensitif bila indikator tinggi). Tanpa unggahan.

Di luar cakupan (tidak akan diimplementasikan): menghindari deteksi atau kontrol pengelola, menghentikan agen pihak ketiga, membaca isi jaringan, tangkapan layar atau input pengguna, serta penghapusan jejak.

## 5. Urutan kerja yang disarankan

1. Ekstrak `core` (aturan, model, parser) menjadi crate tanpa `libc`/`std::process`, dengan tes fixture yang sama.
2. Perkenalkan trait di bagian 2 dengan implementasi Linux yang membungkus kode saat ini (tanpa perubahan perilaku; tes regresi).
3. Prototipe backend Windows hanya-baca (metrik, persistensi, indikator remote) sebelum pemindai/karantina.
4. Tinjau model ancaman Windows secara terpisah sebelum fitur respons apa pun.
