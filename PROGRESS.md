# Progres SENTINEL

Direktori proyek: `~/sentinel`. Rustup stable tersedia di `~/.cargo/bin`.

## Rilis v0.6.0 — Expanded Endpoint Protection and Privacy Monitoring (terpasang, 7 Desember 2026)

**Deployment terverifikasi.** Kolektor/CLI dan GUI pengguna (atomik) serta sampler sistem (sudo terpisah, atomik) memakai biner 0.6.0. Verifikasi pasca-pasang: EICAR di Downloads terisolasi lalu dipulihkan byte-identik tanpa izin eksekusi; telemetri persisten dan sampel timer memuat `intel_gpu` (RC6 valid); `report --previous`; 9 halaman GUI + cakupan + SMART dari peluncur; menutup GUI tidak mengubah kolektor; kolektor 0,86% CPU / 5,8 MiB RSS, 0 restart; layanan antivirus dan firewall host tetap aktif; prefiks `events.jsonl` dan arsip log identik sebelum/sesudah; unit, drop-in, peluncur, ikon tidak berubah. Cadangan rollback terverifikasi hash di `~/.local/lib/sentinel/` (CLI, GUI, unit, peluncur, ikon, manifest) dan `/var/lib/` (sampler + unit). Direktori `rollback-before-0.6.0.*` lain adalah sisa percobaan yang di-rollback otomatis; aman dihapus manual.

**Perilaku default yang perlu diketahui:** direktori tambahan memakai karantina **salin saja**. Isolasi otomatis tetap hanya untuk `~/Downloads` (`--isolate-dir`), tidak diperluas. Pemindaian cepat aktif bawaan (tiap 6 jam, saat idle) dan memeriksa root yang dipantau, termasuk `~/Downloads` (root isolasi): deteksi tanda tangan terkonfirmasi di sana akan diisolasi seperti pemindaian event biasa. Indikator remote desktop adalah metadata dan **tidak membuktikan perekaman layar aktif**.

**Gerbang pra-deployment (tambahan):**
- *Karantina:* flake `restores_exact_bytes…` direproduksi (≈3% putaran suite penuh) dan diperbaiki pada akarnya. `fork`/spawn dari thread lain menyalin descriptor yang terkunci sampai `exec`, sehingga `flock(LOCK_NB)` pada `scan.lock` yang baru dilepas gagal `EAGAIN` ("Resource temporarily unavailable"). `host::lock` non-blocking kini retry hingga 300 ms (kontensi nyata tetap dilaporkan), probe status kolektor tetap satu percobaan. Tes regresi `quarantine_operations_survive_concurrent_process_spawns` gagal sebelum perbaikan (putaran 1) dan lulus sesudahnya; 0 kegagalan dari 160 putaran suite penuh paralel. Kegagalan hanya penolakan sebelum mutasi apa pun (kunci adalah langkah pertama `restore`/`delete`); `restore` memakai descriptor tujuan, verifikasi hash, dan `persist_noclobber`, jadi tidak ada risiko korupsi atau pemulihan tidak aman yang ditemukan.
- *Berkas produksi:* `~/.bashrc_custom` memiliki SHA-256 identik (`db05f6e1…`), mode 0644, uid/gid sama dengan baseline sementara yang dibuat sebelum penambahan saya; hanya mtime berubah. Tes berikutnya memakai HOME/root sementara, termasuk tes baseline baru.
- *Baseline persistensi:* penggantian kini hanya dengan `integrity baseline --replace --confirm`; baseline lama diarsipkan ke `baseline-history/` (nama = waktu + awalan SHA-256, tanpa menimpa) dan peristiwa tercatat; tanpa `--replace` baseline tetap. **Baseline produksi BELUM dibuat**; menunggu tinjauan Anda atas hasil peninjauan read-only (lihat laporan).
- *Performa:* A/B terkontrol (CPU diri + anak proses, 120 s idle, 2 putaran): v0.4.0 0,62%; kandidat awal ≈1,0% (CPU anak 0,33→0,66% karena `ss`+`timeout` tiap 15 d); setelah indikator remote dibaca dari `/proc/net` tanpa subprocess: 0,64–0,68% (CPU anak setara v0.4.0; sisa +0,05 poin pada proses utama). Gerbang sumber daya pemindaian terjadwal diuji di bawah saturasi CPU nyata (tes `scheduled_scans_defer_while_the_cpu_is_saturated`, menolak dalam 5 d). Pemindaian berbasis event tidak melewati gerbang, jadi cakupan deteksi tidak berkurang.
- *Keamanan dependensi:* RustSec menemukan RUSTSEC-2026-0649/0650 pada `serde_json` 1.0.154 (basis advisory diperbarui hari ini); dinaikkan ke 1.0.157 pada kedua lockfile, audit ulang tanpa kerentanan.

**Kejadian saat deployment (transparansi):** tiga percobaan pengguna dan satu percobaan sampler di-rollback otomatis dan terverifikasi sebelum percobaan yang berhasil. Penyebabnya semua bug skrip uji: pemeriksaan teks AT-SPI terlalu sempit; jendela GUI sisa dari percobaan sebelumnya; perbandingan timestamp jurnal memakai `uptime` (BOOTTIME) bukan CLOCK_MONOTONIC. Tidak ada kegagalan produk. Satu uji listener non-loopback port 5905 sempat dijalankan di jaringan host (±8 detik, dihentikan, port bebas); uji non-loopback berikutnya harus memakai network namespace terisolasi.

**Celah verifikasi yang tersisa:** picker folder GTK tidak terotomasi; tombol "Pindai penuh home" belum dijalankan end-to-end; screen sharing Wayland live dan perangkat lunak remote desktop nyata tidak diuji; popup notifikasi tidak diamati secara visual; soak GUI hanya 35 menit; penyebab +0,05 poin CPU proses utama tidak diisolasi; deteksi persistensi belum aktif di produksi sampai baseline dibuat; `chrono` tidak dipelihara (tidak dikompilasi); dGPU nouveau tanpa telemetri; SMART tanpa log error/keausan; kode Windows tidak ada.

Terpasang di host tetap: kolektor/CLI v0.4.0 dan GUI v0.5.0 (tidak diubah). Kandidat 0.6.0 dibangun di `target/release/sentinel` dan `desktop/src-tauri/target/release/sentinel-desktop`.

**Phase 1 — cakupan antivirus (diverifikasi live pada kolektor sementara + clamd nyata):** `monitor.conf`/`sentinel config`; root dinamis dimuat ≤15 d; deteksi event pada root baru memberi salinan karantina dan **berkas asli tetap ada**; pengecualian aktif; pemindaian cepat (berkas ≤7 hari, kedalaman ≤3, maks. 64) menemukan EICAR lama yang tidak pernah memicu event; 0 celah cakupan. Gerbang sumber daya (beban <0,6/CPU, PSI CPU <20%, AC atau baterai ≥40%) diuji sebagai fungsi murni; gerbang ini tidak dijalankan di bawah beban nyata. Direktori sistem, symlink, dan state ditolak (tes). Dedup/anti-loop memakai antrean dan cache yang sudah ada serta pengecualian state. Pemindaian penuh manual: tombol GUI "Pindai penuh home" (hanya salinan karantina); batas 600 s/entri yang ada membuatnya ditandai tidak lengkap bila terpotong; **tombol ini belum dijalankan end-to-end**.

**Phase 2 — privasi:** keyakinan atribusi (high/medium/low), nama proses, indikator remote desktop dan perekam layar (metadata, bukan bukti). Diverifikasi dengan perangkat nyata: deskriptor kamera `/dev/video0` dan mikrofon `/dev/snd/pcmC0D0c` dibuka tanpa membaca data → atribusi PID/exe, keyakinan high, dua peristiwa tercatat oleh kolektor terpasang dan `notify-send` ke `swaync` tanpa error (munculnya popup tidak diamati). Parser indikator remote diuji dengan fixture; **tidak ada perangkat lunak remote desktop nyata yang diuji**. Screen sharing Wayland live: **tidak diverifikasi** (butuh interaksi portal). Respons tetap hanya hentikan proses dengan akses perangkat langsung + konfirmasi.

**Phase 3 — insiden:** klasifikasi terkonfirmasi/berkorelasi/sinyal tunggal; korelasi SSH↔drift persistensi dan tanda tangan↔drift (fixture); jalur persistensi diperluas (profile.d, rc shell, hypr, environment.d, udev, dll.); deteksi drift diuji pada HOME sementara. **Temuan: state produksi belum memiliki `baseline.json`, sehingga perubahan persistensi belum terpantau di host ini** sampai baseline dibuat atas persetujuan Anda.

**Phase 4 — GUI:** aksi baru diuji native pada state sementara (tambah Documents/Desktop, matikan/aktifkan pemindaian cepat; regresi file picker, scan EICAR, pulihkan, batal/hapus, tepercaya, ekspor). **Picker folder GTK tidak dapat diotomasi** (tombol Select tetap nonaktif dengan ketikan nyata, Enter/Tab/KP_Enter, dan seleksi sidebar) — tidak terverifikasi otomatis; jalur scan direktori dicakup tes integrasi Rust. Pengetatan IPC: varian tanpa data (`trust`, `watch_pick`, `exclude_pick`) kini menolak field tambahan (sebelumnya diabaikan diam-diam). Soak GUI 35 menit dengan navigasi tiap 60 s: PSS 204 MiB awal, plateau ±214 MiB, akhir 199 MiB; 3 proses (+2 proses anak sementara saat pembacaan sistem); lonjakan 235/343 MiB bertepatan dengan proses anak. Tidak ada tren kebocoran monoton dalam 35 menit (tidak membuktikan nihil kebocoran jangka panjang). A/B env WebKit (`DISABLE_DMABUF_RENDERER`/`DISABLE_COMPOSITING_MODE`, 2 putaran): variansi besar, `no_dmabuf` ≈ −10% PSS dengan risiko jalur render, `no_compositing` tak konsisten — **tidak diadopsi**. Menutup GUI tidak mengubah kolektor (diverifikasi sebelumnya pada v0.5.0).

**Phase 5 — perangkat keras:** USB fisik (perangkat wearable 24,9 MB, dipasang read-only lewat udisksctl): kolektor terpasang menambah mount lepas (`removable=1`), 98 berkas diantrekan, pemindaian berjalan, 0 celah; drive dilepas kembali. Kamera/mikrofon: lihat Phase 2. SMART NVMe read-only lewat udisks2 (tanpa sudo): peringatan kritis tidak ada, self-test success; data tersimpan, tanpa persentase keausan/log error. `smartctl` langsung tetap butuh izin perangkat (tidak dipakai). iGPU Intel i915: frekuensi aktual dan RC6 dibaca; utilisasi turunan perkiraan. dGPU nouveau tersuspensi tanpa utilisasi/VRAM/suhu; driver tidak diganti.

**Phase 6:** `docs/PORTABILITY.md` (klasifikasi modul, trait, kebutuhan backend Windows, mode read-only komputer publik). Tidak ada kode Windows dan pemisahan modul belum dilakukan.

**Gerbang rilis:** fmt, Clippy (CLI dan crate Tauri semua fitur), 49 tes unit + 1 tes jaringan, 3 integrasi antivirus host (EICAR), 2 tes IPC Tauri, 3 tes Playwright, typecheck, lint, build frontend lulus; `npm audit` 0 kerentanan; RustSec kedua lockfile 0 kerentanan (peringatan `chrono` tidak dipelihara tetap tidak dikompilasi). Satu kegagalan sekali `scan::tests::restores_exact_bytes…` terlihat saat pengembangan dan tidak terulang dalam ≥6 putaran berikutnya; penyebabnya belum ditemukan (flake belum dijelaskan).

**Benchmark kolektor 0.6.0** (kolektor sementara, proteksi host tetap aktif; CPU = % satu inti): idle 120 s 0,90%; 12 file × 1 MiB dalam 98 s, 12 scan, 0,90% (clamd 3,04%, clamonacc 0,45%); soak 902 s 0,83% dengan 3 scan terjadwal; RSS 5,7→5,8 MiB, 7 FD, 0 celah, tanpa restart layanan, state tumbuh 47 KB dalam soak. Dibanding v0.4.0 (0,63–0,71%) kenaikan ±0,2 poin, kemungkinan dari muat konfigurasi dan pemeriksaan remote desktop (`ss` + `/proc`) tiap 15 detik; penyebab tidak diisolasi. GUI idle 3 proses PSS ±200–215 MiB (v0.5.0: 231 MiB).

**Tindakan tidak sengaja yang dipulihkan:** saat menguji drift persistensi saya sempat menambahkan satu baris ke `~/.bashrc_custom` asli, lalu mengembalikannya byte demi byte (722 B); hanya mtime berubah. Pengujian selanjutnya memakai HOME sementara.


## Rilis v0.5.0 — Modern Desktop GUI (terpasang tingkat pengguna, 7 Desember 2026)

**Terpasang tanpa sudo; layanan proteksi v0.4.0 tidak diubah** (`sentinel.service` berjalan tanpa restart; layanan antivirus dan firewall host tetap aktif).

- Perintah: `sentinel-desktop` (juga peluncur **SENTINEL** di menu aplikasi). Berkas: `~/.local/bin/sentinel-desktop`, `~/.local/share/applications/sentinel-desktop.desktop`, `~/.local/share/icons/hicolor/128x128/apps/sentinel-desktop.png`, manifest `~/.local/share/sentinel-desktop/install.json`.
- Uninstall: `python3 deploy/sentinel-desktop.py uninstall` (memeriksa hash dan lokasi; tidak menyentuh state, log, vault, CLI, unit). Diuji nyata: hapus, CLI v0.4.0 dan layanan utuh, pasang ulang dengan hash identik.
- Verifikasi aplikasi terpasang di Hyprland (Wayland asli, bukan XWayland, diluncurkan via `gtk-launch`): sembilan halaman terbuka dengan data host nyata (status proteksi "Pemantauan aktif", entri karantina nyata `q-OvSSUG`, kesehatan layanan dan dependensi). Menutup GUI tidak mengubah PID/restart kolektor.
- Aksi native diuji pada state sementara (log dan karantina produksi tidak disentuh): file picker + scan EICAR melalui clamd, pemulihan (salinan non-eksekutabel), batal lalu konfirmasi hapus, tambah/hapus aplikasi tepercaya, ekspor JSONL, status kolektor terputus, dan GPU/suhu tidak tersedia. **Tidak diverifikasi otomatis:** picker direktori GTK (input sintetis tidak diterima; scan direktori dicakup tes integrasi Rust), hentikan proses privasi dan blokir firewalld (tidak dijalankan agar tidak mengganggu host; hanya kontrak IPC dan validasi diuji).
- Sumber daya GUI (jumlah semua proses, termasuk WebKit; PSS/RSS dari smaps_rollup), kolektor tetap 0,5–0,8% CPU:

| Kondisi | Durasi | CPU GUI | PSS | RSS |
| --- | ---: | ---: | ---: | ---: |
| Idle, fokus, Ringkasan | 90 s | 0,82% | 230,5 MiB | 405,7 MiB |
| Navigasi aktif (ganti halaman tiap 3 s) | 48 s | 7,68% | 252,2 MiB | 427,7 MiB |
| Tersembunyi (workspace lain) | 90 s | 0,64% | 257,5 MiB | 434,3 MiB |
| Ditutup | – | 0 proses tersisa | – | – |

  Pengukuran awal idle 3,71% disebabkan muat ulang tiap heartbeat 20 s; pemicu heartbeat dihapus dan interval dinaikkan ke 60 s (idle turun ke 0,82%). Pengukuran 90 s per kondisi bukan uji jam-an; tren memori (231→257 MiB selama ±4 menit, termasuk navigasi) belum cukup untuk menyatakan tidak ada kebocoran.
- Keamanan: CSP `default-src 'none'`; script/style `'self'`; tanpa remote content; devtools nonaktif; navigasi dan jendela baru dibatasi; capability hanya tiga perintah aplikasi + listen/unlisten event; tidak ada `Command`/shell di crate GUI; payload IPC menolak kind/argumen tak dikenal; konfirmasi destruktif ada di sisi Rust. Tidak ada soket inet pada proses GUI selama 25 s (hanya soket unix Wayland/D-Bus); ini bukan tangkapan paket (tcpdump butuh root).
- Peringatan RUSTSEC-2026-0543 (`chrono` tidak dipelihara): `chrono` hanya muncul di `Cargo.lock` sebagai dependensi opsional `serde_with` (via Tauri) yang fiturnya tidak aktif; `cargo tree --target all -e features -i chrono` kosong, jadi tidak dikompilasi atau ditautkan. Tidak ada perbaikan upstream; risiko dinilai rendah, tinjau ulang saat Tauri/`serde_with` memperbarui dependensi.
- Catatan build: header GTK/WebKit diekstrak dari RPM Fedora bertanda tangan ke direktori sementara tanpa instalasi sistem; WebKitGTK terpasang 2.52.5 sementara header 2.54.3 (build dan runtime lulus). Tray opsional (`--features tray`) tidak diaktifkan di build rilis.
- Rollback GUI: perintah uninstall di atas. Rollback backend v0.4.0 tidak diperlukan (tidak diubah).

## 0.5 — Catatan pengembangan sebelum rilis

- Host: Fedora 44, Hyprland 0.56.2/Wayland, Node 22.23.1, Rust 1.100.1. WebKitGTK 4.1 runtime ada; header pengembangan GTK/WebKitGTK belum terpasang. Belum ada perubahan layanan terpasang.
- Backend v0.4.0 kini dapat dipakai bersama oleh CLI dan GUI sebagai library Rust. Model baca membedakan kolektor putus, dukungan sensor, dan pengukuran yang hilang. Fixture model desktop, Clippy dan tes workspace lulus.
- Aksi backend memakai scanner, vault, dan daftar tepercaya yang sama. Pemindaian desktop melepas kunci antarberkas; ekspor memfilter log terbaru dan menolak penimpaan. Tes fixture izin path/ekspor/daftar tepercaya, 40 tes unit, tes loopback, dan tiga integrasi antivirus host lulus.
- Frontend React/TypeScript, Tailwind, Lucide dan uPlot menyediakan sembilan halaman. Tiga tes Playwright pada build produksi frontend lulus, termasuk viewport 360 px, status tanpa IPC, data sensor kosong, serta kontrak aksi. `npm audit` tidak menemukan advisory; 193 tanda tangan registry terverifikasi. Fixture Playwright tidak digunakan oleh aplikasi produksi.
- Tauri membatasi capability pada tiga perintah aplikasi dan listener invalidasi lokal. Navigasi remote, jendela baru, shell, dan IPC plugin file/dialog tidak diizinkan. Dialog pemilihan dan konfirmasi berjalan dari Rust. Tes payload IPC/capability dan asal navigasi lulus; Clippy native dengan fitur tray opsional lulus. Build memakai header RPM Fedora bertanda tangan yang diekstrak di direktori sementara tanpa instalasi sistem. Peluncur lolos `desktop-file-validate`.
- RustSec: lockfile CLI tanpa temuan; lockfile desktop tanpa advisory kerentanan, dengan satu peringatan transitive `chrono` tidak terpelihara (RUSTSEC-2026-0543, tidak muncul di pohon dependensi Linux aktif). Uji runtime Hyprland dan pengukuran GUI produksi menyusul sebelum deployment.

## Rilis v0.4.0 — Advanced System Diagnostics and Reliability

**Terpasang dan terverifikasi, 7 Desember 2026.** Biner kolektor pengguna dan sampler sistem diganti atomik dengan build terverifikasi; keduanya melaporkan `0.4.0` dan cocok dengan SHA-256 biner yang diuji. Unit, drop-in konfigurasi pengguna, dan isi log keamanan yang sudah ada diverifikasi tetap utuh. Layanan antivirus dan firewall host tetap aktif.

### Gerbang final sebelum deployment

| Fase | Durasi | Scan kolektor | CPU kolektor (% satu inti) | RSS akhir | CPU clamd / clamonacc |
| --- | ---: | ---: | ---: | ---: | ---: |
| Idle | 120,34 s | 0 | 0,632% | 5.888 KiB | 0,003% / 0,001% |
| 12 file bersih × 1 MiB | 98,04 s | 12 | 0,714% | 5.888 KiB | 4,195% / 0,549% |
| Soak, beban 1 MiB setiap 5 menit | 3.610,07 s | 12 | 0,675% | 4.812 KiB | 0,191% / 0,015% |

- Seluruh 120 interval soak memakai PID yang sama, 7 FD pada awal dan akhir, RSS 4.404–5.900 KiB, tanpa restart atau laporan celah cakupan. State pengujian naik dari 13.918 B ke 190.511 B. Pengukuran tambahan I/O kolektor selama 3.300 s: 123.437.056 B baca blok, 0 B tulis blok yang dibebankan ke proses; tulis logis tercatat. I/O blok clamd/clamonacc tidak tersedia dari penghitung cgroup. Sampel mentah: `/tmp/opencode/sentinel-04-qvhvzlvb/`.

### Verifikasi instalasi

- Layanan pengguna aktif dengan 0 restart tak terencana. Timer sistem berjalan sesuai jadwal dan menghasilkan dua sampel baru selama verifikasi; kolektor menulis tiga sampel baru ke telemetri persisten. `sentinel report --previous` membaca 40 sampel boot sebelumnya: 24 kolektor sesi dan 16 sampler sistem.
- Fixture EICAR di `Downloads` terdeteksi sebagai `Eicar-Test-Signature`, hilang dari lokasi asal, dan terverifikasi di karantina (`q-OvSSUG`). Catatan deteksi dan salinan karantina dipertahankan.
- Kolektor terpasang: 0,604% CPU satu inti, RSS 5.820 KiB, perubahan I/O blok 0 B baca dan 1.990.656 B tulis, dengan 515.335 B telemetri lokal saat verifikasi. Eksekusi sampler terukur memakai 188,5 ms CPU dan puncak memori 6.557.696 B.
- Cadangan rollback dengan SHA-256 terverifikasi: satu di `~/.local/lib/sentinel/` (biner lama, unit dan drop-in) serta satu di `/var/lib/` (sampler lama dan kedua unit sistem), keduanya dengan suffix acak. Rollback saat verifikasi kritis gagal diuji dengan fixture; rollback produksi tidak terpicu.
- Tidak ada reboot atau penggantian driver. SMART/NVMe, suhu/utilisasi/VRAM GPU, USB fisik, screen sharing Wayland, dan notifikasi sensor fisik belum terverifikasi.

## Checkpoint 0.4 (dihentikan atas permintaan pengguna untuk shutdown perangkat)

**Status:** v0.4.0 BELUM di-deploy dan BELUM di-tag. Terpasang di host: layanan pengguna v0.3.0 (`sentinel.service`, aktif, enabled), timer sistem `sentinel-system.timer` (aktif, enabled; biner `/usr/local/libexec/sentinel` = build 0.4-dev), layanan antivirus host. Firewall host tetap aktif.

**Selesai dan terverifikasi (di-commit):**
- Pemulihan layanan 15,3 s vs 27 s: diukur ulang 15,46 s; angka 27 s adalah artefak skrip uji.
- `diagnosis.rs`, `sentinel report [--previous]`, tab Performance, `performance_incident`, batas penyimpanan telemetri (36 tes unit lulus).
- Timer diagnostik sistem terpasang dan berjalan: 4 sampel `SENTINEL_TELEMETRY` di jurnal dalam 5 menit; laporan memakai sampel timer. `systemd-analyze security` 1,6 OK; CPUQuota 25%, MemoryMax 192M, LimitFSIZE 8M, W^X.
- Akar masalah ENOSYS: `DynamicUser` memaksa `RestrictSUIDSGID=yes`, systemd lalu memblokir `openat2`. Diperbaiki dengan fallback `openat(O_NOFOLLOW)` per komponen di `host::open_at` (ada tes kebijakan symlink).
- fmt, Clippy, tes workspace, 2 uji integrasi antivirus host (EICAR/clamd), dan `cargo-audit` (134 dependensi, 0 temuan) lulus pada commit terakhir.
- Uji akses audio sintetis (tanpa merekam): tercatat.

**Hasil parsial uji stabilitas (10 dari 20 interval yang direncanakan, tidak lengkap):** 600 s, RSS 5.696 → 5.776 KiB, 7 FD konstan, CPU kumulatif 461 → 3.799 ms (≈0,6% satu inti termasuk 4 scan file 1 MiB), 0 restart. Skrip gagal saat mencetak ringkasan (bug format di skrip uji, bukan di SENTINEL), jadi ringkasan collector-status dan ukuran state tidak tercatat. Uji jam-an dan startup setelah reboot **belum dilakukan**.

**Belum dilakukan / tertunda:** deploy dan tag v0.4.0 (butuh persetujuan), uji reboot (butuh persetujuan), USB fisik, screen share Wayland nyata, soak berjam-jam, benchmark ulang stack penuh untuk 0.4.

**Pemulihan sesi berikutnya:**
1. `cd ~/sentinel && git status && git log --oneline -5` (HEAD harus memuat "fall back to per-component O_NOFOLLOW"; tree bersih kecuali PROGRESS.md bila belum di-commit).
2. `sentinel status` dan `systemctl list-timers sentinel-system.timer` untuk memastikan perlindungan dan timer aktif setelah boot. Ini sekaligus bukti startup setelah reboot (catat hasilnya).
3. `sentinel report --previous` menganalisis shutdown malam ini (shutdown teratur seharusnya terdeteksi).
4. Jalankan fmt/Clippy/tes, ulang soak, minta persetujuan, deploy dengan cadangan `~/.local/lib/sentinel/rollback-0.3.0/` (sudah ada; rollback-0.2.0 juga), lalu tag `v0.4.0`.
5. Biner sistem di `/usr/local/libexec/sentinel` perlu diperbarui lewat sudo bila kode berubah; rollback timer: `sudo systemctl disable --now sentinel-system.timer` lalu hapus unit dan biner.

## 0.4 — Catatan pengembangan sebelum rilis

- **Verifikasi setelah boot:** boot `<boot-id>`; timer sistem aktif pada +6,391 s, layanan pengguna v0.3.0 pada +43,609 s, dan `graphical-session.target` pada +45,986 s. Sampel pertama tercatat pada +186,131 s; ID boot pada JSON cocok dengan jurnal. Timer dimulai sebelum sesi grafis; sampel pertama pada boot ini muncul sesudahnya. Laporan membaca kedua sumber pada boot ini dan boot sebelumnya. Layanan antivirus dan firewall host tetap aktif.
- Regresi fixture diagnostik: sampel parsial tetap dipakai; RAM/swap/PSI yang hilang atau tidak valid tidak diklaim sebagai nol dan tidak menghasilkan delta CPU palsu. SMART langsung ditolak tanpa hak akses perangkat; laporan menandai kesehatan SSD belum diketahui.
- Uji langsung sampler dan tab Performance (PTY, tiga sampel nyata): suhu paket CPU `coretemp` dan komposit NVMe terbaca dan berada dalam rentang operasi normal. Sampel yang ditulis dan diekspor memiliki ID boot, timestamp, dan suhu hwmon yang sama. Suhu zona generik tidak diatribusikan ke CPU/GPU; suhu GPU dan kesehatan SMART belum terukur.
- Benchmark prafinal dengan kolektor sementara dan proteksi host tetap aktif: idle 120,34 s (0,615% CPU satu inti, RSS akhir 5.864 KiB); 12 file bersih × 1 MiB dalam 98,09 s (12 scan selesai, tanpa laporan celah cakupan, 0,663% CPU, RSS 5.916 KiB, 7 FD). Saat beban, clamd 4,059%, clamonacc 0,542%, layanan pengguna v0.3.0 0,507%, dan FreshClam/firewalld mendekati 0%. CPU sampler oneshot tidak dapat dihitung dari selisih cgroup antarfase; satu eksekusi terpisah berhasil dengan 192,4 ms CPU dan puncak memori 6.598.656 B. Catatan: `/tmp/opencode/sentinel-04-1btqyhqz/benchmark.json`.
- Build lokal `0.4.0`: fmt, Clippy, 37 tes unit, 1 tes jaringan loopback, kedua integrasi EICAR, serta verifikasi unit systemd lulus. Lockfile hanya mengubah versi paket SENTINEL. Cadangan biner dan unit rollback v0.3.0 cocok byte demi byte dengan instalasi pengguna.
- Benchmark ulang build final dan soak satu jam sedang berjalan dengan kolektor terpisah, beban periodik 1 MiB dan pencatatan per 30 s. Kolektor prafinal dihentikan dengan SIGTERM dan keluar dengan kode 0 untuk memberi tempat pada build final; skrip prafinal melaporkan penghentian itu sebagai fase soak yang tidak selesai. Hasil parsial build final tersimpan di `/tmp/opencode/sentinel-04-qvhvzlvb/samples.jsonl`; `benchmark.json` dan `soak.json` dibuat setelah masing-masing fase selesai. Bila proses terputus, simpan catatan parsial dan jalankan segmen baru (jangan jumlahkan sebagai satu soak tanpa jeda). Deployment/tag masih menunggu hasil dan izin.
- **Pemulihan layanan 15,3 s vs 27 s:** diukur ulang dua kali pada layanan terpasang: PID baru muncul pada 15,46–15,47 s dan status siap pada 15,54 s, sesuai `RestartSec=15s`. Angka 27 s sebelumnya adalah artefak skrip uji (menyertakan `sleep 12` setelah PID baru), bukan regresi.
- `diagnosis.rs`: telemetri kini mencakup jumlah CPU, proses D-state, dan statistik disk utuh. Aturan berbasis ambang (CPU, memori/OOM, swap, I/O disk, suhu, baterai, proses D-state) dan klasifikasi jurnal (OOM, panic/lockup, GPU, penyimpanan, task hung, thermal, core dump termasuk Hyprland) menghasilkan hipotesis berperingkat berlabel **bukti langsung di log** atau **korelasi telemetri**, lengkap dengan daftar keterbatasan. 9 tes fixture: klasifikasi, peringkat, tidak ada kesimpulan dari data sehat/kosong, reset counter/jeda/ganti boot, baris telemetri terpotong.
- `sentinel report [--previous]`, tab Performance (grafik teks dari sampel nyata), `performance_incident` di kolektor, baris penyimpanan di `status`. Uji PTY: semua baris tab Performance tampil dari telemetri nyata.
- Telemetri bounded: tes menulis 3.500 rekaman ~0,9 KiB dan memastikan total ≤ ±2 MiB serta ekor selalu data terbaru. Arsip event tidak pernah dihapus.
- Timer sistem: sampler menulis satu baris `SENTINEL_TELEMETRY` per menit ke jurnal karena state DynamicUser tidak terbaca pengguna desktop. Batas unit: CPUQuota 25%, MemoryMax 192M, LimitFSIZE 8M, LimitCORE 0, W^X, `systemd-analyze security` 1,6 OK. Fallback `openat(O_NOFOLLOW)` aktif ketika sandbox DynamicUser memblokir `openat2`.
- Uji notifikasi akses audio (sumber PipeWire sintetis, tanpa merekam): peristiwa tercatat dan proses pemantau stabil.
- Rollback: `~/.local/lib/sentinel/rollback-0.3.0/` dan `rollback-0.2.0/`.
- Tertunda: USB fisik, screen share Wayland nyata, dan notifikasi sensor fisik. Startup otomatis telah diverifikasi pada boot pengguna; tidak perlu reboot tambahan untuk bukti ini.

## 0.3 — Security Hardening and Advanced Endpoint Detection

- Audit statis terpisah dari klaim v0.2 meninjau argv subprocess, socket clamd, kebijakan polkit, pidfd, scope isolasi, file state, karantina, dan unit systemd. Tidak ditemukan jalur shell dari input pengguna pada helper Rust yang ditinjau; otorisasi firewall tetap pada firewalld/polkit. Ini bukan audit vendor eksternal.
- Perbaikan awal: state menolak symlink di seluruh komponen dan membuka inode regular yang dipin sebelum I/O; baris log parsial tidak dibuang. Operasi karantina memvalidasi izin, link dan identitas inode; pemulihan menolak direktori bersama. Operasi pemindaian/karantina melalui CLI menolak root. `fmt`, Clippy dan tes workspace lulus.
- `cargo-audit` 0.23.0 memeriksa 134 dependensi lockfile terhadap 1.617 advisory RustSec tanpa melaporkan temuan. Arsip biner resmi pembantu audit diverifikasi dengan SHA-256 sebelum dijalankan.
- `sentinel incidents` dan kolektor menggabungkan autentikasi SSH, listener baru dibanding baseline, peer watchlist, executable sementara/terhapus, dan perubahan persistensi. Uji fixture mencakup korelasi alamat serta jendela waktu dan membedakan `SYN-SENT` dari arah koneksi yang tidak diketahui. Sinyal tidak memicu tindakan otomatis.
- Diagnostik menambahkan delta swap/OOM hanya dalam boot yang sama dan penanda shutdown dari jurnal PID 1. Tidak adanya penanda tetap dianggap bukti yang tidak lengkap; rekomendasi mengaitkan PSI, swap, dan jurnal tanpa mengklaim penyebab pasti.
- Kolektor mengurangi penulisan heartbeat dan polling mount, memulihkan watch bila inode direktori berganti, serta mengulang scan ketika lock dipakai tindakan manual. Deduplikasi hanya memakai hasil bersih pada identitas file yang sama; tidak dipakai pada media lepas atau saat YARA aktif dan direset saat versi scanner/database berubah.
- Dashboard Ratatui menampilkan tab keyboard, tampilan Insiden, serta pembaruan otomatis untuk metrik kesehatan dan status.

- Tinjauan independen atas kode Codex (bukan audit eksternal): tidak ada jalur shell dari input; I/O state dan karantina memakai `openat2` tanpa symlink; tes regresi mencakup symlink, hard link dan log terpotong. `cargo-audit`: 0 temuan.
- Sandbox unit pengguna (diuji lewat unit sementara dengan clamd asli, EICAR terdeteksi): seccomp, `NoNewPrivileges`, `RestrictNamespaces`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`. `RestrictSUIDSGID` dan opsi `Protect*` berbasis mount ditolak: keduanya merusak pemindai (ENOSYS) atau membuat konfigurasi root tampak milik `nobody`, sehingga pemeriksaan kepemilikan clamd gagal. Ini batasan manajer pengguna, bukan celah.
- `sentinel status`/Overview menampilkan beban, RAM, swap, suhu tertinggi, disk dan ketersediaan GPU dari sumber nyata.
- Uji integrasi host (`antivirus -- --ignored`): 2/2 lulus terhadap clamd asli.

### Benchmark v0.3 (unit sementara, `systemd-run`, MemoryCurrent/CPUUsageNSec cgroup)

| Kondisi | Durasi | sentinel CPU | sentinel RSS | clamd CPU / memori | clamonacc CPU / memori |
| --- | ---: | ---: | ---: | ---: | ---: |
| Idle | 120 s | 0,54% | 5.476 KiB | 0,00% / 945,6 MiB | 0,00% / 7,7 MiB |
| 12 file × 1 MiB, 1 per 6 s | 84 s | 0,64% | – | 4,74% / 949,1 MiB | 0,47% / 8,1 MiB |

12 scan selesai, tanpa celah cakupan. Memori clamd (~0,95 GiB) berasal dari database tanda tangan; mengurangi memori berarti menonaktifkan sebagian deteksi, jadi tidak dilakukan. Kestabilan jangka panjang (berjam-jam) belum diukur.

### Deployment v0.3.0 (disetujui pengguna)
Setelah fmt, Clippy, 26 tes unit, tes jaringan, dan 2 uji integrasi host lulus, biner dan unit v0.3.0 dipasang atomik ke layanan pengguna. Cadangan v0.2.0 ada di `~/.local/lib/sentinel/rollback-0.2.0/` (salin `sentinel` dan `sentinel.service`, lalu `systemctl --user daemon-reload && systemctl --user restart sentinel.service`). Uji E2E layanan terpasang: EICAR di Downloads → isolasi → restore tanpa menimpa → hapus terkonfirmasi, lulus. Layanan antivirus dan firewall host tetap aktif. Unit diagnostik sistem (perlu sudo) belum dipasang.

### Tidak dapat diverifikasi pada sesi ini
USB fisik (tidak ada perangkat lepas), sesi screen share Wayland nyata, dan startup setelah reboot (reboot memerlukan persetujuan eksplisit).

## 0.2 — Active Endpoint Protection

- Setelah autentikasi sudo di terminal, transaksi berhasil melalui repositori HTTPS resmi Fedora 44. Percobaan sebelumnya menemui permintaan autentikasi dan timeout pengambilan metadata.
- ClamAV 1.4.7, YARA 4.5.5, clamd, clamonacc dan FreshClam terpasang. FreshClam memperbarui tanda tangan dari 28189 ke 28203, memvalidasi database, dan memberi tahu clamd. ACL membatasi akses socket ke pengguna desktop tanpa perubahan grup.
- SELinux menolak pengiriman descriptor `SCM_RIGHTS`. SENTINEL dan clamonacc berhasil mendeteksi EICAR melalui streaming socket Unix lokal saat MAC enforcement aktif. Fanotify mencatat EICAR di Downloads dalam mode observasi.
- Isolasi menyimpan salinan non-eksekutabel terverifikasi dan inode asli yang dipindahkan. Uji unit dan clamd host mencakup hash salah, duplikasi, isolasi, pemulihan tanpa menimpa, file pengganti, dan penghapusan terkonfirmasi.
- Inotify melaporkan kegagalan serta celah cakupan. `/proc/self/mountinfo` digunakan untuk inventaris awal media lepas. Pengecualian jalur dan SHA-256 diuji dengan fixture; USB fisik belum diuji.
- Pemantauan privasi membedakan monitor playback dari input perangkat. Identifikasi portal Hyprland memakai link aktif dan executable klien. Uji mencakup identitas palsu serta identitas yang cocok; layar fisik tidak dibagikan.
- Diagnostik menyimpan PSI, baterai, daya AC/USB, suhu, dan status daya NVIDIA. Pembacaan BAT1, ACAD, dan GPU nouveau dalam keadaan suspended diverifikasi. Korelasi PSI merupakan bukti tekanan sumber daya, bukan bukti penyebab crash. Arsip log keamanan dipertahankan.
- Tampilan Overview, Scanner, dan Privacy menyegarkan data otomatis. `sentinel status` diverifikasi terhadap respons daemon, umur database, dan status layanan host.
- Rilis 0.2.0 lolos `fmt`, Clippy, 19 tes unit, 1 tes jaringan, dan 2 uji integrasi antivirus host. Dashboard lolos uji PTY. `sentinel.service` terpasang, aktif, dan enabled pada `graphical-session.target`, dengan satu root isolasi yang disetujui: `Downloads`.
- Uji privasi host: atribusi descriptor kamera tanpa membaca frame, SIGTERM lewat pidfd pada proses uji, dan atribusi audio PipeWire dari sumber sintetis tanpa memakai mikrofon fisik.
- Pada uji gangguan, systemd menjalankan ulang kolektor dalam 15,3 detik setelah SIGKILL dan log tetap ada. Setelah pulih, layanan login yang terpasang mengisolasi fixture EICAR dari Downloads; pemulihan, penolakan menimpa, dan penghapusan fixture terkonfirmasi berhasil. Sebelum dan sesudah perubahan, layanan antivirus dan firewall host tetap aktif.

### Benchmark layanan pengguna

CPU dinyatakan sebagai persentase satu inti. Memori clamd adalah `MemoryCurrent` cgroup (termasuk cache), berbeda dari RSS proses kolektor. I/O blok clamd tidak tersedia dari penghitung systemd pada host.

| Kondisi | Durasi | Scan selesai | CPU kolektor | RSS kolektor | I/O blok kolektor baca / tulis | CPU clamd | Memori clamd |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Idle | 60 s | 0 | 0,56% | 5.476 KiB | 0 / 40.960 B | 0,00% | 958,58 MiB |
| 8 file bersih × 1 MiB | 70 s | 8 | 0,72% | 5.484 KiB | 659.456 / 40.960 B | 4,77% | 961,33 MiB |

Selama beban scan, penghitung `/proc` mencatat sekitar 19,09 MB baca dan 9,38 MB tulis logis untuk kolektor, termasuk kerja anak proses yang ditunggu.

## Riwayat 0.1

- Host inspection and threat model: [details](tasks/plan.md). Active PipeWire, WirePlumber, host firewall and MAC active. RTX 4050 uses nouveau. ClamAV, YARA and `nvidia-smi` are absent.
- Health: verified live PSI, memory, process and NVIDIA driver reporting, previous-boot journal access, and diagnostic classifier tests. GPU utilization/VRAM unavailable on this driver.
- Network: verified `ss` against a real loopback listener and created a live listener baseline. Peer watchlist and firewalld input validation tested with fixtures; no firewall rule was applied. SSH reads only the visible journal.
- Privacy: graph fixtures, live attribution of an opened `/dev/video0` descriptor without streaming, and a synthetic PipeWire audio source attributed to `pw-cat`. Confirmed PIDFD SIGTERM and audit logging on a disposable descriptor holder. A live synthetic privacy event was logged and `notify-send` returned success. Physical streaming and on-screen rendering were not checked.
- Scanner/quarantine: tested errors, symlink rejection, hash verification, no-overwrite restore and scoped deletion. Verified clean scan, EICAR signature and quarantine copy, and YARA test marker in a network-isolated namespace using signature-verified Fedora RPMs (ClamAV 1.4.7/YARA 4.5.5). Verified manual and inotify-triggered EICAR scans via Unix FD passing to a temporary clamd instance. `freshclam --version` succeeded against the extracted Fedora config; signature updating and `clamonacc` activation were not exercised. Originals are intentionally retained.
- Integrity: tested content drift and symlink reporting. Created a live baseline in temporary XDG state and verified installed RPM correlation using `/etc/ssh/ssh_config` with a modified test baseline only.
- Dashboard: rendered and quit successfully in a PTY. Includes diagnostic and management views; mutating actions use the CLI.
- Session collector: tested live inotify download event dispatch, bounded telemetry write, and graceful SIGTERM. Idle release build used 5,140 KiB RSS and 0.86% of one CPU over 20.2 s, including waited subprocess CPU. Scan-load and long-run behavior were not measured.
- Deployment: user installer/uninstaller tested in a temporary HOME. User unit and separate system sample service/timer passed `systemd-analyze verify` with staged executable paths. Two consecutive boot samples emitted exactly one previous-boot event. Services were not activated.
- Diagnostics: live persistent RSS sample and previous-boot journal check. Trend fixtures verify sustained growth detection and separation of reused PIDs and boots.

## Tertunda

- Uji dengan perangkat USB fisik, pengamatan screen share Wayland langsung, dan uji boot/login ulang. Unit diagnostik tingkat sistem belum diaktifkan; Tauri ditunda.

## 0.6.0 — finalisasi, deployment dan baseline produksi

- **Pembersihan host (atas persetujuan pengguna):** Ollama (layanan, biner, pustaka, drop-in, akun, model ±6,2 GB pengguna dan data layanan), 9router dan OmniRoute dihapus; konfigurasi OpenCode/Hermes/LibreChat dipindahkan ke provider terautentikasi langsung. Cadangan konfigurasi ber-checksum (mode 0600) disimpan di luar repo. Port Docker LibreChat/admin-panel/Open Notebook dibatasi ke 127.0.0.1 (volume dan data utuh). Ruang `/home` bebas naik dari 53 GB ke 73 GB (`df` aktual).
- **Fitur:** `sentinel audit` dan halaman GUI Audit (bukti, risiko, batas deteksi, rekomendasi; tanpa remediasi otomatis); cakupan integrity diperluas (executable bin pengguna dan `/usr/local`, unit systemd, Compose berupa hash saja, symlink induk dikanonisasi).
- **Gerbang rilis (build final 0.6.0):** fmt, Clippy workspace dan GUI, 67 tes pustaka, 3 tes integrasi antivirus host + tes deferral CPU (`--ignored`), `cargo audit` (0 kerentanan; peringatan `chrono` RUSTSEC-2026-0543 tidak dikompilasi di Linux), `npm audit` 0, typecheck, lint, 3 tes Playwright (fixture, bukan Tauri native).
- **Benchmark A/B kolektor:** 4 ronde per biner, terpasang 0,68% vs kandidat 0,71% CPU (selisih dalam derau). RSS kolektor 5,8–6,2 MiB.
- **Deployment:** CLI+GUI (backup `rollback-before-0.6.0-final.*`) lalu sampler sistem lewat `deploy-sampler.sh` (hash tertanam, staging milik root, rollback terverifikasi, uji harness). Konteks SELinux `usr_t`; timer dan layanan antivirus/firewall host aktif; EICAR diisolasi dan dipulihkan byte-identik; telemetri iGPU ada di berkas pengguna dan jurnal sistem.
- **Baseline produksi:** dibuat atas persetujuan pengguna dari inventaris yang ditinjau (659 entri, mode 0600, di luar repo, tanpa nilai kredensial). Baseline adalah **kondisi teramati, bukan bukti sistem bebas malware**; executable pihak ketiga tercatat tetapi tidak terverifikasi keasliannya. Lima entri tidak terbaca tanpa root (`/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, dan dua yang belum teridentifikasi) = celah cakupan.
- **Audit repositori:** 76 commit dipindai untuk pola kunci/token/kunci privat/berkas `.env`/blob besar: nol temuan. Ditemukan data pribadi di riwayat (nama pengguna dan jalur home di PROGRESS.md; identitas author commit). Working tree disanitasi; riwayat belum diubah; menunggu keputusan pengguna sebelum publikasi.
- **Belum terverifikasi:** halaman Audit pada jendela Tauri native (otomasi navigasi Hyprland 0.56 tidak tersedia); picker folder GTK; "Pindai penuh home"; screen sharing/remote desktop nyata; popup notifikasi; soak GUI jangka panjang; CI GitHub Actions belum pernah dijalankan.

## 0.7.0 — Incident Investigation & Forensics (kandidat rilis)

- **Fitur.** Model insiden berversi (keparahan dan keyakinan terpisah), normalisasi event, korelasi deterministik dengan penjelasan untuk setiap tautan, linimasa, manajer bukti (metadata saja, manifes SHA-256), kasus, laporan JSON/HTML dengan redaksi opsional, investigasi proses/integritas/jaringan yang baca-saja, perintah CLI `incidents|evidence|cases|report`, dan halaman Investigation Center. Kolektor, jalur antivirus, baseline integritas, dan sampler sistem tidak diubah.
- **Pengujian.** fmt, Clippy, tes unit dan integrasi (termasuk tes CLI end-to-end pada biner nyata dengan state sementara dan fixture sintetis), tes Playwright berbasis fixture (bukan tes native Tauri), audit dependensi, serta pengujian native pada jendela Tauri dengan state sementara dan fixture sintetis. Rincian, hasil ukur, dan batasannya ada di `docs/BENCHMARKS.md` dan `docs/KNOWN_LIMITATIONS.md`.
- **Status.** Kandidat rilis. Deployment dan rilis dilakukan oleh pemelihara.
