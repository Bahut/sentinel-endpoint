# Riwayat perubahan

## 0.6.0 — Expanded Endpoint Protection and Privacy Monitoring

- `monitor.conf` dan `sentinel config`: direktori tambahan (Documents, Desktop, pilihan pengguna), pengecualian, pemindaian cepat terjadwal yang sadar sumber daya; tanpa isolasi otomatis pada root tambahan. Heartbeat dan GUI menampilkan cakupan nyata.
- Privasi: keyakinan atribusi, nama proses, indikator remote desktop dan perekam layar (metadata saja).
- Insiden: klasifikasi terkonfirmasi/berkorelasi/sinyal tunggal, korelasi SSH/tanda tangan/persistensi, jalur persistensi diperluas.
- Diagnostik: SMART NVMe read-only via udisks2 dan telemetri iGPU Intel.
- GUI: kelola cakupan, pemindaian penuh home, tampilan keyakinan, SMART dan iGPU; argumen IPC varian tanpa data kini ditolak bila ada field tambahan.
- Dokumen arsitektur portabilitas (`docs/PORTABILITY.md`); tidak ada kode Windows.
- `sentinel audit` dan halaman GUI Audit: audit konfigurasi keamanan baca-saja (port terbuka dan publikasi Docker, HTTP lokal tanpa kredensial, berkas dapat ditulis dunia/grup asing, risiko PATH dan LD_LIBRARY_PATH, startup redundan, pola persistensi, izin berkas kredensial, keanggotaan grup, perbedaan baseline). Tiap temuan memuat bukti, tingkat risiko, batas deteksi, dan saran; tidak ada remediasi otomatis dan tidak ada klaim malware.
- Baseline integritas diperluas: executable `~/.local/bin`, `~/.cargo/bin`, `~/bin`, `~/.npm-global/bin`, `/usr/local/bin`, pustaka Ollama, executable unit systemd, dan hash/izin/pemilik berkas Docker Compose (isi tidak disimpan). Hash besar di-cache per (ukuran, inode, ctime) agar pemeriksaan berkala murah.

## 0.5.0 — Modern Desktop GUI

- Aplikasi desktop Tauri 2 (React, TypeScript, Tailwind, uPlot) dengan sembilan halaman memakai backend Rust yang sama; tanpa mesin pemindai atau pemantau baru.
- IPC lokal bertipe dengan tiga perintah, CSP ketat, dan konfirmasi native untuk tindakan destruktif; menutup GUI tidak menghentikan proteksi.
- Pemasang dan pelepas GUI tingkat pengguna berbasis hash (`deploy/sentinel-desktop.py`).

## 0.4.0 — Advanced System Diagnostics and Reliability

- `sentinel report [--previous]` mengurutkan hipotesis dari telemetri dan jurnal kernel, dengan label bukti serta data yang tidak tersedia.
- Timer sistem mengambil sampel secara independen dari sesi grafis. Tab Performance menampilkan telemetri historis dan insiden yang dicatat kolektor.
- Rotasi membatasi telemetri lokal, mempertahankan arsip keamanan, dan memungkinkan pembacaan kembali setelah baris log terpotong.
- Suhu paket CPU dan komposit NVMe ditampilkan terpisah. Laporan menyebutkan keterbatasan SMART dan sensor GPU.

## 0.3.0 — Security Hardening and Advanced Endpoint Detection

- Keamanan: I/O state dan karantina dipin ke inode tervalidasi tanpa mengikuti symlink; sandbox seccomp pada unit pengguna dan unit diagnostik sistem.
- Deteksi: `sentinel incidents` mengorelasikan SSH, listener, peer watchlist, proses sementara dan persistensi, tanpa respons otomatis.
- Diagnostik: delta swap/OOM dan penanda shutdown boot sebelumnya; ringkasan metrik langsung di status/dashboard.
- Performa: heartbeat dan polling mount dikurangi, deduplikasi scan bersih, watch dipulihkan saat direktori diganti.

## 0.2.0 — Active Endpoint Protection

- Isolasi otomatis untuk deteksi ClamAV terkonfirmasi pada direktori yang dipilih secara eksplisit. Karantina menyimpan hash, metadata dan inode asli. Pemulihan tidak menimpa file.
- Pemindaian perubahan file memakai clamd lewat socket Unix lokal, dengan inventaris awal media lepas yang dibatasi, pengecualian jalur, dan allowlist SHA-256. Status membedakan mesin tersedia, cakupan terbatas, dan proses pemantau mati.
- Dashboard menampilkan kesehatan layanan, umur tanda tangan, akses sensor, dan bukti diagnostik aktual. Observasi PipeWire membedakan input perangkat, monitor audio, dan stream portal Hyprland yang dapat diatribusikan.
- Telemetri PSI, suhu, baterai, daya, dan status runtime GPU disimpan secara persisten. Rotasi log keamanan mempertahankan arsip lama.
