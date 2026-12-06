# Riwayat perubahan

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
