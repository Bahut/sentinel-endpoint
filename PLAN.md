# SENTINEL

The [implementation plan and threat model](tasks/plan.md) define trust boundaries and host findings. [Progress](PROGRESS.md) is the handoff record. Build and verify in this order:

1. Health and freeze evidence from procfs, PSI, device tools and the kernel journal.
2. Read-only network evidence, then PipeWire and direct-device observations.
3. File integrity, then ClamAV/YARA scanning and quarantine controls.
4. Ratatui dashboard for the verified CLI modules.
5. Session collector, systemd deployment files, rollback and real resource measurements.
6. Separately authorized system integrations, additional detections and optional Tauri interface.

Use one Rust workspace with independently tested modules. Privileged actions require explicit authorization; all dashboard views must identify missing evidence.

## 0.2 — Active Endpoint Protection

1. Resolve RPM dependencies using Fedora repositories; separate permission for package installation, configuration and activation.
2. Quarantine: explicitly scoped desktop directories, durable verified copy first, atomic no-clobber rename into a private vault, inode/hash revalidation, rollback without overwrite. A failed rollback retains the original for manual recovery; no automatic deletion.
3. Watcher: handle removable mounts and changed files with bounded queues and scan resource limits. Report coverage and readiness separately from installation.
4. Improve capture attribution and boot/power diagnostics. Verify CLI, dashboard, units and scoped EICAR tests before the version bump. Tauri stays deferred.

## 0.3 — Security Hardening and Advanced Endpoint Detection

1. Tinjau ulang batas kepercayaan subprocess, state, karantina, socket clamd, pidfd, polkit, dan unit systemd. Jalankan RustSec terhadap lockfile. Uji regresi file dengan fixture lokal.
2. Korelasikan autentikasi, perubahan listener/persistensi, dan proses yang teramati. Pisahkan bukti deteksi tanda tangan, observasi, dan dugaan; tidak ada respons otomatis dari heuristik.
3. Perluas bukti pra-crash dan pemulihan, tampilkan metrik dan status yang benar-benar tersedia, lalu verifikasi rilis serta pengukuran konservatif pada host.

## 0.4 — Advanced System Diagnostics and Reliability

1. Timer sistem (DynamicUser) mengekspor telemetri ke jurnal; kolektor sesi tetap sumber utama.
2. `diagnosis.rs`: aturan murni berbasis ambang dan klasifikasi jurnal, hipotesis berperingkat dengan label dasar bukti, keterbatasan eksplisit.
3. Tab Performance, insiden performa, uji stabilitas dan keterbatasan penyimpanan. Reboot, USB, kamera/mikrofon, screen share hanya dengan persetujuan/perangkat.

## 0.5 — Modern Desktop GUI

1. Pisahkan build desktop Tauri 2 dari build kolektor. GUI memakai modul Rust yang sama dan membaca state v0.4.0 tanpa menjalankan atau menghentikan layanan.
2. Model baca terstruktur untuk sembilan halaman; gunakan log dan telemetri yang ada. IPC lokal, tanpa shell, tanpa konten remote. Pilih jalur tulis melalui dialog native dan konfirmasi tindakan sensitif di sisi Rust; otorisasi firewall tetap pada polkit.
3. Uji frontend, IPC dan aplikasi produksi di Hyprland; ukur CPU/RAM secara langsung. Peluncur desktop terpisah dari layanan. Instalasi dependensi sistem, deployment, dan tag menunggu persetujuan serta hasil verifikasi.

## 0.6 — Expanded Endpoint Protection and Privacy Monitoring

1. `monitor.conf` dinamis, pemindaian cepat sadar sumber daya, root tambahan hanya menyalin ke karantina.
2. Atribusi dengan keyakinan, indikator remote desktop/perekam layar sebagai metadata; respons tetap lewat mekanisme yang ada dan konfirmasi.
3. Korelasi insiden dan baseline persistensi; klasifikasi terkonfirmasi vs mencurigakan.
4. Verifikasi GUI/perangkat keras (USB, kamera, mikrofon, SMART, iGPU) dan dokumen portabilitas; Windows tidak diimplementasikan.
