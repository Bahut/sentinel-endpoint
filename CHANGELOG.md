# Riwayat perubahan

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
