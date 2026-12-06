# Implementation checks

- [x] Health: parse procfs and previous-boot journal; compare live output against the host.
- [x] Network: show sockets and scoped SSH evidence; verify with a loopback listener.
- [x] Privacy: classify active graph edges, use server client credentials and verify live graph access.
- [x] Integrity: compare SHA-256, mode and owner against an explicit baseline; test modifications and symlinks.
- [x] Dashboard: expose working collectors and action commands; test terminal entry and exit.
- [x] Scanner: EICAR, file bersih, YARA, streaming ke clamd, inotify, FreshClam, dan observasi fanotify diuji pada host.
- [x] Karantina: isolasi terverifikasi, pemulihan tanpa menimpa, dan penghapusan dengan konfirmasi.
- [x] Diagnostik dan dashboard: telemetri daya, korelasi PSI, verifikasi PTY dan status layanan.
- [x] Layanan startup: unit pengguna aktif dengan satu direktori isolasi yang disetujui.
- [ ] Uji perangkat USB fisik dan sesi screen sharing Wayland langsung.
- [ ] Tauri ditunda hingga perlindungan inti stabil.
