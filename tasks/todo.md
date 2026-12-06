# Implementation checks

- [x] Health: parse procfs and previous-boot journal; compare live output against the host.
- [x] Network: show sockets and scoped SSH evidence; verify with a loopback listener.
- [x] Privacy: classify active graph edges, use server client credentials and verify live graph access.
- [x] Integrity: compare SHA-256, mode and owner against an explicit baseline; test modifications and symlinks.
- [x] Dashboard: expose working collectors and action commands; test terminal entry and exit.
- [x] Scanner: staged scans, real EICAR/clean/YARA cases, daemon FD passing and inotify event dispatch. Removable hardware testing remains pending.
- [x] Quarantine copies: review, safe restore and deletion; verify no-clobber and symlink handling.
- [x] Services: bounded data retention, install/uninstall, unit verification and short idle measurement.
- [ ] Advanced features: validate privileged monitoring and response, package-change correlation, leak diagnosis, and optional Tauri UI.
