# Implementation checks

- [ ] Health: parse procfs and previous-boot journal; compare live output against the host.
- [ ] Network: show sockets and scoped SSH evidence; verify with a loopback listener.
- [ ] Privacy: classify active graph edges, safely attribute clients and test observation with a local fixture and live session.
- [ ] Integrity: compare SHA-256, mode and owner against an explicit baseline; test modifications and symlinks.
- [ ] Dashboard: expose working collectors and action commands; test terminal entry and exit.
- [ ] Scanner: bounded staged scans and removable/download monitoring; verify EICAR, clean and unavailable/error outcomes.
- [ ] Quarantine: review, safe restore and deletion; verify no-clobber and symlink handling and document source containment semantics.
- [ ] Services: bounded data retention, install/uninstall examples, sandbox checks and measured resource use.
- [ ] Advanced features: validate privileged monitoring and response, package-change correlation, leak diagnosis, and optional Tauri UI.
