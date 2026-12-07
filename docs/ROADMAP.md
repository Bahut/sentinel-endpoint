# Roadmap

Candidates only. None of this is scheduled or promised, and 0.7.0 has not been started.

## Scheduled for v0.9.0
- Extended soak testing: multi-hour runs of the collector and the desktop application together (resource trend, leak detection, repeated navigation and reloads) on top of the short runs recorded in [BENCHMARKS](BENCHMARKS.md).

## Verification debt
- A repeatable native Tauri test harness (the 0.7.0 checks used Hyprland key dispatch plus OCR by hand); notes, confirmation dialogs, save dialogs and evidence collection are still unverified natively.
- Test with real remote-desktop and screen-sharing software on Wayland.
- Long-duration soak of collector and GUI.
- Identify the remaining unreadable baseline entries by running a privileged, read-only inventory once.

## Product
- Investigation: a USB device inventory source; boot ID in recorded events (removes the telemetry-based inference); optional signed evidence manifests; time-range pagination in the GUI.
- Audit: optional firewalld-aware reachability evaluation for exposed ports.
- Audit: user-defined allow-lists with a justification, stored beside the baseline.
- Baseline: per-entry notes ("verified against vendor checksum") so third-party executables can move from *observed* to *verified*.
- Configurable monitored paths instead of compiled-in defaults.
- Distribution packages (RPM) with signed releases and a reproducible build recipe.

## Platform
- Debian/Ubuntu and X11 testing.
- Windows read-only risk assessment mode (see [PORTABILITY](PORTABILITY.md)); no Windows code exists today.

## Out of scope
Cloud sync, remote management, automatic remediation, network traffic inspection, and any collection of camera, microphone or screen content.
