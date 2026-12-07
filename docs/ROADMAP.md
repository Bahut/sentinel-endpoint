# Roadmap

Candidates only. None of this is scheduled or promised, and 0.7.0 has not been started.

## Verification debt from 0.6.0
- Native Tauri end-to-end tests (a WebDriver or accessibility-driven harness), including the Audit page.
- Test with real remote-desktop and screen-sharing software on Wayland.
- Long-duration soak of collector and GUI.
- Identify the remaining unreadable baseline entries by running a privileged, read-only inventory once.

## Product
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
