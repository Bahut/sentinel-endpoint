# Security policy

## Reporting a vulnerability

Please report security issues **privately** through GitHub's "Report a vulnerability" (private security advisory) feature on this repository. Do not open a public issue for an unpatched vulnerability, and do not include real credentials, logs or file contents from your system in a report.

Include the version (`sentinel --version`), your distribution, steps to reproduce, and the impact you observed. You can expect an acknowledgement within a reasonable time; this is a small project maintained on a best-effort basis, with no guaranteed response time or bug bounty.

## Supported versions

Only the latest release receives fixes.

## Scope

In scope: privilege boundaries (user collector, optional system sampler), unsafe file handling in scanning, quarantine and baseline code, GUI IPC validation, and information leaks (for example credentials appearing in audit output or the baseline).

Out of scope: detection gaps of ClamAV signatures, threats that need root on the host, and anything listed in [Known limitations](docs/KNOWN_LIMITATIONS.md). SENTINEL is an observation tool and makes no guarantee of detecting or preventing compromise.

## Handling of sensitive data

SENTINEL is local-first and never uploads data. Please keep it that way in contributions: no telemetry, no network calls for analysis, no storage of credential values.
