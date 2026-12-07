# Benchmarks

Sections for 0.6.0 follow the 0.7.0 results.

## 0.7.0 (investigation release candidate)

Same machine and method as below. The collector code is unchanged in 0.7.0; the measurement checks that the larger binary and new library code did not add background cost.

### Collector CPU (A/B, 3 alternating rounds)

| Build | Rounds (self + children, % of one core) | Mean |
|---|---|---|
| Installed 0.6.0 | 0.700, 0.650, 0.742 | 0.697 |
| 0.7.0 candidate | 0.641, 0.667, 0.767 | 0.692 |

The difference (−0.005 point) is far smaller than the spread between rounds, so no change is claimed. The candidate was built before the version string was bumped from 0.6.0 to 0.7.0; the code is otherwise identical to the release candidate.

### Cost of the investigation operations (release build, small real event log, 0.7.0)

| Operation | Wall time | Peak RSS |
|---|---|---|
| `incidents refresh` (first run, 15 incidents) | 0.05 s | 8 MiB |
| `incidents refresh` / `list` (repeat) | 0.04 s | 9 MiB |
| `incidents show` / `timeline` / `investigate` (one incident) | < 0.01 s | 4–5 MiB |
| `incidents network` | 0.04 s | 5 MiB |
| `evidence collect file` (`/usr/bin/ls`) | 0.11 s | 16 MiB |
| `evidence collect process` | 0.06 s | 18 MiB |
| `evidence verify`, `report export --format html` | < 0.01 s | 5 MiB |
| `sentinel audit` (0.6.0 feature, reference) | 3.3 s | 5 MiB |

These ran on a small log; they show that analysis is cheap at this scale, not how it behaves with hundreds of thousands of events. Analysis is capped at 5000 events per run by design. Timings below 10 ms are below the resolution of the measurement.

### Desktop stability (native, two runs of 25 and 29 minutes)

The release `sentinel-desktop` was started under Hyprland/Wayland with an isolated state directory containing synthetic events, and an event line was appended every 30 s so that the file watcher reloaded the visible page.

| Run | Duration | What happened | PSS (whole process tree, 3 processes) | RSS |
|---|---|---|---|---|
| A | 25 min, 50 samples | Investigation Center only; 50 page-view reloads (rebuilds incidents, process overview, listener inventory, baseline comparison) | 266–272 MiB, median 269 → 270 (first vs second half) | 423–428 MiB |
| B | 29 min, 59 samples (planned 60 min, stopped early) | Navigation every 5 minutes: Performa → Audit → Investigation Center, plus reloads | 249 → 264 MiB in the first 10 minutes (cache warm-up), then 264–265 MiB for the remaining 19 minutes | 416–434 MiB |

No crash, no error output. Mean GUI CPU between samples was 0.55 % of one core (median 0.30 %, peak 3.1 % while navigating). The least-squares slope over the last 15 minutes of run B is about 10 MiB/hour but is dominated by one-megabyte steps; PSS after each return to the Investigation Center was 251, 259, 263, 264, 265, 265 MiB, i.e. flattening.

**This is not a long-duration stability result.** Roughly 54 minutes of native observation in total, on one machine, one build, one synthetic state. It shows no crash and no sustained growth in that window; it cannot rule out a slow leak. A multi-hour extended soak with collector and GUI together is scheduled for the v0.9.0 milestone. The 204 MiB PSS recorded for 0.6.0 and the 148 MiB figure for one 0.6.0 process are not comparable (different page, build and load).

## 0.6.0

All numbers were measured on one machine (Fedora 44, Hyprland, Intel iGPU, NVMe) during the 0.6.0 release. They are small-sample results and are **not** a general performance claim. Raw runs are summarised below; nothing is extrapolated.

## Collector CPU (A/B)

Method: `sentinel monitor --daemon --watch <empty temp dir>` with a throw-away state directory, 30 s warm-up, then a 120 s window. CPU is `utime+stime` of the process plus its children, as a percentage of one core. Two binaries alternate in each round.

| Build | Round results (self + children, % of one core) | Mean |
|---|---|---|
| Previously deployed 0.6.0 | 0.625, 0.700, 0.683, 0.692 | 0.68 |
| Final 0.6.0 release | 0.792, 0.725, 0.675, 0.650 | 0.71 |
| 0.4.0 (earlier reference, separate session) | 0.62 | — |

The 0.03-point difference between the two 0.6.0 builds is within the spread between rounds; no regression is claimed. An earlier 0.6.0 candidate measured about 1.0 % because it spawned a subprocess to read socket tables; that was replaced by direct `/proc/net` reads and re-measured at 0.64–0.68 %. The scheduled-scan deferral gate was verified under real CPU saturation (scans rejected within 5 s).

## Memory

| Process | Observation |
|---|---|
| Collector (user service) | RSS 5.8 MiB right after deployment and 6.2 MiB after 13 minutes (two spot readings, not a long-term series). |
| Desktop GUI | 148 MiB RSS one process 56 s after start. In an earlier 35-minute soak with page navigation every 60 s, PSS across all WebKit processes began at 204 MiB, plateaued near 214 MiB and ended at 199 MiB. No monotonic growth was seen; that does not exclude slow long-term leaks. |

## Cost of the new checks

| Operation | Result |
|---|---|
| `sentinel audit` | 3.2–3.4 s wall (dominated by 0.8–1.5 s loopback HTTP timeouts), 0.16 s CPU |
| `sentinel integrity check`, cached | 0.06–0.07 s wall, 0.05 s CPU, ~660 entries |
| First baseline | 12–17 s CPU while ≈4 GB of third-party libraries were in scope (since removed from this host); later checks reuse a `(size, inode, ctime)` hash cache |

## Functional timings (single observations)

- EICAR test file created in a watched, isolating directory → isolated and visible in `quarantine list`: about 4 s (2 s polling granularity of the test).
- Restore produced a byte-identical, non-executable copy.

## Test suite at release

67 Rust library tests, 3 host ClamAV integration tests and 1 CPU-saturation test (run with `--ignored`), 3 Playwright fixture tests, plus `cargo clippy -D warnings`, `cargo fmt --check`, `cargo audit` and `npm audit`. Quarantine restoration was previously flaky; the cause (a lock inherited by forked children) was fixed and the suite passed 160 consecutive parallel runs.
