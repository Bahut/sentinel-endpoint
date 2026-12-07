# Benchmarks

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
