use crate::host;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path};

pub fn record_previous_boot(state: &Path) -> anyhow::Result<()> {
    use std::io::{Read, Write};
    let gate = host::private_file(&state.join("boot-report.lock"))?;
    host::lock(&gate, false)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let marker = state.join("last-boot");
    if marker.try_exists()? {
        let mut previous = String::new();
        host::private_file(&marker)?
            .take(128)
            .read_to_string(&mut previous)?;
        if previous == boot {
            return Ok(());
        }
    }
    let report = crate::diagnosis::report(state, true);
    host::record(
        state,
        "events.jsonl",
        json!({
            "category": "previous_boot_report", "timestamp_epoch": host::now(), "evidence": report,
        }),
    )?;
    let mut temporary = tempfile::NamedTempFile::new_in(state)?;
    temporary.write_all(boot.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary.persist(&marker)?;
    fs::File::open(state)?.sync_all()?;
    Ok(())
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
}

fn selected(path: &str, keys: &[&str]) -> Vec<String> {
    read(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| keys.iter().any(|key| line.starts_with(key)))
        .map(str::to_owned)
        .collect()
}

fn kib(lines: &[String], key: &str) -> Option<u64> {
    lines.iter().find_map(|line| {
        line.strip_prefix(key)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

/// Ringkasan singkat dari sumber nyata; metrik yang tidak tersedia ditulis tegas.
pub fn summary() -> Vec<String> {
    let mem = selected(
        "/proc/meminfo",
        &["MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"],
    );
    let pct = |total: Option<u64>, free: Option<u64>| match (total, free) {
        (Some(t), Some(f)) if t > 0 => format!("{}% terpakai", 100 * t.saturating_sub(f) / t),
        (Some(0), _) => "tidak ada".into(),
        _ => "tidak tersedia".into(),
    };
    let hot = fs::read_dir("/sys/class/thermal")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|z| {
            z.file_name()
                .as_encoded_bytes()
                .starts_with(b"thermal_zone")
        })
        .filter_map(|z| number(&z.path(), "temp"))
        .max();
    let disk = host::text("/usr/bin/df", &["-P", "/", "/home"], 3)
        .ok()
        .map(|out| {
            out.lines()
                .skip(1)
                .filter_map(|l| {
                    let f: Vec<_> = l.split_whitespace().collect();
                    Some(format!("{} {}", f.get(5)?, f.get(4)?))
                })
                .collect::<Vec<_>>()
                .join(", ")
        });
    let gpu = if Path::new("/usr/bin/nvidia-smi").is_file() {
        "nvidia-smi tersedia (lihat tab Health)"
    } else {
        "utilisasi/VRAM tidak tersedia pada driver saat ini"
    };
    vec![
        "Metrik sistem (sampel langsung)".into(),
        format!(
            "Beban rata-rata: {}",
            read("/proc/loadavg").unwrap_or_else(|| "tidak tersedia".into())
        ),
        format!(
            "RAM: {}; swap: {}",
            pct(kib(&mem, "MemTotal:"), kib(&mem, "MemAvailable:")),
            pct(kib(&mem, "SwapTotal:"), kib(&mem, "SwapFree:"))
        ),
        format!(
            "Suhu zona termal tertinggi: {}",
            hot.map(|m| format!("{:.1} °C", m as f64 / 1000.0))
                .unwrap_or_else(|| "tidak tersedia".into())
        ),
        format!(
            "Disk: {}",
            disk.filter(|d| !d.is_empty())
                .unwrap_or_else(|| "tidak tersedia".into())
        ),
        format!("GPU: {gpu}"),
    ]
}

pub fn snapshot() -> Value {
    let pressure: serde_json::Map<String, Value> = ["cpu", "memory", "io"]
        .into_iter()
        .map(|resource| {
            (
                resource.to_owned(),
                json!(read(format!("/proc/pressure/{resource}"))),
            )
        })
        .collect();
    let cpu = read("/proc/stat").and_then(|stats| stats.lines().next().map(str::to_owned));
    json!({
        "timestamp_epoch": host::now(),
        "boot_id": read("/proc/sys/kernel/random/boot_id"),
        "cpu_ticks_since_boot": cpu,
        "load_average": read("/proc/loadavg"),
        "memory": selected("/proc/meminfo", &["MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"]),
        "pressure": pressure,
        "vmstat": vmstat(),
        "power_supplies": power_supplies(Path::new("/sys/class/power_supply")),
        "thermal_zones": thermal_zones(),
        "hwmon_temperatures": hwmon_temperatures(),
        "intel_gpu": intel_gpu(),
        "nvidia_runtime": nvidia_runtime(),
        "largest_rss_processes": rss_sample(),
        "cpu_count": unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) },
        "blocked_processes": blocked_processes(),
        "disks": disk_stats(&read("/proc/diskstats").unwrap_or_default()),
    })
}

/// Proses dalam keadaan D (uninterruptible sleep); hanya pid, nama, dan waktu mulai.
fn blocked_processes() -> Vec<Value> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(stat) = read(entry.path().join("stat")) else {
            continue;
        };
        let Some((head, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let fields = rest.split_whitespace().collect::<Vec<_>>();
        if fields.first() == Some(&"D") {
            let name = head.split_once('(').map(|(_, n)| n).unwrap_or("?");
            found.push(json!({"pid": pid, "name": host::safe(name),
                "start_ticks": fields.get(19).and_then(|v| v.parse::<u64>().ok())}));
            if found.len() >= 8 {
                break;
            }
        }
    }
    found
}

/// Statistik kumulatif disk utuh dari `/proc/diskstats` (bukan partisi).
pub fn disk_stats(text: &str) -> Value {
    let whole = |n: &str| {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        n.strip_prefix("nvme")
            .and_then(|r| r.split_once('n'))
            .is_some_and(|(a, b)| digits(a) && digits(b))
            || n.strip_prefix("mmcblk").is_some_and(digits)
            || ["sd", "vd", "xvd"].iter().any(|p| {
                n.strip_prefix(p)
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase()))
            })
    };
    let mut disks = serde_json::Map::new();
    for line in text.lines() {
        let f = line.split_whitespace().collect::<Vec<_>>();
        let Some(name) = f.get(2).filter(|n| whole(n)) else {
            continue;
        };
        let n = |i: usize| f.get(i).and_then(|v| v.parse::<u64>().ok());
        if let (Some(r), Some(w), Some(busy)) = (n(5), n(9), n(12)) {
            disks.insert(
                (*name).to_owned(),
                json!({"sectors_read": r, "sectors_written": w,
                "in_flight": n(11), "io_ms": busy}),
            );
        }
    }
    Value::Object(disks)
}

/// Satu baris JSON ringkas untuk jurnal; daftar RSS dipangkas agar tetap kecil.
pub fn compact_line(mut sample: Value) -> String {
    if let Some(list) = sample["largest_rss_processes"].as_array_mut() {
        list.truncate(5);
    }
    format!("SENTINEL_TELEMETRY {sample}")
}

fn vmstat() -> BTreeMap<String, u64> {
    selected("/proc/vmstat", &["pswpin ", "pswpout ", "oom_kill "])
        .iter()
        .filter_map(|line| {
            let (name, value) = line.split_once(' ')?;
            Some((name.to_owned(), value.trim().parse().ok()?))
        })
        .collect()
}

fn thermal_zones() -> Vec<Value> {
    fs::read_dir("/sys/class/thermal").into_iter().flatten().flatten()
        .filter(|zone| zone.file_name().as_encoded_bytes().starts_with(b"thermal_zone"))
        .take(12).map(|zone| {
            let path = zone.path();
            json!({"type": read(path.join("type")), "temperature_millidegrees_c": number(&path, "temp")})
        }).collect()
}

/// iGPU Intel (i915): frekuensi aktual dan residensi RC6 dari sysfs; utilisasi diturunkan dari selisih RC6.
fn intel_gpu() -> Option<Value> {
    fs::read_dir("/sys/class/drm").into_iter().flatten().flatten().find_map(|entry| {
        let dir = entry.path();
        let name = entry.file_name();
        let name = name.to_str()?;
        if !name.strip_prefix("card").is_some_and(|i| i.bytes().all(|b| b.is_ascii_digit()) && !i.is_empty()) {
            return None;
        }
        let driver = fs::read_link(dir.join("device/driver")).ok()?;
        if driver.file_name()? != "i915" {
            return None;
        }
        let rc6 = number(&dir, "gt/gt0/rc6_residency_ms").or_else(|| number(&dir, "power/rc6_residency_ms"))?;
        Some(json!({
            "act_freq_mhz": number(&dir, "gt_act_freq_mhz"), "max_freq_mhz": number(&dir, "gt_max_freq_mhz"),
            "rc6_residency_ms": rc6,
        }))
    })
}

fn hwmon_temperatures() -> BTreeMap<&'static str, i64> {
    let mut temperatures = BTreeMap::<_, i64>::new();
    for entry in fs::read_dir("/sys/class/hwmon")
        .into_iter()
        .flatten()
        .flatten()
    {
        let path = entry.path();
        let metric = match (
            read(path.join("name")).as_deref(),
            read(path.join("temp1_label")).as_deref(),
        ) {
            (Some("coretemp"), Some(label)) if label.starts_with("Package id ") => "cpu_package",
            (Some("nvme"), Some("Composite")) => "nvme_composite",
            _ => continue,
        };
        if let Some(value) = number(&path, "temp1_input") {
            temperatures
                .entry(metric)
                .and_modify(|max| *max = (*max).max(value))
                .or_insert(value);
        }
    }
    temperatures
}

fn number(path: &Path, key: &str) -> Option<i64> {
    read(path.join(key))?.parse().ok()
}

fn power_supplies(root: &Path) -> Vec<Value> {
    fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .take(16)
        .map(|entry| {
            let path = entry.path();
            let energy = number(&path, "energy_full").zip(number(&path, "energy_full_design"));
            let charge = number(&path, "charge_full").zip(number(&path, "charge_full_design"));
            let health = energy.or(charge).and_then(|(full, design)| {
                (full >= 0 && design > 0).then(|| full.saturating_mul(100) / design)
            });
            json!({
                "supply": host::safe(&entry.file_name().to_string_lossy()),
                "type": read(path.join("type")), "status": read(path.join("status")),
                "online": number(&path, "online"), "capacity_pct": number(&path, "capacity"),
                "cycle_count": number(&path, "cycle_count"), "full_vs_design_pct": health,
            })
        })
        .collect()
}

fn nvidia_runtime() -> Vec<Value> {
    fs::read_dir("/sys/class/drm")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let index = name.to_str()?.strip_prefix("card")?;
            if index.is_empty() || !index.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let path = entry.path().join("device");
            if read(path.join("vendor")).as_deref() != Some("0x10de") {
                return None;
            }
            let status = read(path.join("power/runtime_status"));
            Some(json!({
                "card": name.to_str(), "runtime_status": status,
                "runtime_active_ms": number(&path, "power/runtime_active_time"),
                "runtime_suspended_ms": number(&path, "power/runtime_suspended_time"),
            }))
        })
        .collect()
}

#[derive(Deserialize)]
struct PressureSample {
    boot_id: Option<String>,
    timestamp_epoch: u64,
    #[serde(default)]
    pressure: BTreeMap<String, Option<String>>,
    #[serde(default)]
    vmstat: BTreeMap<String, u64>,
}

fn counter_evidence(samples: &[PressureSample], boot: &str) -> Vec<String> {
    let boot_samples = samples
        .iter()
        .filter(|sample| {
            sample
                .boot_id
                .as_deref()
                .is_some_and(|id| id.replace('-', "") == boot)
        })
        .collect::<Vec<_>>();
    let mut lines = Vec::new();
    let mut fastest = None;
    let mut oom = 0u64;
    for pair in boot_samples.windows(2) {
        let before = pair[0];
        let after = pair[1];
        let elapsed = after.timestamp_epoch.saturating_sub(before.timestamp_epoch);
        if !(1..=150).contains(&elapsed) {
            continue;
        }
        let delta = |name| {
            after
                .vmstat
                .get(name)?
                .checked_sub(*before.vmstat.get(name)?)
        };
        oom = oom.saturating_add(delta("oom_kill").unwrap_or(0));
        if let (Some(input), Some(output)) = (delta("pswpin"), delta("pswpout")) {
            let rate = input.saturating_add(output) / elapsed;
            if rate >= 256 && fastest.is_none_or(|(peak, _, _, _)| rate > peak) {
                fastest = Some((rate, input, output, elapsed));
            }
        }
    }
    if oom > 0 {
        lines.push(format!("Kernel OOM counter increased by {oom} across retained samples; check OOM journal entries and the affected process or cgroup."));
    }
    if let Some((rate, input, output, seconds)) = fastest {
        lines.push(format!("Observed swap activity: {rate} pages/s ({input} in, {output} out over {seconds}s). Compare with memory and I/O PSI before attributing a freeze to swap."));
    }
    lines
}

fn pressure_evidence(samples: &[PressureSample], boot: &str) -> Vec<String> {
    let mut evidence = Vec::new();
    for (resource, category, limit) in [
        ("cpu", "some", 50.0),
        ("memory", "some", 10.0),
        ("io", "full", 10.0),
    ] {
        let mut prior = None;
        for sample in samples.iter().filter(|item| {
            item.boot_id
                .as_deref()
                .is_some_and(|id| id.replace('-', "") == boot)
        }) {
            let avg = sample
                .pressure
                .get(resource)
                .and_then(Option::as_deref)
                .and_then(|psi| {
                    psi.lines().find_map(|line| {
                        let mut fields = line.split_whitespace();
                        if fields.next()? != category {
                            return None;
                        }
                        fields.find_map(|field| field.strip_prefix("avg10=")?.parse::<f64>().ok())
                    })
                });
            if let Some(value) = avg.filter(|value| value.is_finite() && *value >= limit) {
                if let Some((before, last)) = prior
                    && (1..=150).contains(&sample.timestamp_epoch.saturating_sub(before))
                {
                    evidence.push(format!("Observed {resource} pressure ({category} avg10 {last:.1}% → {value:.1}%, epochs {before} and {}). Sustained pressure is a possible contributor, not a confirmed crash cause.", sample.timestamp_epoch));
                    break;
                }
                prior = Some((sample.timestamp_epoch, value));
            } else {
                prior = None;
            }
        }
    }
    evidence
}

pub fn pressure_diagnosis(state: &Path, previous: bool) -> Vec<String> {
    let boot = if previous {
        host::text("/usr/bin/journalctl", &["--list-boots", "--no-pager"], 4)
            .ok()
            .and_then(|boots| {
                boots.lines().find_map(|line| {
                    let mut fields = line.split_whitespace();
                    (fields.next()? == "-1")
                        .then(|| fields.next().map(str::to_owned))
                        .flatten()
                })
            })
    } else {
        read("/proc/sys/kernel/random/boot_id").map(|id| id.replace('-', ""))
    };
    let Some(boot) = boot else {
        return vec!["Boot ID unavailable for pressure correlation.".into()];
    };
    let history = match host::history_raw(state, "telemetry.jsonl") {
        Ok(history) => history,
        Err(error) => return vec![format!("Pressure history unavailable: {error}")],
    };
    let samples = history
        .iter()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect::<Vec<_>>();
    let mut evidence = pressure_evidence(&samples, &boot);
    evidence.extend(counter_evidence(&samples, &boot));
    if evidence.is_empty() {
        vec!["No repeated PSI threshold crossings among retained samples for this boot; coverage may be sparse.".into()]
    } else {
        evidence
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Rss {
    pid: u32,
    start_ticks: u64,
    name: String,
    bytes: u64,
}

fn rss_sample() -> Vec<Rss> {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let Ok(page_size) = u64::try_from(page_size) else {
        return Vec::new();
    };
    let mut samples = Vec::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(stat) = read(entry.path().join("stat")) else {
            continue;
        };
        let Some((command, values)) = stat.rsplit_once(") ") else {
            continue;
        };
        let Some((_, name)) = command.split_once('(') else {
            continue;
        };
        let fields = values.split_whitespace().collect::<Vec<_>>();
        let Some(start_ticks) = fields.get(19).and_then(|field| field.parse::<u64>().ok()) else {
            continue;
        };
        let Some(pages) = fields.get(21).and_then(|field| field.parse::<u64>().ok()) else {
            continue;
        };
        samples.push(Rss {
            pid,
            start_ticks,
            name: host::safe(name),
            bytes: pages.saturating_mul(page_size),
        });
    }
    samples.sort_unstable_by_key(|item| std::cmp::Reverse(item.bytes));
    samples.truncate(12);
    samples
}

#[derive(Deserialize)]
struct RssSample {
    boot_id: Option<String>,
    timestamp_epoch: u64,
    #[serde(default)]
    largest_rss_processes: Vec<Rss>,
}

fn growing_rss(samples: &[RssSample], boot: &str) -> Vec<String> {
    const MIB: u64 = 1024 * 1024;
    let mut history = BTreeMap::<_, Vec<_>>::new();
    for sample in samples
        .iter()
        .filter(|sample| sample.boot_id.as_deref() == Some(boot))
    {
        for process in &sample.largest_rss_processes {
            history
                .entry((process.pid, process.start_ticks))
                .or_default()
                .push((sample.timestamp_epoch, process));
        }
    }
    let mut lines = Vec::new();
    for mut measurements in history.into_values() {
        measurements.sort_unstable_by_key(|(timestamp, _)| *timestamp);
        measurements.dedup_by_key(|(timestamp, _)| *timestamp);
        if measurements.len() < 6 {
            continue;
        }
        let (first_time, first) = measurements[0];
        let (last_time, last) = measurements[measurements.len() - 1];
        let growth = last.bytes.saturating_sub(first.bytes);
        if last_time - first_time >= 300
            && growth >= 64 * MIB
            && measurements
                .windows(2)
                .all(|pair| pair[0].1.bytes <= pair[1].1.bytes)
        {
            lines.push(format!("Low confidence: PID {} ({}) gained {} MiB RSS over {} min across {} samples. Compare workload and caching before suspecting a leak.",
                last.pid, host::safe(&last.name), growth / MIB, (last_time - first_time) / 60, measurements.len()));
        }
    }
    lines
}

pub fn memory_diagnosis(state: &Path) -> Vec<String> {
    let Some(boot) = read("/proc/sys/kernel/random/boot_id") else {
        return vec!["RSS trends unavailable: no current boot ID.".into()];
    };
    let history = match host::history_raw(state, "telemetry.jsonl") {
        Ok(history) => history,
        Err(error) => return vec![format!("RSS history unavailable: {error}")],
    };
    let samples = history
        .iter()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect::<Vec<_>>();
    let mut lines = vec![format!(
        "Current boot RSS trends, top 12 processes per sample ({} retained samples visible to this report).",
        samples.len()
    )];
    let evidence = growing_rss(&samples, &boot);
    if evidence.is_empty() {
        lines.push("No qualifying sustained RSS growth observed. Missing or sparse samples do not rule out a leak.".into());
    } else {
        lines.extend(evidence);
    }
    lines
}

pub fn report() -> Vec<String> {
    let mut lines = serde_json::to_string_pretty(&snapshot())
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    lines.push("CPU and disk utilization: read-only instantaneous host samples".into());
    append(
        &mut lines,
        host::text(
            "/usr/bin/top",
            &["-b", "-n", "2", "-d", "0.2", "-w", "130"],
            4,
        )
        .map(|output| {
            output
                .rsplit("top -")
                .next()
                .unwrap_or_default()
                .lines()
                .take(4)
                .collect::<Vec<_>>()
                .join("\n")
        }),
        4,
    );
    append(
        &mut lines,
        host::text(
            "/usr/bin/df",
            &["-h", "-l", "-x", "tmpfs", "-x", "devtmpfs"],
            4,
        ),
        30,
    );
    lines.push("Temperature sensors".into());
    append(&mut lines, host::text("/usr/bin/sensors", &[], 4), 35);
    lines.push("NVIDIA telemetry".into());
    if Path::new("/usr/bin/nvidia-smi").is_file() {
        append(
            &mut lines,
            host::text(
                "/usr/bin/nvidia-smi",
                &[
                    "--query-gpu=name,driver_version,utilization.gpu,memory.used,memory.total,temperature.gpu",
                    "--format=csv",
                ],
                4,
            ),
            10,
        );
    } else {
        lines.push("nvidia-smi unavailable; checking DRM sysfs".into());
    }
    for card in fs::read_dir("/sys/class/drm")
        .into_iter()
        .flatten()
        .flatten()
    {
        let device = card.path().join("device");
        if read(device.join("vendor")).as_deref() != Some("0x10de")
            || !card
                .file_name()
                .to_string_lossy()
                .strip_prefix("card")
                .is_some_and(|index| {
                    !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
                })
        {
            continue;
        }
        let driver = fs::read_link(device.join("driver")).ok().and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
        lines.push(format!(
            "{}: driver={}; busy%={}; VRAM used bytes={}; VRAM total bytes={}",
            card.file_name().to_string_lossy(),
            driver.as_deref().unwrap_or("unavailable"),
            read(device.join("gpu_busy_percent"))
                .as_deref()
                .unwrap_or("unavailable"),
            read(device.join("mem_info_vram_used"))
                .as_deref()
                .unwrap_or("unavailable"),
            read(device.join("mem_info_vram_total"))
                .as_deref()
                .unwrap_or("unavailable")
        ));
    }
    lines.push("SENTINEL current-process resources".into());
    lines.extend(selected("/proc/self/status", &["VmRSS:", "Threads:"]));
    if let Some(stats) = read("/proc/self/schedstat") {
        lines.push(format!(
            "schedstat (CPU runtime ns, runqueue wait ns, timeslices): {stats}"
        ));
    }
    lines
}

pub fn processes() -> Vec<String> {
    let mut lines = vec!["Processes by lifetime CPU percentage (not instantaneous)".into()];
    append(
        &mut lines,
        host::text(
            "/usr/bin/ps",
            &[
                "-e",
                "-o",
                "pid,ppid,user,pcpu,pmem,rss,comm",
                "--sort=-pcpu",
            ],
            5,
        ),
        50,
    );
    lines
}

fn append(lines: &mut Vec<String>, output: anyhow::Result<String>, max: usize) {
    match output {
        Ok(output) => lines.extend(output.lines().take(max).map(host::safe)),
        Err(error) => lines.push(format!("Unavailable: {error}")),
    }
}

pub fn diagnose(previous: bool) -> anyhow::Result<Vec<String>> {
    let boot = if previous { "-1" } else { "0" };
    let entries = host::journal(&[
        "--dmesg",
        "--boot",
        boot,
        "--grep=(?i)out of memory|oom-kill:|nvrm: xid|nouveau|i915|i/o error|blocked for more than|throttl",
    ]);
    let mut lines = Vec::new();
    if previous {
        lines.push(
            match host::journal(&["--boot", "-1", "--lines=80", "_PID=1"]) {
                Ok(entries) => shutdown_evidence(&entries),
                Err(error) => format!("Previous shutdown state unavailable: {error}"),
            },
        );
    }
    let entries = match entries {
        Ok(entries) => entries,
        Err(error) => {
            lines.push(format!("Kernel journal evidence unavailable: {error}"));
            return Ok(lines);
        }
    };
    lines.push(format!(
        "Boot {boot}: {} visible candidate kernel records (up to 350 matches; gaps possible).",
        entries.len()
    ));
    let initial_lines = lines.len();
    for entry in &entries {
        let Some(message) = entry.message.as_str() else {
            continue;
        };
        if let Some((label, advice)) = classify(message) {
            lines.push(format!(
                "{} | {label} | {}\n  {advice}",
                host::journal_time(entry),
                host::safe(message)
            ));
        }
    }
    if lines.len() == initial_lines {
        lines.push(
            "No matching evidence in this sample; a freeze or another cause remains possible."
                .into(),
        );
    }
    Ok(lines)
}

fn shutdown_evidence(entries: &[host::JournalEntry]) -> String {
    let marker = entries.iter().rev().find(|entry| {
        entry.message.as_str().is_some_and(|message| {
            [
                "Reached target System Shutdown",
                "Reached target System Power Off",
                "Reached target System Reboot",
                "Shutting down.",
            ]
            .iter()
            .any(|prefix| message.starts_with(prefix))
        })
    });
    match marker {
        Some(entry) => format!("Previous boot: shutdown sequence recorded at {}. This does not establish how the hardware powered off.", host::journal_time(entry)),
        None => "Previous boot: no orderly-shutdown marker in the visible sample. An abrupt shutdown or missing journal records are both possible.".into(),
    }
}

fn classify(message: &str) -> Option<(&'static str, &'static str)> {
    let text = message.to_ascii_lowercase();
    if text.contains("out of memory") || text.contains("oom-kill:") {
        Some((
            "High confidence: kernel OOM evidence",
            "Compare memory PSI and swap with the affected workload.",
        ))
    } else if text.contains("nvrm: xid")
        || ((text.contains("nouveau") || text.contains("i915"))
            && text
                .split(|character: char| !character.is_ascii_alphanumeric())
                .any(|word| matches!(word, "fault" | "timeout" | "hang" | "reset")))
    {
        Some((
            "Medium confidence: GPU driver evidence",
            "Correlate with the freeze time and check driver/kernel versions.",
        ))
    } else if text.contains("i/o error") || text.contains("blocked for more than") {
        Some((
            "Medium confidence: I/O or blocked-task evidence",
            "Compare I/O PSI and inspect drive health and disk errors.",
        ))
    } else if text.contains("throttl") && (text.contains("temperature") || text.contains("thermal"))
    {
        Some((
            "High confidence: thermal throttling evidence",
            "Check cooling and compare temperature under load.",
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_requires_two_close_samples_from_the_same_boot() {
        let sample = |boot: &str, timestamp| PressureSample {
            boot_id: Some(boot.into()),
            timestamp_epoch: timestamp,
            pressure: BTreeMap::from([(
                "io".into(),
                Some("some avg10=35.00\nfull avg10=12.00".into()),
            )]),
            vmstat: BTreeMap::new(),
        };
        assert!(
            pressure_evidence(&[sample("abc-def", 10), sample("aaa-bbb", 70)], "abcdef").is_empty()
        );
        assert!(
            pressure_evidence(&[sample("abc-def", 10), sample("abc-def", 300)], "abcdef")
                .is_empty()
        );
        assert!(
            pressure_evidence(&[sample("abc-def", 10), sample("abc-def", 70)], "abcdef")[0]
                .contains("io pressure")
        );
    }

    #[test]
    fn vm_counters_do_not_correlate_across_boots_or_after_reset() {
        let sample = |boot: &str, time, swap, oom| PressureSample {
            boot_id: Some(boot.into()),
            timestamp_epoch: time,
            pressure: BTreeMap::new(),
            vmstat: BTreeMap::from([
                ("pswpin".into(), swap),
                ("pswpout".into(), 0),
                ("oom_kill".into(), oom),
            ]),
        };
        let report = counter_evidence(
            &[
                sample("aaa", 1, 0, 1),
                sample("aaa", 61, 18000, 2),
                sample("bbb", 121, 70000, 9),
            ],
            "aaa",
        );
        assert!(report.iter().any(|line| line.contains("300 pages/s")));
        assert!(report.iter().any(|line| line.contains("increased by 1")));
        assert!(
            counter_evidence(
                &[sample("aaa", 1, 50000, 2), sample("aaa", 61, 20, 1)],
                "aaa"
            )
            .is_empty()
        );
    }

    #[test]
    fn battery_health_uses_capacity_only_when_design_capacity_is_present() {
        let root = tempfile::tempdir().unwrap();
        let battery = root.path().join("BAT0");
        fs::create_dir(&battery).unwrap();
        fs::write(battery.join("type"), "Battery\n").unwrap();
        fs::write(battery.join("charge_full"), "4500\n").unwrap();
        assert_eq!(
            power_supplies(root.path())[0]["full_vs_design_pct"],
            Value::Null
        );
        fs::write(battery.join("charge_full_design"), "5000\n").unwrap();
        assert_eq!(power_supplies(root.path())[0]["full_vs_design_pct"], 90);
    }

    #[test]
    fn diagnoses_kernel_evidence_without_labeling_boot_messages() {
        assert!(
            classify("Out of memory: Killed process 88")
                .unwrap()
                .0
                .contains("OOM")
        );
        assert!(
            classify("NVRM: Xid (PCI:0000:01:00): 79")
                .unwrap()
                .0
                .contains("GPU")
        );
        assert!(classify("nouveau 0000:01:00.0: DRM initialized").is_none());
        assert!(classify("i915 0000:00:02.0: vgaarb: VGA decodes changed").is_none());
        assert!(classify("i915 0000:00:02.0: GPU HANG").is_some());
    }

    #[test]
    fn requires_sustained_growth_and_does_not_merge_reused_process_ids() {
        let mut samples = (0..6)
            .map(|step| RssSample {
                boot_id: Some("boot".into()),
                timestamp_epoch: step * 60,
                largest_rss_processes: vec![Rss {
                    pid: 99,
                    start_ticks: 5,
                    name: "worker".into(),
                    bytes: (100 + step * 16) * 1024 * 1024,
                }],
            })
            .collect::<Vec<_>>();
        assert!(growing_rss(&samples, "boot")[0].contains("80 MiB"));
        samples[3].largest_rss_processes[0].start_ticks = 10;
        assert!(growing_rss(&samples, "boot").is_empty());
        assert!(growing_rss(&samples, "different boot").is_empty());
    }
}

/// Ringkasan SMART NVMe dari `udisks2` (D-Bus sistem, hanya properti yang di-cache; tidak memicu SmartUpdate).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct NvmeSmart {
    pub drive: String,
    pub updated: u64,
    pub critical_warning: Vec<String>,
    pub power_on_hours: u64,
    pub temperature_c: i64,
    pub selftest: String,
}

pub fn parse_nvme_smart(drive: &str, json: &str) -> Option<NvmeSmart> {
    let value: Value = serde_json::from_str(json).ok()?;
    let data = value["data"].get(0)?;
    let field = |name: &str| data[name]["data"].clone();
    // udisks2 melaporkan suhu dalam kelvin; 0 berarti belum pernah diperbarui.
    let kelvin = field("SmartTemperature").as_i64().filter(|k| *k > 0)?;
    Some(NvmeSmart {
        drive: host::safe(drive),
        updated: field("SmartUpdated").as_u64()?,
        critical_warning: field("SmartCriticalWarning")
            .as_array()?
            .iter()
            .filter_map(|w| w.as_str().map(host::safe))
            .collect(),
        power_on_hours: field("SmartPowerOnHours").as_u64()?,
        temperature_c: kelvin - 273,
        selftest: host::safe(field("SmartSelftestStatus").as_str()?),
    })
}

pub fn nvme_smart() -> anyhow::Result<Vec<NvmeSmart>> {
    let tree = host::text(
        "/usr/bin/busctl",
        &["--system", "tree", "org.freedesktop.UDisks2"],
        5,
    )?;
    let mut found = Vec::new();
    for path in tree
        .split_whitespace()
        .filter(|word| word.starts_with("/org/freedesktop/UDisks2/drives/"))
        .take(8)
    {
        if path
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'/' || b == b'_'))
        {
            continue;
        }
        let Ok(json) = host::text(
            "/usr/bin/busctl",
            &[
                "--system",
                "--json=short",
                "call",
                "org.freedesktop.UDisks2",
                path,
                "org.freedesktop.DBus.Properties",
                "GetAll",
                "s",
                "org.freedesktop.UDisks2.NVMe.Controller",
            ],
            5,
        ) else {
            continue;
        };
        if let Some(smart) = parse_nvme_smart(path.rsplit('/').next().unwrap_or(path), &json) {
            found.push(smart);
        }
    }
    if found.is_empty() {
        anyhow::bail!(
            "udisks2 tidak melaporkan SMART NVMe (belum ada pembaruan, tidak ada drive NVMe, atau akses ditolak)"
        );
    }
    Ok(found)
}

#[cfg(test)]
mod smart_tests {
    use super::*;

    #[test]
    fn parses_cached_udisks_nvme_properties_and_rejects_never_updated_data() {
        let json = r#"{"type":"a{sv}","data":[{"SmartUpdated":{"type":"t","data":1796587332},
            "SmartCriticalWarning":{"type":"as","data":["temperature"]},"SmartPowerOnHours":{"type":"t","data":3836},
            "SmartTemperature":{"type":"q","data":319},"SmartSelftestStatus":{"type":"s","data":"success"}}]}"#;
        let smart = parse_nvme_smart("D", json).unwrap();
        assert_eq!((smart.temperature_c, smart.power_on_hours), (46, 3836));
        assert_eq!(smart.critical_warning, ["temperature"]);
        assert!(parse_nvme_smart("D", &json.replace("319", "0")).is_none());
        assert!(parse_nvme_smart("D", "{}").is_none());
    }
}
