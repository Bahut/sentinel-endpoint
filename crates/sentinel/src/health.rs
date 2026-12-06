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
    let report = diagnose(true)
        .unwrap_or_else(|error| vec![format!("Previous boot evidence unavailable: {error}")]);
    host::record(
        state,
        "events.jsonl",
        json!({
            "category": "previous_boot_report", "timestamp_epoch": host::now(), "evidence": report,
        }),
    )?;
    let mut temporary = tempfile::NamedTempFile::new_in(state)?;
    temporary.write_all(boot.as_bytes())?;
    temporary.persist(&marker)?;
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
        "largest_rss_processes": rss_sample(),
    })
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
    let history = match host::history(state, "telemetry.jsonl") {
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
    ])?;
    let mut lines = vec![format!(
        "Boot {boot}: {} visible candidate kernel records (up to 350 matches; gaps possible).",
        entries.len()
    )];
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
    if lines.len() == 1 {
        lines.push(
            "No matching evidence in this sample; a freeze or another cause remains possible."
                .into(),
        );
    }
    Ok(lines)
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
