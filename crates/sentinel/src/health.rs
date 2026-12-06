use crate::host;
use serde_json::{Value, json};
use std::{fs, path::Path};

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
    })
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
    let entries = host::journal(&["--dmesg", "--boot", boot])?;
    let mut lines = vec![format!(
        "Boot {boot}: {} visible kernel records (up to 350; gaps possible).",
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
            && ["fault", "timeout", "hang", "reset"]
                .iter()
                .any(|term| text.contains(term)))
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
    }
}
