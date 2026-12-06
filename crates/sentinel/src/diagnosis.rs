//! Diagnostik freeze/crash berbasis bukti. Aturan hanya membaca telemetri dan jurnal nyata;
//! data yang tidak ada dilaporkan sebagai keterbatasan, bukan dijadikan bukti.
use crate::{health, host};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const JOURNAL_PREFIX: &str = "SENTINEL_TELEMETRY ";

#[derive(Clone, Debug, Default)]
pub struct Disk {
    pub read: u64,
    pub written: u64,
    pub io_ms: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Battery {
    pub capacity: Option<i64>,
    pub status: Option<String>,
    pub health: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct Sample {
    pub ts: u64,
    pub boot: String,
    pub busy: u64,
    pub total: u64,
    pub load1: Option<f64>,
    pub ncpu: u64,
    pub memory: Option<(u64, u64)>,
    pub swap: Option<(u64, u64)>,
    pub psi: BTreeMap<String, (Option<f64>, Option<f64>)>,
    pub swap_pages: Option<u64>,
    pub oom: Option<u64>,
    pub temp_mc: Option<i64>,
    pub gpu_mhz: Option<u64>,
    pub gpu_rc6_ms: Option<u64>,
    pub cpu_package_mc: Option<i64>,
    pub nvme_composite_mc: Option<i64>,
    pub blocked: Vec<(u64, String)>,
    pub disks: BTreeMap<String, Disk>,
    pub battery: Option<Battery>,
    pub ac_online: Option<bool>,
    pub rss: Vec<(String, u64)>,
    pub gpu_runtime: Option<String>,
}

fn psi(text: &str) -> (Option<f64>, Option<f64>) {
    let avg = |kind: &str| {
        text.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == kind)
                .then(|| fields.find_map(|f| f.strip_prefix("avg10=")?.parse::<f64>().ok()))
                .flatten()
                .filter(|value| (0.0..=100.0).contains(value))
        })
    };
    (avg("some"), avg("full"))
}

pub(crate) fn used_percent(values: Option<(u64, u64)>) -> Option<f64> {
    let (total, free) = values?;
    (total > 0 && free <= total).then(|| 100.0 * (total - free) as f64 / total as f64)
}

pub fn parse_sample(line: &str) -> Option<Sample> {
    let v: Value = serde_json::from_str(line).ok()?;
    let ts = v["timestamp_epoch"].as_u64()?;
    let mut s = Sample {
        ts,
        boot: v["boot_id"].as_str()?.replace('-', ""),
        ..Sample::default()
    };
    let cpu = v["cpu_ticks_since_boot"]
        .as_str()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        // guest and guest_nice are already included in user and nice.
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>();
    if let Ok(cpu) = cpu
        && cpu.len() >= 5
    {
        s.total = cpu
            .iter()
            .try_fold(0_u64, |sum, &tick| sum.checked_add(tick))
            .unwrap_or_default();
        s.busy = s.total.saturating_sub(cpu[3].saturating_add(cpu[4]));
    }
    s.load1 = v["load_average"]
        .as_str()
        .and_then(|l| l.split_whitespace().next()?.parse().ok())
        .filter(|value: &f64| value.is_finite() && *value >= 0.0);
    s.ncpu = v["cpu_count"].as_u64().unwrap_or(0);
    let mem = |key: &str| {
        v["memory"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .find_map(|line| {
                line.strip_prefix(key)?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
    };
    s.memory = mem("MemTotal:").zip(mem("MemAvailable:"));
    s.swap = mem("SwapTotal:").zip(mem("SwapFree:"));
    for (name, text) in v["pressure"].as_object().into_iter().flatten() {
        if let Some(text) = text.as_str() {
            s.psi.insert(name.clone(), psi(text));
        }
    }
    let vm = &v["vmstat"];
    s.swap_pages = vm["pswpin"]
        .as_u64()
        .zip(vm["pswpout"].as_u64())
        .and_then(|(a, b)| a.checked_add(b));
    s.oom = vm["oom_kill"].as_u64();
    s.temp_mc = v["thermal_zones"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|z| z["temperature_millidegrees_c"].as_i64())
        .max();
    s.gpu_mhz = v["intel_gpu"]["act_freq_mhz"].as_u64();
    s.gpu_rc6_ms = v["intel_gpu"]["rc6_residency_ms"].as_u64();
    s.cpu_package_mc = v["hwmon_temperatures"]["cpu_package"].as_i64();
    s.nvme_composite_mc = v["hwmon_temperatures"]["nvme_composite"].as_i64();
    s.blocked = v["blocked_processes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p["start_ticks"].as_u64()?, p["name"].as_str()?.to_owned())))
        .collect();
    for (name, d) in v["disks"].as_object().into_iter().flatten() {
        let (Some(read), Some(written), Some(io_ms)) = (
            d["sectors_read"].as_u64(),
            d["sectors_written"].as_u64(),
            d["io_ms"].as_u64(),
        ) else {
            continue;
        };
        s.disks.insert(
            name.clone(),
            Disk {
                read,
                written,
                io_ms,
            },
        );
    }
    for p in v["power_supplies"].as_array().into_iter().flatten() {
        match p["type"].as_str() {
            Some("Battery") => {
                s.battery = Some(Battery {
                    capacity: p["capacity_pct"].as_i64(),
                    status: p["status"].as_str().map(str::to_owned),
                    health: p["full_vs_design_pct"].as_i64(),
                })
            }
            Some("Mains") => s.ac_online = p["online"].as_i64().map(|n| n == 1),
            _ => {}
        }
    }
    s.rss = v["largest_rss_processes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p["name"].as_str()?.to_owned(), p["bytes"].as_u64()?)))
        .collect();
    s.gpu_runtime = v["nvidia_runtime"]
        .as_array()
        .and_then(|g| g.first())
        .and_then(|g| g["runtime_status"].as_str().map(str::to_owned));
    Some(s)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Rates {
    pub cpu: Option<f64>,
    pub swap_pps: Option<f64>,
    pub disk_busy: Option<f64>,
    pub disk_mbps: Option<f64>,
    pub gpu_busy: Option<f64>,
}

/// Laju antara dua sampel berurutan dalam boot yang sama; jeda di luar 1–180 s diabaikan.
pub fn rates(a: &Sample, b: &Sample) -> Option<Rates> {
    let dt = b.ts.checked_sub(a.ts).filter(|d| (1..=180).contains(d))?;
    if a.boot != b.boot {
        return None;
    }
    let cpu = b
        .total
        .checked_sub(a.total)
        .filter(|t| a.total > 0 && *t > 0)
        .zip(b.busy.checked_sub(a.busy))
        .map(|(t, busy)| (100.0 * busy as f64 / t as f64).min(100.0));
    let swap_pps = b
        .swap_pages
        .zip(a.swap_pages)
        .and_then(|(x, y)| x.checked_sub(y))
        .map(|d| d as f64 / dt as f64);
    let mut busy = None::<f64>;
    let mut sectors = 0u64;
    for (name, d) in &b.disks {
        if let Some(p) = a.disks.get(name)
            && let Some(ms) = d.io_ms.checked_sub(p.io_ms)
        {
            let pct = (ms as f64 / (dt as f64 * 10.0)).min(100.0);
            busy = Some(busy.map_or(pct, |m| m.max(pct)));
            sectors += d.read.saturating_sub(p.read) + d.written.saturating_sub(p.written);
        }
    }
    // RC6 = GPU tidur; waktu tidak-RC6 ≈ aktif. Penghitung yang mundur diabaikan.
    let gpu_busy = b
        .gpu_rc6_ms
        .zip(a.gpu_rc6_ms)
        .and_then(|(x, y)| x.checked_sub(y))
        .map(|d| (100.0 - d as f64 / (dt as f64 * 10.0)).clamp(0.0, 100.0));
    Some(Rates {
        gpu_busy,
        cpu,
        swap_pps,
        disk_busy: busy,
        disk_mbps: busy.map(|_| sectors as f64 * 512.0 / 1e6 / dt as f64),
    })
}

pub fn series(samples: &[Sample]) -> Vec<Rates> {
    samples
        .windows(2)
        .filter_map(|w| rates(&w[0], &w[1]))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Oom,
    Gpu,
    Storage,
    Hung,
    Thermal,
    Panic,
    Coredump(String),
}

#[derive(Clone, Debug)]
pub struct Event {
    pub kind: Kind,
    pub ts: u64,
    pub text: String,
}

pub fn classify_kernel(message: &str) -> Option<Kind> {
    let t = message.to_ascii_lowercase();
    let words = |list: &[&str]| {
        t.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| list.contains(&w))
    };
    if [
        "kernel panic",
        "oops:",
        "soft lockup",
        "hard lockup",
        "machine check",
        "mce: ",
    ]
    .iter()
    .any(|p| t.contains(p))
        || t.starts_with("bug:")
    {
        Some(Kind::Panic)
    } else if t.contains("out of memory") || t.contains("oom-kill:") || t.contains("oom_reaper") {
        Some(Kind::Oom)
    } else if t.contains("nvrm: xid")
        || t.contains("gpu hang")
        || ((t.contains("nouveau") || t.contains("i915") || t.contains("amdgpu"))
            && words(&["fault", "timeout", "hang", "reset", "lockup"]))
    {
        Some(Kind::Gpu)
    } else if t.contains("i/o error")
        || t.contains("blk_update_request")
        || t.contains("critical medium error")
        || t.contains("failed command")
        || t.contains("exception emask")
        || ((t.contains("ext4-fs") || t.contains("btrfs") || t.contains("xfs"))
            && t.contains("error"))
        || (t.contains("nvme") && words(&["timeout", "reset", "abort", "error"]))
    {
        Some(Kind::Storage)
    } else if t.contains("blocked for more than") || t.contains("hung task") {
        Some(Kind::Hung)
    } else if t.contains("critical temperature")
        || t.contains("thermal shutdown")
        || (t.contains("throttl") && (t.contains("temperature") || t.contains("thermal")))
    {
        Some(Kind::Thermal)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct Hypothesis {
    pub cause: &'static str,
    pub score: u32,
    pub direct: bool,
    pub evidence: Vec<String>,
    pub actions: &'static [&'static str],
}

struct Ranker(BTreeMap<&'static str, Hypothesis>);

impl Ranker {
    fn add(
        &mut self,
        cause: &'static str,
        score: u32,
        direct: bool,
        evidence: String,
        actions: &'static [&'static str],
    ) {
        let h = self.0.entry(cause).or_insert(Hypothesis {
            cause,
            score: 0,
            direct: false,
            evidence: Vec::new(),
            actions,
        });
        h.score += score;
        h.direct |= direct;
        if h.evidence.len() < 6 {
            h.evidence.push(evidence);
        }
    }
}

const A_MEM: &[&str] = &[
    "Tutup aplikasi/tab yang paling banyak memakai RAM (lihat proses relevan).",
    "Pertimbangkan menambah RAM/zram atau membatasi layanan dengan MemoryMax; jangan matikan proses sistem.",
];
const A_CPU: &[&str] =
    &["Identifikasi proses dengan CPU tinggi berkelanjutan; periksa pembatasan daya/termal."];
const A_SWAP: &[&str] = &["Periksa tekanan memori; kurangi beban kerja atau naikkan RAM/zram."];
const A_IO: &[&str] =
    &["Periksa SMART/NVMe (`smartctl -a`), ruang disk, dan proses I/O berat (`iotop`)."];
const A_STORAGE: &[&str] =
    &["Cadangkan data segera; jalankan `smartctl -a` dan periksa kabel/firmware."];
const A_HEAT: &[&str] = &[
    "Bersihkan ventilasi/kipas, periksa pasta termal, dan hindari beban berat di permukaan lunak.",
];
const A_GPU: &[&str] =
    &["Catat versi kernel/driver; uji kernel lain. Jangan ganti driver tanpa keputusan Anda."];
const A_PANIC: &[&str] = &[
    "Simpan jurnal boot ini (`journalctl -b -1`); periksa RAM (memtest) dan pembaruan kernel/firmware.",
];
const A_HYPR: &[&str] = &[
    "Periksa `coredumpctl info Hyprland` dan laporan crash Hyprland; laporkan ke upstream bila berulang.",
];
const A_POWER: &[&str] = &[
    "Periksa adaptor daya/baterai; kalibrasi atau ganti baterai bila kapasitas penuh sangat turun.",
];
const A_HUNG: &[&str] =
    &["Lihat proses D-state dan jurnal task hung; periksa disk/NFS/driver yang terkait."];
const A_SHUT: &[&str] = &[
    "Bandingkan dengan penanda daya/baterai; aktifkan jurnal persisten untuk boot berikutnya (sudah aktif bila log boot lama ada).",
];

fn run_len(values: impl Iterator<Item = bool>) -> usize {
    let (mut best, mut cur) = (0, 0);
    for v in values {
        cur = if v { cur + 1 } else { 0 };
        best = best.max(cur);
    }
    best
}

pub struct Context {
    pub samples: Vec<Sample>,
    pub events: Vec<Event>,
    /// Some(true) bila penanda shutdown teratur ada; None bila tidak diketahui/boot berjalan.
    pub orderly_shutdown: Option<bool>,
}

pub fn rank(ctx: &Context) -> Vec<Hypothesis> {
    let mut r = Ranker(BTreeMap::new());
    let skip = ctx.samples.len().saturating_sub(30);
    let window = &ctx.samples[skip..];
    let rt = series(window);
    let psi_max = |name: &str, full: bool| {
        window
            .iter()
            .filter_map(|s| s.psi.get(name))
            .filter_map(|p| if full { p.1 } else { p.0 })
            .reduce(f64::max)
    };
    let run = run_len(rt.iter().map(|x| x.cpu.is_some_and(|c| c >= 95.0)));
    if run >= 3 {
        r.add(
            "Saturasi CPU",
            3 + u32::from(run >= 10),
            false,
            format!("CPU ≥95% pada {run} interval berurutan (telemetri)."),
            A_CPU,
        );
    }
    if let Some((load, ncpu)) = window
        .last()
        .and_then(|s| Some((s.load1?, s.ncpu)))
        .filter(|(load, ncpu)| *ncpu > 0 && *load / *ncpu as f64 >= 1.5)
    {
        r.add(
            "Saturasi CPU",
            2,
            false,
            format!("Beban {load:.1} pada {ncpu} CPU logis."),
            A_CPU,
        );
    }
    if let Some(cpu_psi) = psi_max("cpu", false).filter(|p| *p >= 50.0) {
        r.add(
            "Saturasi CPU",
            2,
            false,
            format!("PSI CPU some avg10 hingga {cpu_psi:.0}%."),
            A_CPU,
        );
    }
    if let Some(ram) = window
        .last()
        .and_then(|s| used_percent(s.memory))
        .filter(|p| *p > 92.0)
    {
        r.add(
            "Kehabisan/tekanan memori",
            3,
            false,
            format!(
                "RAM tersedia hanya {:.1}% pada sampel terakhir.",
                100.0 - ram
            ),
            A_MEM,
        );
    }
    let mem_some = psi_max("memory", false);
    let mem_full = psi_max("memory", true);
    if mem_full.is_some_and(|p| p >= 5.0) || mem_some.is_some_and(|p| p >= 20.0) {
        r.add(
            "Kehabisan/tekanan memori",
            3,
            false,
            format!(
                "PSI memori: some {}, full {} (avg10 maks).",
                percent(mem_some),
                percent(mem_full)
            ),
            A_MEM,
        );
    }
    if let (Some(a), Some(b)) = (
        window.first().and_then(|s| s.oom),
        window.last().and_then(|s| s.oom),
    ) && b > a
    {
        r.add(
            "Kehabisan/tekanan memori",
            8,
            true,
            format!(
                "Penghitung oom_kill naik {} kali pada jendela telemetri.",
                b - a
            ),
            A_MEM,
        );
    }
    let swap_peak = rt.iter().filter_map(|x| x.swap_pps).fold(0.0, f64::max);
    if swap_peak >= 256.0 {
        r.add(
            "Swapping berlebihan",
            3 + u32::from(swap_peak >= 2048.0) * 2,
            false,
            format!("Aktivitas swap puncak {swap_peak:.0} halaman/s."),
            A_SWAP,
        );
    }
    if let Some(swap) = window
        .last()
        .and_then(|s| used_percent(s.swap))
        .filter(|p| *p >= 80.0)
    {
        r.add(
            "Swapping berlebihan",
            2,
            false,
            format!("Swap terpakai {swap:.0}%."),
            A_SWAP,
        );
    }
    let busy_run = run_len(rt.iter().map(|x| x.disk_busy.is_some_and(|b| b >= 90.0)));
    if busy_run >= 3 {
        r.add(
            "Hambatan I/O disk",
            3,
            false,
            format!("Disk sibuk ≥90% pada {busy_run} interval berurutan."),
            A_IO,
        );
    }
    if let Some(io_psi) = psi_max("io", true).filter(|p| *p >= 10.0) {
        r.add(
            "Hambatan I/O disk",
            3,
            false,
            format!("PSI I/O full avg10 hingga {io_psi:.0}%."),
            A_IO,
        );
    }
    let mut seen: BTreeMap<(u64, &str), usize> = BTreeMap::new();
    for s in window {
        for (start, name) in &s.blocked {
            *seen.entry((*start, name.as_str())).or_default() += 1;
        }
    }
    if let Some(((_, name), n)) = seen
        .iter()
        .filter(|(_, n)| **n >= 3)
        .max_by_key(|(_, n)| **n)
    {
        r.add(
            "Proses tidak responsif (D-state)",
            4,
            false,
            format!("Proses {name} berada di D-state pada {n} sampel."),
            A_HUNG,
        );
    }
    let heat = window.iter().filter_map(|s| s.temp_mc).max();
    if let Some(t) = heat.filter(|t| *t >= 85_000) {
        r.add(
            "Suhu tinggi / thermal",
            if t >= 95_000 { 4 } else { 2 },
            false,
            format!(
                "Zona termal tertinggi {:.1} °C (telemetri; zona belum tentu CPU atau GPU).",
                t as f64 / 1000.0
            ),
            A_HEAT,
        );
    }
    if let Some(b) = window
        .last()
        .and_then(|s| s.battery.as_ref().map(|b| (b, s.ac_online)))
    {
        let (bat, ac) = b;
        if bat.capacity.is_some_and(|c| c <= 5)
            && bat.status.as_deref() == Some("Discharging")
            && ac != Some(true)
        {
            r.add(
                "Daya/baterai",
                5,
                false,
                format!(
                    "Baterai {}% dan discharging tanpa AC pada sampel terakhir.",
                    bat.capacity.unwrap_or(0)
                ),
                A_POWER,
            );
        }
        if bat.health.is_some_and(|h| h < 60) {
            r.add(
                "Daya/baterai",
                1,
                false,
                format!(
                    "Kapasitas penuh baterai hanya {}% dari desain.",
                    bat.health.unwrap_or(0)
                ),
                A_POWER,
            );
        }
    }
    for e in &ctx.events {
        let (cause, score, actions): (&'static str, u32, &'static [&'static str]) = match &e.kind {
            Kind::Oom => ("Kehabisan/tekanan memori", 10, A_MEM),
            Kind::Gpu => ("Error driver GPU", 6, A_GPU),
            Kind::Storage => ("Error penyimpanan", 6, A_STORAGE),
            Kind::Hung => ("Proses tidak responsif (D-state)", 5, A_HUNG),
            Kind::Thermal => ("Suhu tinggi / thermal", 6, A_HEAT),
            Kind::Panic => ("Indikator kernel panic/lockup", 10, A_PANIC),
            Kind::Coredump(name) if name.eq_ignore_ascii_case("hyprland") => {
                ("Crash Hyprland", 8, A_HYPR)
            }
            Kind::Coredump(_) => continue,
        };
        r.add(
            cause,
            score,
            true,
            format!("{} — {}", iso(e.ts), e.text),
            actions,
        );
    }
    if ctx.orderly_shutdown == Some(false) {
        r.add(
            "Shutdown tidak normal",
            3,
            false,
            "Tidak ada penanda shutdown teratur pada jurnal boot sebelumnya.".into(),
            A_SHUT,
        );
    }
    let mut ranked: Vec<_> = r.0.into_values().collect();
    ranked.sort_by(|a, b| b.score.cmp(&a.score).then(a.cause.cmp(b.cause)));
    ranked
}

pub fn label(h: &Hypothesis) -> String {
    let basis = if h.direct {
        "bukti langsung di log"
    } else {
        "korelasi telemetri"
    };
    let level = match h.score {
        10.. => "tinggi",
        5..=9 => "sedang",
        _ => "rendah",
    };
    format!("keyakinan {level}, {basis}")
}

/// Waktu UTC `YYYY-MM-DD HH:MM:SS` tanpa dependensi tambahan.
pub fn iso(ts: u64) -> String {
    let (days, rem) = (ts / 86_400, ts % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub struct Header {
    pub title: String,
    pub incident_ts: Option<u64>,
    pub sources: Vec<String>,
    pub missing: Vec<String>,
}

fn percent(value: Option<f64>) -> String {
    value.map_or("n/a".into(), |p| format!("{p:.0}%"))
}

fn device_temperatures(sample: &Sample) -> String {
    let temp = |value: Option<i64>| {
        value.map_or("n/a".into(), |mc| format!("{:.1} °C", mc as f64 / 1000.0))
    };
    format!(
        "Suhu hwmon (maks): paket CPU {} | komposit NVMe {}",
        temp(sample.cpu_package_mc),
        temp(sample.nvme_composite_mc),
    )
}

pub fn render(head: &Header, ctx: &Context) -> Vec<String> {
    let mut out = vec![format!("=== {} ===", head.title)];
    out.push(match head.incident_ts {
        Some(ts) => format!("Waktu insiden (akhir data boot): {} (epoch {ts})", iso(ts)),
        None => "Waktu insiden: tidak diketahui".into(),
    });
    out.extend(head.sources.iter().map(|s| format!("Sumber: {s}")));
    out.push("Pengukuran sampel terakhir:".into());
    match ctx.samples.last() {
        Some(s) => {
            let last = series(&ctx.samples[ctx.samples.len().saturating_sub(2)..]).pop();
            out.push(format!(
                "  waktu {} | CPU {} | beban {} | RAM terpakai {} | swap terpakai {} | disk sibuk {} | suhu maks {}",
                iso(s.ts),
                last.and_then(|r| r.cpu).map_or("n/a".into(), |c| format!("{c:.0}%")),
                s.load1.map_or("n/a".into(), |p| format!("{p:.2}")),
                percent(used_percent(s.memory)),
                percent(used_percent(s.swap)),
                last.and_then(|r| r.disk_busy).map_or("n/a".into(), |b| format!("{b:.0}%")),
                s.temp_mc.map_or("n/a".into(), |t| format!("{:.1} °C", t as f64 / 1000.0)),
            ));
            out.push(format!("  {}", device_temperatures(s)));
            out.push(format!(
                "  PSI avg10: cpu {} | mem some {}/full {} | io some {}/full {} | GPU: runtime {} (utilisasi/VRAM/suhu GPU tidak tersedia pada driver ini)",
                percent(s.psi.get("cpu").and_then(|p| p.0)),
                percent(s.psi.get("memory").and_then(|p| p.0)),
                percent(s.psi.get("memory").and_then(|p| p.1)),
                percent(s.psi.get("io").and_then(|p| p.0)),
                percent(s.psi.get("io").and_then(|p| p.1)),
                s.gpu_runtime.as_deref().unwrap_or("tidak tersedia"),
            ));
            if let Some(b) = &s.battery {
                out.push(format!(
                    "  baterai {}% ({}), kapasitas penuh {} dari desain, AC {}",
                    b.capacity.map_or("n/a".into(), |c| c.to_string()),
                    b.status.as_deref().unwrap_or("n/a"),
                    b.health.map_or("n/a".into(), |h| format!("{h}%")),
                    s.ac_online
                        .map_or("n/a", |a| if a { "tersambung" } else { "tidak" }),
                ));
            }
            let procs = s
                .rss
                .iter()
                .take(5)
                .map(|(n, b)| format!("{n} {} MiB", b / 1_048_576))
                .collect::<Vec<_>>();
            if !procs.is_empty() {
                out.push(format!(
                    "Proses relevan (RSS terbesar): {}",
                    procs.join(", ")
                ));
            }
            if !s.blocked.is_empty() {
                out.push(format!(
                    "Proses D-state saat itu: {}",
                    s.blocked
                        .iter()
                        .map(|(_, n)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        None => out.push("  tidak ada sampel telemetri untuk boot ini".into()),
    }
    let crashed: BTreeSet<&str> = ctx
        .events
        .iter()
        .filter_map(|e| match &e.kind {
            Kind::Coredump(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    if !crashed.is_empty() {
        out.push(format!(
            "Proses yang mengalami core dump: {}",
            crashed.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    out.push("Bukti kernel/jurnal:".into());
    if ctx.events.is_empty() {
        out.push("  tidak ada peristiwa yang cocok dalam sampel jurnal".into());
    }
    for e in ctx.events.iter().take(15) {
        out.push(format!("  {} | {}", iso(e.ts), e.text));
    }
    let ranked = rank(ctx);
    out.push("Kemungkinan penyebab (urut berdasarkan bukti; bukan kepastian):".into());
    if ranked.is_empty() {
        out.push("  tidak ada pola yang melewati ambang; penyebab tetap tidak diketahui.".into());
    }
    for (i, h) in ranked.iter().enumerate() {
        out.push(format!(
            "  {}. {} — {} (skor {})",
            i + 1,
            h.cause,
            label(h),
            h.score
        ));
        out.extend(h.evidence.iter().map(|e| format!("       • {e}")));
    }
    out.push("Tindakan yang disarankan (tidak ada yang dijalankan otomatis):".into());
    let mut seen = BTreeSet::new();
    for a in ranked.iter().flat_map(|h| h.actions.iter()) {
        if seen.insert(*a) {
            out.push(format!("  - {a}"));
        }
    }
    out.push("Informasi hilang dan keterbatasan:".into());
    out.extend(head.missing.iter().map(|m| format!("  - {m}")));
    out.push(
        "  - Peristiwa log adalah bukti kejadian, bukan bukti bahwa ia penyebab freeze.".into(),
    );
    out.push("  - Tidak adanya bukti bukan bukti tidak adanya masalah.".into());
    out
}

// ---------- Pengambilan data nyata ----------

fn boots() -> Vec<(i64, String, u64, u64)> {
    let Ok(text) = host::text(
        "/usr/bin/journalctl",
        &["--list-boots", "--no-pager", "--output=json"],
        8,
    ) else {
        return Vec::new();
    };
    let list: Vec<Value> = serde_json::from_str(&text).unwrap_or_default();
    list.iter()
        .filter_map(|b| {
            Some((
                b["index"].as_i64()?,
                b["boot_id"].as_str()?.to_owned(),
                b["first_entry"].as_u64()? / 1_000_000,
                b["last_entry"].as_u64()? / 1_000_000,
            ))
        })
        .collect()
}

pub fn journal_samples(index: &str) -> Result<Vec<Sample>, String> {
    journal_samples_limited(index, 3000)
}

pub(crate) fn journal_samples_limited(index: &str, limit: usize) -> Result<Vec<Sample>, String> {
    let text = host::text(
        "/usr/bin/journalctl",
        &[
            "--boot",
            index,
            "-u",
            "sentinel-system.service",
            "-o",
            "cat",
            "--no-pager",
            &format!("--lines={limit}"),
        ],
        10,
    )
    .map_err(|e| e.to_string())?;
    Ok(text
        .lines()
        .filter_map(|l| l.strip_prefix(JOURNAL_PREFIX).and_then(parse_sample))
        .collect())
}

pub(crate) fn merge(mut a: Vec<Sample>, boot: &str) -> Vec<Sample> {
    a.retain(|s| s.boot == boot);
    a.sort_by_key(|s| s.ts);
    a.dedup_by_key(|s| s.ts);
    a
}

fn journal_events(index: &str, head: &mut Header) -> Vec<Event> {
    let mut events = Vec::new();
    let pattern = "--grep=(?i)out of memory|oom-kill:|oom_reaper|nvrm: xid|nouveau|i915|amdgpu|i/o error|blk_update_request|critical medium error|failed command|exception emask|ext4-fs|btrfs|xfs|nvme|blocked for more than|hung task|throttl|critical temperature|thermal shutdown|kernel panic|bug:|oops:|soft lockup|hard lockup|machine check|mce: ";
    match host::journal(&["--dmesg", "--boot", index, pattern]) {
        Ok(list) => {
            if list.len() >= 350 {
                head.missing.push("Jurnal kernel dibatasi 350 baris yang cocok; peristiwa lama mungkin tidak tampil.".into());
            }
            for entry in &list {
                if let Some(msg) = entry.message.as_str()
                    && let Some(kind) = classify_kernel(msg)
                {
                    events.push(Event {
                        kind,
                        ts: entry.timestamp.parse::<u64>().unwrap_or(0) / 1_000_000,
                        text: host::safe(msg),
                    });
                }
            }
        }
        Err(e) => head
            .missing
            .push(format!("Jurnal kernel tidak dapat dibaca: {e}")),
    }
    match host::journal(&[
        "--boot",
        index,
        "SYSLOG_IDENTIFIER=systemd-coredump",
        "--grep=dumped core",
    ]) {
        Ok(list) => {
            for entry in &list {
                let Some(msg) = entry.message.as_str() else {
                    continue;
                };
                let name = msg
                    .split_once('(')
                    .and_then(|(_, r)| r.split_once(')'))
                    .map(|(n, _)| n.to_owned());
                if let Some(name) = name {
                    events.push(Event {
                        kind: Kind::Coredump(name),
                        ts: entry.timestamp.parse::<u64>().unwrap_or(0) / 1_000_000,
                        text: host::safe(msg),
                    });
                }
            }
        }
        Err(e) => head
            .missing
            .push(format!("Core dump tidak dapat dibaca: {e}")),
    }
    events.sort_by_key(|e| e.ts);
    events
}

fn hyprland_reports(first: u64, last: u64) -> Vec<Event> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    let dir = Path::new(&home).join(".cache/hyprland");
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("hyprlandCrashReport")
        })
        .filter_map(|e| {
            let m = e
                .metadata()
                .ok()?
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_secs();
            (first <= m && m <= last + 60).then(|| Event {
                kind: Kind::Coredump("Hyprland".into()),
                ts: m,
                text: format!(
                    "laporan crash Hyprland: {}",
                    host::safe(&e.file_name().to_string_lossy())
                ),
            })
        })
        .collect()
}

pub fn report(state: &Path, previous: bool) -> Vec<String> {
    let index = if previous { "-1" } else { "0" };
    let list = boots();
    let target = list
        .iter()
        .find(|b| b.0 == if previous { -1 } else { 0 })
        .cloned();
    let mut head = Header {
        title: if previous {
            "Analisis boot sebelumnya".into()
        } else {
            "Analisis boot saat ini".into()
        },
        incident_ts: None,
        sources: Vec::new(),
        missing: Vec::new(),
    };
    let Some((_, boot_id, first, last)) = target else {
        head.missing.push(
            "Boot target tidak ada di jurnal (jurnal persisten mungkin tidak menyimpannya).".into(),
        );
        return render(
            &head,
            &Context {
                samples: Vec::new(),
                events: Vec::new(),
                orderly_shutdown: None,
            },
        );
    };
    head.incident_ts = Some(last);
    let mut samples = host::history_tail(state, "telemetry.jsonl", 3000)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| parse_sample(l))
        .collect::<Vec<_>>();
    let user_n = samples.iter().filter(|s| s.boot == boot_id).count();
    let system = journal_samples(index);
    let system_n = match system {
        Ok(v) => {
            let n = v.iter().filter(|s| s.boot == boot_id).count();
            samples.extend(v);
            n
        }
        Err(e) => {
            head.missing.push(format!(
                "Telemetri sampler sistem dari jurnal tidak dapat dibaca: {e}"
            ));
            0
        }
    };
    let samples = merge(samples, &boot_id);
    head.sources.push(format!(
        "{} sampel telemetri (kolektor sesi {user_n}, timer sistem via jurnal {system_n}); rentang {}",
        samples.len(),
        match (samples.first(), samples.last()) {
            (Some(a), Some(b)) => format!("{} – {}", iso(a.ts), iso(b.ts)),
            _ => "kosong".into(),
        }
    ));
    if system_n == 0 {
        head.missing.push("Tidak ada sampel dari timer sistem (belum terpasang atau tidak berjalan pada boot ini); periode tanpa sesi desktop tidak terpantau.".into());
    }
    if let Some(s) = samples.last() {
        let gap = last.saturating_sub(s.ts);
        if gap > 180 {
            head.missing.push(format!("Sampel telemetri terakhir {gap} s sebelum akhir jurnal; kondisi akhir tidak terukur."));
        }
    } else {
        head.missing.push(
            "Tidak ada telemetri untuk boot ini; hanya bukti jurnal yang dapat dipakai.".into(),
        );
    }
    head.missing.push("Utilisasi, VRAM, dan suhu GPU tidak tersedia pada driver nouveau; overheating GPU tidak dapat dinilai.".into());
    let smart = health::nvme_smart();
    match &smart {
        Ok(list) => {
            for d in list {
                head.sources.push(format!(
                    "SMART NVMe {} (udisks2, tersimpan; diperbarui {}): peringatan kritis {}; {} jam hidup; {} °C; self-test {}",
                    d.drive, iso(d.updated),
                    if d.critical_warning.is_empty() { "tidak ada".into() } else { d.critical_warning.join(",") },
                    d.power_on_hours, d.temperature_c, d.selftest));
            }
            head.missing.push("SMART NVMe hanya mencakup ringkasan controller (tanpa persentase keausan atau log error); nilai yang tersimpan dapat lebih lama dari insiden.".into());
        }
        Err(error) => head
            .missing
            .push(format!("Kesehatan SSD tidak diketahui: {error}")),
    }
    let mut events = journal_events(index, &mut head);
    if let Ok(list) = &smart {
        for d in list.iter().filter(|d| !d.critical_warning.is_empty()) {
            events.push(Event {
                kind: Kind::Storage,
                ts: d.updated,
                text: format!(
                    "SMART NVMe {} melaporkan peringatan kritis: {}",
                    d.drive,
                    d.critical_warning.join(",")
                ),
            });
        }
    }
    events.extend(hyprland_reports(first, last));
    events.sort_by_key(|e| e.ts);
    let orderly = if previous {
        match host::journal(&["--boot", "-1", "--lines=80", "_PID=1"]) {
            Ok(list) => Some(list.iter().any(|e| {
                e.message.as_str().is_some_and(|m| {
                    [
                        "Reached target System Shutdown",
                        "Reached target System Power Off",
                        "Reached target System Reboot",
                        "Shutting down.",
                    ]
                    .iter()
                    .any(|p| m.starts_with(p))
                })
            })),
            Err(e) => {
                head.missing.push(format!(
                    "Status shutdown boot sebelumnya tidak dapat dibaca: {e}"
                ));
                None
            }
        }
    } else {
        None
    };
    render(
        &head,
        &Context {
            samples,
            events,
            orderly_shutdown: orderly,
        },
    )
}

/// Deteksi ringan untuk kolektor: hanya telemetri boot berjalan, tanpa membuka jurnal.
pub fn live_incidents(
    state: &Path,
    recorded: &mut BTreeMap<&'static str, u64>,
) -> anyhow::Result<()> {
    let Some(boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|b| b.trim().replace('-', ""))
    else {
        return Ok(());
    };
    let samples = host::history_tail(state, "telemetry.jsonl", 30)?
        .iter()
        .filter_map(|l| parse_sample(l))
        .collect::<Vec<_>>();
    let ctx = Context {
        samples: merge(samples, &boot),
        events: Vec::new(),
        orderly_shutdown: None,
    };
    let now = host::now();
    for h in rank(&ctx).into_iter().filter(|h| h.score >= 5) {
        if recorded
            .get(h.cause)
            .is_some_and(|t| now.saturating_sub(*t) < 1800)
        {
            continue;
        }
        recorded.insert(h.cause, now);
        host::record(
            state,
            "events.jsonl",
            serde_json::json!({
                "category": "performance_incident", "timestamp_epoch": now, "cause": h.cause,
                "score": h.score, "basis": label(&h), "evidence": h.evidence,
            }),
        )?;
    }
    Ok(())
}

// ---------- Tampilan performa ----------

pub fn spark(values: &[f64], max: Option<f64>) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let top = max
        .unwrap_or_else(|| values.iter().copied().fold(0.0, f64::max))
        .max(f64::EPSILON);
    values
        .iter()
        .map(|v| BARS[((v / top).clamp(0.0, 1.0) * 7.0).round() as usize])
        .collect()
}

fn row(name: &str, values: &[f64], max: Option<f64>, unit: &str) -> String {
    if values.len() < 2 {
        return format!("{name:<12} data belum cukup (butuh ≥2 sampel)");
    }
    let hi = values.iter().copied().fold(f64::MIN, f64::max);
    let lo = values.iter().copied().fold(f64::MAX, f64::min);
    format!(
        "{name:<12} {} terakhir terukur {:.1}{unit} (min {lo:.1}, maks {hi:.1})",
        spark(values, max),
        values.last().copied().unwrap_or(0.0)
    )
}

pub fn performance(state: &Path) -> Vec<String> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|b| b.trim().replace('-', ""))
        .unwrap_or_default();
    let all = host::history_tail(state, "telemetry.jsonl", 3000).unwrap_or_default();
    let samples = merge(all.iter().filter_map(|l| parse_sample(l)).collect(), &boot);
    let samples = &samples[samples.len().saturating_sub(60)..];
    let mut out = vec![format!(
        "Riwayat dari {} sampel nyata (1 sampel ≈ 60 s) pada boot ini",
        samples.len()
    )];
    let rt = series(samples);
    out.push(row(
        "CPU %",
        &rt.iter().filter_map(|r| r.cpu).collect::<Vec<_>>(),
        Some(100.0),
        "%",
    ));
    out.push(row(
        "RAM %",
        &samples
            .iter()
            .filter_map(|s| used_percent(s.memory))
            .collect::<Vec<_>>(),
        Some(100.0),
        "%",
    ));
    out.push(row(
        "Swap hal/s",
        &rt.iter().filter_map(|r| r.swap_pps).collect::<Vec<_>>(),
        None,
        "",
    ));
    out.push(row(
        "Disk sibuk %",
        &rt.iter().filter_map(|r| r.disk_busy).collect::<Vec<_>>(),
        Some(100.0),
        "%",
    ));
    out.push(row(
        "Disk MB/s",
        &rt.iter().filter_map(|r| r.disk_mbps).collect::<Vec<_>>(),
        None,
        "",
    ));
    out.push(row(
        "Suhu maks",
        &samples
            .iter()
            .filter_map(|s| s.temp_mc.map(|t| t as f64 / 1000.0))
            .collect::<Vec<_>>(),
        Some(100.0),
        " °C",
    ));
    for (name, label, full) in [
        ("cpu", "PSI cpu", false),
        ("memory", "PSI mem full", true),
        ("io", "PSI io full", true),
    ] {
        out.push(row(
            label,
            &samples
                .iter()
                .filter_map(|s| s.psi.get(name).and_then(|p| if full { p.1 } else { p.0 }))
                .collect::<Vec<_>>(),
            Some(100.0),
            "%",
        ));
    }
    if let Some(s) = samples.last() {
        out.push(device_temperatures(s));
        out.push("Proses terbesar (RSS, sampel terakhir):".into());
        out.extend(
            s.rss
                .iter()
                .take(5)
                .map(|(n, b)| format!("  {n}: {} MiB", b / 1_048_576)),
        );
        if let Some(b) = &s.battery {
            out.push(format!(
                "Baterai: {}% ({}), kapasitas penuh {} dari desain",
                b.capacity.map_or("n/a".into(), |c| c.to_string()),
                b.status.as_deref().unwrap_or("n/a"),
                b.health.map_or("n/a".into(), |h| format!("{h}%"))
            ));
        }
        out.push(format!(
            "GPU: runtime {}; utilisasi/VRAM/suhu tidak tersedia pada driver nouveau",
            s.gpu_runtime.as_deref().unwrap_or("tidak tersedia")
        ));
    }
    out.extend(health::memory_diagnosis(state));
    out.push("Insiden performa terbaru:".into());
    let events = host::history_tail(state, "events.jsonl", 500).unwrap_or_default();
    let recent = events
        .iter()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["category"] == "performance_incident")
        .collect::<Vec<_>>();
    if recent.is_empty() {
        out.push("  tidak ada insiden performa tercatat".into());
    }
    for e in recent.iter().rev().take(8) {
        out.push(format!(
            "  {} | {} | {}",
            iso(e["timestamp_epoch"].as_u64().unwrap_or(0)),
            e["cause"].as_str().unwrap_or("?"),
            e["basis"].as_str().unwrap_or("")
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(
        ts: u64,
        boot: &str,
        cpu_busy: u64,
        io_ms: u64,
        avail: u64,
        swap: u64,
        temp: i64,
    ) -> String {
        let idle = 1000 * ts - cpu_busy;
        serde_json::json!({
            "timestamp_epoch": ts, "boot_id": boot,
            "cpu_ticks_since_boot": format!("cpu  {cpu_busy} 0 0 {idle} 0 0 0 0"),
            "load_average": "1.0 1.0 1.0 1/100 5", "cpu_count": 4,
            "memory": ["MemTotal: 1000 kB".to_string(), format!("MemAvailable: {avail} kB"), "SwapTotal: 1000 kB".to_string(), "SwapFree: 900 kB".to_string()],
            "pressure": {"cpu": "some avg10=1.00", "memory": "some avg10=0.00\nfull avg10=0.00", "io": "some avg10=0.00\nfull avg10=0.00"},
            "vmstat": {"pswpin": swap, "pswpout": 0, "oom_kill": 0},
            "thermal_zones": [{"temperature_millidegrees_c": temp}],
            "disks": {"nvme0n1": {"sectors_read": 0, "sectors_written": 0, "io_ms": io_ms}},
            "blocked_processes": [], "power_supplies": [], "largest_rss_processes": [],
        }).to_string()
    }

    fn samples(f: impl Fn(u64) -> String) -> Vec<Sample> {
        (0..8)
            .filter_map(|i| parse_sample(&f(1000 + i * 60)))
            .collect()
    }

    #[test]
    fn igpu_busy_comes_from_rc6_delta_and_ignores_resets_or_missing_data() {
        let with = |ts: u64, rc6: u64| {
            parse_sample(&line(ts, "boot", 10, 0, 500, 0, 50_000).replace("\"blocked_processes\"",
            &format!("\"intel_gpu\": {{\"act_freq_mhz\": 700, \"rc6_residency_ms\": {rc6}}}, \"blocked_processes\""))).unwrap()
        };
        let (a, b) = (with(1000, 1_000), with(1060, 1_000 + 45_000));
        assert_eq!(rates(&a, &b).unwrap().gpu_busy, Some(25.0));
        assert_eq!(a.gpu_mhz, Some(700));
        assert!(rates(&b, &a).is_none());
        let reset = with(1060, 10);
        assert_eq!(rates(&a, &reset).unwrap().gpu_busy, None);
        let none = parse_sample(&line(1060, "boot", 10, 0, 500, 0, 50_000)).unwrap();
        assert_eq!(rates(&a, &none).unwrap().gpu_busy, None);
    }

    #[test]
    fn partial_telemetry_retains_valid_psi_without_claiming_zero_or_low_ram() {
        let sample = parse_sample(
            r#"{
            "timestamp_epoch": 1000, "boot_id": "boot",
            "memory": ["MemTotal: 1000 kB", "SwapTotal: 100 kB", "SwapFree: 101 kB"],
            "pressure": {"memory": "some avg10=30.00"}
        }"#,
        )
        .unwrap();
        let ctx = Context {
            samples: vec![sample],
            events: vec![],
            orderly_shutdown: None,
        };
        let head = Header {
            title: "fixture".into(),
            incident_ts: None,
            sources: vec![],
            missing: vec![],
        };
        let report = render(&head, &ctx).join("\n");
        assert!(report.contains("RAM terpakai n/a | swap terpakai n/a"));
        assert!(report.contains("mem some 30%/full n/a"));
        assert!(report.contains("PSI memori: some 30%, full n/a"));
        assert!(!report.contains("RAM tersedia hanya"));
        let complete = parse_sample(&line(1060, "boot", 10, 0, 500, 0, 50_000)).unwrap();
        assert!(rates(&ctx.samples[0], &complete).unwrap().cpu.is_none());
    }

    #[test]
    fn classifier_requires_specific_kernel_wording() {
        assert_eq!(
            classify_kernel("Out of memory: Killed process 4"),
            Some(Kind::Oom)
        );
        assert_eq!(
            classify_kernel("nvme nvme0: I/O 5 timeout, aborting"),
            Some(Kind::Storage)
        );
        assert_eq!(
            classify_kernel("Kernel panic - not syncing"),
            Some(Kind::Panic)
        );
        assert_eq!(
            classify_kernel("i915 0000:00:02.0: [drm] GPU HANG: ecode 9"),
            Some(Kind::Gpu)
        );
        assert_eq!(
            classify_kernel("nouveau 0000:01:00.0: DRM initialized"),
            None
        );
        assert_eq!(
            classify_kernel("i915 0000:00:02.0: vgaarb: VGA decodes changed"),
            None
        );
        assert_eq!(
            classify_kernel("systemd[1]: Started Metadata1 service"),
            None
        );
    }

    #[test]
    fn saturated_cpu_ranks_as_telemetry_correlation_not_proof() {
        let s = samples(|t| line(t, "aa", (t - 1000) * 990, 0, 500, 0, 50_000));
        let ranked = rank(&Context {
            samples: s,
            events: vec![],
            orderly_shutdown: None,
        });
        assert_eq!(ranked[0].cause, "Saturasi CPU");
        assert!(!ranked[0].direct && label(&ranked[0]).contains("korelasi telemetri"));
    }

    #[test]
    fn kernel_oom_event_is_direct_evidence_and_outranks_telemetry() {
        let s = samples(|t| line(t, "aa", (t - 1000) * 400, 0, 20, 0, 50_000));
        let events = vec![Event {
            kind: Kind::Oom,
            ts: 1400,
            text: "Out of memory: Killed process 4".into(),
        }];
        let ranked = rank(&Context {
            samples: s,
            events,
            orderly_shutdown: Some(false),
        });
        assert_eq!(ranked[0].cause, "Kehabisan/tekanan memori");
        assert!(ranked[0].direct && label(&ranked[0]).contains("tinggi"));
        assert!(ranked.iter().any(|h| h.cause == "Shutdown tidak normal"));
    }

    #[test]
    fn nothing_is_inferred_from_healthy_or_missing_data() {
        let s = samples(|t| line(t, "aa", (t - 1000) * 10, 0, 800, 0, 50_000));
        assert!(
            rank(&Context {
                samples: s,
                events: vec![],
                orderly_shutdown: Some(true)
            })
            .is_empty()
        );
        assert!(
            rank(&Context {
                samples: vec![],
                events: vec![],
                orderly_shutdown: None
            })
            .is_empty()
        );
    }

    #[test]
    fn rates_ignore_gaps_boot_changes_and_counter_resets() {
        let a = parse_sample(&line(1000, "aa", 100, 500, 500, 100, 1)).unwrap();
        let far = parse_sample(&line(1900, "aa", 200, 600, 500, 200, 1)).unwrap();
        let other = parse_sample(&line(1060, "bb", 200, 600, 500, 200, 1)).unwrap();
        let reset = parse_sample(&line(1060, "aa", 200, 100, 500, 50, 1)).unwrap();
        assert!(rates(&a, &far).is_none() && rates(&a, &other).is_none());
        let r = rates(&a, &reset).unwrap();
        assert!(r.swap_pps.is_none() && r.disk_busy.is_none());
    }

    #[test]
    fn disk_saturation_needs_a_sustained_run() {
        let s = samples(|t| line(t, "aa", 0, (t - 1000) * 1000, 800, 0, 50_000));
        let ranked = rank(&Context {
            samples: s,
            events: vec![],
            orderly_shutdown: None,
        });
        assert!(ranked.iter().any(|h| h.cause == "Hambatan I/O disk"));
    }

    #[test]
    fn torn_telemetry_lines_are_skipped_and_sparklines_scale() {
        assert!(parse_sample("{\"timestamp_epoch\": 5, \"boot_i").is_none());
        assert_eq!(spark(&[0.0, 50.0, 100.0], Some(100.0)), "▁▅█");
        assert_eq!(iso(1_796_549_419), "2026-12-06 09:30:19 UTC");
    }

    #[test]
    fn disk_stats_keep_whole_disks_only() {
        let text = " 259 0 nvme0n1 10 0 80 5 20 0 160 9 1 40 14\n 259 1 nvme0n1p1 10 0 80 5 20 0 160 9 0 40 14\n   8 0 sda 1 0 8 1 1 0 8 1 0 2 2\n   7 0 loop0 1 0 8 1 1 0 8 1 0 2 2";
        let v = health::disk_stats(text);
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["nvme0n1", "sda"]);
        assert_eq!(v["nvme0n1"]["io_ms"], 40);
    }
}
