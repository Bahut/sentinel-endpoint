import { Activity, Archive, Camera, Cpu, DatabaseZap, FolderOpen, Mic, ShieldCheck } from "lucide-react";
import type { Action, MonitorConfig, Performance, PrivacySnapshot, Protection, ScanResult, ScanSummary, Target, View } from "./api";
import { Chart } from "./chart";
import { Database, Empty, EventList, Metric, ProtectionBadge, Section, percent, timestamp, unavailable } from "./components";

export function Coverage({ protection }: { protection: Protection }) {
  const beat = protection.heartbeat;
  return <Section title="Cakupan pemantauan" right={<ProtectionBadge value={protection} />}>
    {beat ? <div className="facts">
      <div><span>Direktori dipantau</span><strong>{beat.watched}</strong></div>
      <div><span>Subdirektori dipantau</span><strong>{beat.subdirs}{beat.subdirs_truncated ? " (dibatasi)" : ""}</strong></div>
      <div><span>Direktori isolasi otomatis</span><strong>{beat.isolation_roots}</strong></div>
      <div><span>Mount lepas terpantau</span><strong>{beat.removable}</strong></div>
      <div><span>Antrean / laporan celah</span><strong>{beat.queued} / {beat.coverage_loss}</strong></div>
      <div><span>Heartbeat</span><strong>{protection.age_seconds === null ? unavailable : `${protection.age_seconds} detik lalu`}</strong></div>
    </div> : <Empty>{protection.error ?? "Heartbeat kolektor tidak tersedia."}</Empty>}
    {beat?.engine_error && <p className="notice critical">{beat.engine_error}</p>}
    {beat?.last_scan_error && <p className="notice warning">{beat.last_scan_error}</p>}
    {beat?.subdirs_truncated && <p className="notice warning">Jumlah subdirektori melebihi batas pemantauan; sisanya hanya tercakup pemindaian cepat berkala.</p>}
    {protection.degraded.map(reason => <p key={reason} className="notice warning">{reason}</p>)}
    <p className="panel-note">Clamonacc: {protection.fanotify_state ?? unavailable} · {protection.fanotify_mode}.
      Status aktif tidak memverifikasi cakupan setiap tanda fanotify.</p>
  </Section>;
}

function PrivacyMetrics({ snapshot }: { snapshot: PrivacySnapshot }) {
  const camera = snapshot.observations.filter(o => o.kind === "camera" || o.kind === "video device").length;
  const microphone = snapshot.observations.filter(o => o.kind.startsWith("microphone") || o.kind === "audio capture device").length;
  return <>
    <Metric label="Kamera" icon={<Camera size={18} />} value={camera ? `${camera} terlihat` : "Belum terlihat"}
      detail="Grafik PipeWire / descriptor" tone={camera ? "warning" : undefined} />
    <Metric label="Mikrofon" icon={<Mic size={18} />} value={microphone ? `${microphone} terlihat` : "Belum terlihat"}
      detail={snapshot.graph_status} tone={microphone ? "warning" : undefined} />
  </>;
}

export function Overview({ data }: { data: Extract<View, {page: "overview"}>["data"] }) {
  const { protection, privacy, performance, quarantine_count, recent } = data;
  const last = performance?.points.at(-1);
  return <>
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Metric label="Proteksi lokal" icon={<ShieldCheck size={18} />}
        value={<ProtectionBadge value={protection} />} detail={protection.heartbeat?.engine ?? unavailable} />
      <Metric label="Karantina" icon={<Archive size={18} />} value={quarantine_count ?? "—"}
        detail={protection.heartbeat ? `${protection.heartbeat.detections} deteksi/observasi sejak kolektor mulai` : "Hitungan kolektor tidak tersedia"} />
      <PrivacyMetrics snapshot={privacy} />
    </div>
    <div className="grid gap-4 lg:grid-cols-[3fr_2fr]">
      <Section title="Performa terakhir" detail={last ? timestamp(last.timestamp) : "Sampel belum tersedia"}>
        <div className="facts"><div><span>CPU</span><strong>{percent(last?.cpu)}</strong></div>
          <div><span>RAM</span><strong>{percent(last?.ram)}</strong></div>
          <div><span>Disk sibuk</span><strong>{percent(last?.disk_busy)}</strong></div></div>
      </Section>
      <Section title="Database antivirus" right={<DatabaseZap size={18} aria-hidden="true" />}><Database protection={protection} /></Section>
    </div>
    <Coverage protection={protection} />
    <Section title="Peristiwa terbaru" detail="Bukti lokal; detail dapat dibuka per entri">
      {recent === null ? <Empty>Log tidak dapat dibaca.</Empty> : <EventList rows={recent} />}
    </Section>
  </>;
}

export function Antivirus({ data, busy, progress, result, start, action }: {
  data: Extract<View, {page: "antivirus"}>["data"]; busy: boolean; progress: ScanSummary | null;
  result: ScanResult | null; start: (target: Target) => void; action: (request: Action) => void;
}) {
  const { protection, history, monitor } = data;
  const counts = progress ?? result?.summary;
  return <>
    <Section title="Pemindaian manual" detail="Pilih target lokal. Pemindaian menggunakan clamd dan menyimpan salinan atas deteksi terkonfirmasi.">
      <div className="actions">
        <button className="primary" disabled={busy} onClick={() => start("file")}><Activity size={16} />Pilih file</button>
        <button disabled={busy} onClick={() => start("directory")}><FolderOpen size={16} />Pilih direktori</button>
        <button disabled={busy} onClick={() => start("home")}><DatabaseZap size={16} />Pindai penuh home</button>
      </div>
      {(busy || result) && <div className="scan-status" aria-live="polite">
        {busy ? <p>Menunggu pilihan atau hasil pemindaian…</p> : result && <p className={result.complete ? undefined : "warning"}>
          {result.complete ? "Pemindaian selesai" : "Pemindaian tidak lengkap"} · {result.path}
        </p>}
        {counts && <div className="facts">
          <div><span>Tanpa kecocokan</span><strong>{counts.clean}</strong></div>
          <div><span>Deteksi / observasi</span><strong className={counts.detections ? "critical" : undefined}>{counts.detections}</strong></div>
          <div><span>Dilewati / gagal</span><strong>{counts.skipped} / {counts.errors}</strong></div>
          {counts.truncated && <div><span>Batas</span><strong>Waktu atau jumlah entri tercapai</strong></div>}
        </div>}
      </div>}
    </Section>
    <MonitorPanel protection={protection} monitor={monitor} action={action} busy={busy} />
    <div className="grid gap-4 lg:grid-cols-2"><Coverage protection={protection} />
      <Section title="Database tanda tangan"><Database protection={protection} /></Section></div>
    <Section title="Riwayat antivirus"><EventList rows={history} /></Section>
  </>;
}

function PathList({ paths, remove, busy, empty, removable }: { paths: string[]; remove: (path: string) => void; busy: boolean; empty: string; removable?: Set<string> }) {
  if (!paths.length) return <Empty>{empty}</Empty>;
  return <ul className="data-list">{paths.map(path => <li key={path}><code>{path}</code>
    {removable && !removable.has(path) ? <span className="muted">dari layanan/media</span> : <button disabled={busy} onClick={() => remove(path)}>Hapus</button>}</li>)}</ul>;
}

function MonitorPanel({ protection, monitor, action, busy }: {
  protection: Protection; monitor: MonitorConfig; action: (request: Action) => void; busy: boolean;
}) {
  const beat = protection.heartbeat;
  const loaded = new Set(beat?.roots ?? []);
  const pending = monitor.watch.filter(path => !loaded.has(path));
  return <Section title="Direktori yang dipantau" detail="Cakupan nyata dari heartbeat kolektor; penambahan hanya menyalin ke karantina, tanpa isolasi otomatis.">
    <div className="actions">
      <button disabled={busy} onClick={() => action({ kind: "watch_standard", name: "Documents" })}>+ Documents</button>
      <button disabled={busy} onClick={() => action({ kind: "watch_standard", name: "Desktop" })}>+ Desktop</button>
      <button disabled={busy} onClick={() => action({ kind: "watch_pick" })}><FolderOpen size={15} />Pilih direktori…</button>
      <button disabled={busy} onClick={() => action({ kind: "exclude_pick" })}>Kecualikan jalur…</button>
    </div>
    <h3 className="muted">Aktif dipantau{beat ? "" : " (kolektor tidak terhubung)"}</h3>
    <PathList paths={beat?.roots ?? []} remove={path => action({ kind: "watch_remove", path })} busy={busy} removable={new Set(monitor.watch)}
      empty="Tidak ada direktori terdaftar pada heartbeat." />
    {pending.length > 0 && <p className="notice warning">Menunggu dimuat kolektor (≤15 detik) atau gagal dibuka: {pending.join(", ")}</p>}
    <h3 className="muted">Pengecualian</h3>
    <PathList paths={monitor.exclude} remove={path => action({ kind: "exclude_remove", path })} busy={busy} empty="Tidak ada pengecualian dari konfigurasi." />
    {(beat?.exclusions.length ?? 0) > monitor.exclude.length && <p className="panel-note">Pengecualian tambahan datang dari argumen layanan.</p>}
    {monitor.warnings.length > 0 && <p className="notice warning">{monitor.warnings.join(" · ")}</p>}
    <div className="facts">
      <div><span>Pemindaian cepat</span><strong>{monitor.quick_hours === null ? "Dimatikan" : `Setiap ${monitor.quick_hours} jam, saat idle`}</strong></div>
      <div><span>Terakhir dijalankan</span><strong>{beat && beat.last_quick_scan ? timestamp(beat.last_quick_scan) : "Belum pada sesi ini"}</strong></div>
      <div><span>Berkas diantrekan terakhir</span><strong>{beat ? beat.quick_scan_files : unavailable}</strong></div>
    </div>
    <div className="actions">
      <button disabled={busy} onClick={() => action({ kind: "quick_scan", hours: monitor.quick_hours === null ? 6 : null })}>
        {monitor.quick_hours === null ? "Aktifkan pemindaian cepat" : "Matikan pemindaian cepat"}</button>
    </div>
    <p className="panel-note">Hanya direktori yang tercantum dipantau (tingkat atas); pemindaian cepat memeriksa berkas ≤7 hari hingga kedalaman 3, hanya saat beban rendah dan daya memadai.</p>
  </Section>;
}

export function PerformancePage({ data }: { data: Performance }) {
  const { points, battery, ac_online, gpu_runtime, rss, source, limitation, smart, smart_error } = data;
  const last = points.at(-1);
  const temp = (c: number | null | undefined) => c == null ? unavailable : `${c.toFixed(1)} °C`;
  return <>
    {limitation && <p className="notice warning">{limitation}</p>}
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Metric label="CPU" icon={<Cpu size={18} />} value={percent(last?.cpu)} detail="Antar sampel boot yang sama" />
      <Metric label="RAM" icon={<Activity size={18} />} value={percent(last?.ram)} detail="Memori terpakai" />
      <Metric label="Swap" icon={<Archive size={18} />} value={percent(last?.swap)} detail="Kapasitas swap terpakai" />
      <Metric label="Disk tersibuk" icon={<DatabaseZap size={18} />} value={percent(last?.disk_busy)}
        detail={last?.disk_mbps == null ? "Laju I/O tidak tersedia" : `${last.disk_mbps.toFixed(2)} MB/s total`} />
    </div>
    <Chart points={points} source={source} />
    <div className="grid gap-4 lg:grid-cols-2">
      <Section title="Suhu, daya, dan GPU" detail="Sumber sensor lokal yang dapat dibaca">
        <div className="facts">
          <div><span>Zona tertinggi</span><strong>{temp(last?.temperature)}</strong></div>
          <div><span>Paket CPU</span><strong>{temp(last?.cpu_temperature)}</strong></div>
          <div><span>Komposit NVMe</span><strong>{temp(last?.nvme_temperature)}</strong></div>
          <div><span>Baterai</span><strong>{battery?.capacity == null ? unavailable : `${battery.capacity}% · ${battery.status ?? unavailable}`}</strong></div>
          <div><span>Kapasitas vs desain</span><strong>{battery?.health == null ? unavailable : `${battery.health}%`}</strong></div>
          <div><span>Daya AC</span><strong>{ac_online === null ? unavailable : ac_online ? "Terhubung" : "Tidak terhubung"}</strong></div>
          <div><span>GPU runtime (dGPU)</span><strong>{gpu_runtime ?? unavailable}</strong></div>
          <div><span>iGPU Intel aktif</span><strong>{last?.gpu_busy == null ? unavailable : `${last.gpu_busy.toFixed(1)}%${last.gpu_mhz == null ? "" : ` · ${last.gpu_mhz} MHz`}`}</strong></div>
        </div>
        <p className="panel-note">dGPU nouveau tidak menyediakan utilisasi, VRAM, atau suhu. Utilisasi iGPU diturunkan dari residensi RC6 sysfs (perkiraan).</p>
      </Section>
      <Section title="Kesehatan SSD (SMART NVMe)" detail="Via udisks2, hanya data tersimpan; tidak memicu pembaruan">
        {smart_error ? <p className="notice warning">{smart_error}</p> : smart.map(d => <div className="facts" key={d.drive}>
          <div><span>Peringatan kritis</span><strong className={d.critical_warning.length ? "critical" : "good"}>{d.critical_warning.length ? d.critical_warning.join(", ") : "Tidak ada"}</strong></div>
          <div><span>Jam hidup</span><strong>{d.power_on_hours}</strong></div>
          <div><span>Suhu controller</span><strong>{d.temperature_c} °C</strong></div>
          <div><span>Self-test terakhir</span><strong>{d.selftest}</strong></div>
          <div><span>Diperbarui</span><strong>{timestamp(d.updated)}</strong></div>
        </div>)}
        <p className="panel-note">Ringkasan controller saja: tanpa persentase keausan atau log error.</p>
      </Section>
      <Section title="Proses terbesar" detail="RSS pada sampel terakhir">
        {!rss.length ? <Empty>Daftar RSS tidak tersedia.</Empty> : <ul className="data-list">
          {rss.map(([name, bytes], i) => <li key={`${name}-${i}`}><code>{name}</code><span>{(bytes / 1048576).toFixed(1)} MiB</span></li>)}
        </ul>}
      </Section>
    </div>
  </>;
}
