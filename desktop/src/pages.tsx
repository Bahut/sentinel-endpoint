import { Activity, Archive, Camera, Cpu, DatabaseZap, FolderOpen, Mic, ShieldCheck } from "lucide-react";
import type { Performance, PrivacySnapshot, Protection, ScanResult, ScanSummary, Target, View } from "./api";
import { Chart } from "./chart";
import { Database, Empty, EventList, Metric, ProtectionBadge, Section, percent, timestamp, unavailable } from "./components";

export function Coverage({ protection }: { protection: Protection }) {
  const beat = protection.heartbeat;
  return <Section title="Cakupan pemantauan" right={<ProtectionBadge value={protection} />}>
    {beat ? <div className="facts">
      <div><span>Direktori dipantau</span><strong>{beat.watched}</strong></div>
      <div><span>Direktori isolasi otomatis</span><strong>{beat.isolation_roots}</strong></div>
      <div><span>Mount lepas terpantau</span><strong>{beat.removable}</strong></div>
      <div><span>Antrean / laporan celah</span><strong>{beat.queued} / {beat.coverage_loss}</strong></div>
      <div><span>Heartbeat</span><strong>{protection.age_seconds === null ? unavailable : `${protection.age_seconds} detik lalu`}</strong></div>
    </div> : <Empty>{protection.error ?? "Heartbeat kolektor tidak tersedia."}</Empty>}
    {beat?.engine_error && <p className="notice critical">{beat.engine_error}</p>}
    {beat?.last_scan_error && <p className="notice warning">{beat.last_scan_error}</p>}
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

export function Antivirus({ data, busy, progress, result, start }: {
  data: Extract<View, {page: "antivirus"}>["data"]; busy: boolean; progress: ScanSummary | null;
  result: ScanResult | null; start: (target: Target) => void;
}) {
  const { protection, history } = data;
  const counts = progress ?? result?.summary;
  return <>
    <Section title="Pemindaian manual" detail="Pilih target lokal. Pemindaian menggunakan clamd dan menyimpan salinan atas deteksi terkonfirmasi.">
      <div className="actions">
        <button className="primary" disabled={busy} onClick={() => start("file")}><Activity size={16} />Pilih file</button>
        <button disabled={busy} onClick={() => start("directory")}><FolderOpen size={16} />Pilih direktori</button>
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
    <div className="grid gap-4 lg:grid-cols-2"><Coverage protection={protection} />
      <Section title="Database tanda tangan"><Database protection={protection} /></Section></div>
    <Section title="Riwayat antivirus"><EventList rows={history} /></Section>
  </>;
}

export function PerformancePage({ data }: { data: Performance }) {
  const { points, battery, ac_online, gpu_runtime, rss, source, limitation } = data;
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
          <div><span>GPU runtime</span><strong>{gpu_runtime ?? unavailable}</strong></div>
        </div>
        <p className="panel-note">Runtime GPU tidak menunjukkan utilisasi, VRAM, atau suhu. Suhu NVMe tidak menggantikan SMART.</p>
      </Section>
      <Section title="Proses terbesar" detail="RSS pada sampel terakhir">
        {!rss.length ? <Empty>Daftar RSS tidak tersedia.</Empty> : <ul className="data-list">
          {rss.map(([name, bytes], i) => <li key={`${name}-${i}`}><code>{name}</code><span>{(bytes / 1048576).toFixed(1)} MiB</span></li>)}
        </ul>}
      </Section>
    </div>
  </>;
}
